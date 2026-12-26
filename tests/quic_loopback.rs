use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nstp_transport_core::{Frame, QuicPeer};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::RootCertStore;

fn loopback_endpoints() -> (Endpoint, Endpoint) {
    let (server, client, _) = loopback_endpoints_with_client_certificate();
    (server, client)
}

fn loopback_endpoints_with_client_certificate() -> (Endpoint, Endpoint, Vec<u8>) {
    // One ephemeral test CA issues distinct server- and client-auth certificates.
    let ca_key = KeyPair::generate().expect("generate test CA key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign test CA");

    let server_key = KeyPair::generate().expect("generate server key");
    let mut server_params =
        CertificateParams::new(vec!["localhost".to_owned()]).expect("server certificate params");
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .expect("sign server certificate");

    let client_key = KeyPair::generate().expect("generate client key");
    let mut client_params = CertificateParams::default();
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .expect("sign client certificate");

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("trust test CA");

    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    let transport = Arc::new(transport);

    // Quinn enables the ring provider but does not install a process-global
    // Rustls provider. Select it explicitly for these test-only endpoints.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        provider.clone(),
    )
    .build()
    .expect("require and verify client certificates");
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("server TLS protocol versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )
        .expect("configure mutual-TLS server");
    server_crypto.alpn_protocols = vec![b"nstp/1".to_vec()];
    let quic_server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto)
        .expect("convert mutual-TLS config to QUIC");
    let mut server_config = ServerConfig::with_crypto(Arc::new(quic_server_crypto));
    server_config.transport_config(transport.clone());

    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = Endpoint::server(server_config, address).expect("bind QUIC server");

    let mut client = Endpoint::client(address).expect("bind QUIC client");
    let mut client_crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("client TLS protocol versions")
        .with_root_certificates(Arc::new(roots))
        .with_client_auth_cert(
            vec![client_cert.der().clone()],
            PrivatePkcs8KeyDer::from(client_key.serialize_der()).into(),
        )
        .expect("configure client certificate");
    client_crypto.alpn_protocols = vec![b"nstp/1".to_vec()];
    let quic_client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto)
        .expect("convert mutual-TLS config to QUIC");
    let mut client_config = ClientConfig::new(Arc::new(quic_client_crypto));
    client_config.transport_config(transport);
    client.set_default_client_config(client_config);

    (server, client, client_cert.der().as_ref().to_vec())
}

#[tokio::test]
async fn trusted_loopback_exchanges_control_messages_and_frames() {
    let (server, client) = loopback_endpoints();
    let server_address = server.local_addr().expect("server address");

    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming connection");
        let connection = incoming.await.expect("complete server handshake");
        (connection, server)
    });

    let client_connection = tokio::time::timeout(
        Duration::from_secs(5),
        client
            .connect(server_address, "localhost")
            .expect("start client handshake"),
    )
    .await
    .expect("client handshake timeout")
    .expect("client handshake");

    let (server_connection, _server_endpoint) =
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server handshake timeout")
            .expect("server task");

    let client_peer = QuicPeer::new(client_connection);
    let server_peer = QuicPeer::new(server_connection);
    let peer_chain = server_peer
        .peer_certificate_chain()
        .expect("mTLS-authenticated client chain");
    assert_eq!(
        peer_chain.len(),
        1,
        "client certificate chain should contain its leaf certificate"
    );

    let mut client_control = client_peer
        .open_control_stream()
        .await
        .expect("open control stream");
    let message = b"NSTP loopback control handshake";
    client_control
        .send_message(message)
        .await
        .expect("send control message");
    let mut server_control = server_peer
        .accept_control_stream()
        .await
        .expect("accept control stream");
    let received = server_control
        .receive_message()
        .await
        .expect("receive control message");
    assert_eq!(received, message);

    let frame = Frame {
        flags: 0,
        sequence: 7,
        timestamp_micros: 140_000,
        payload: b"simulated semantic frame".to_vec(),
    };
    client_peer.send_frame(&frame).expect("send QUIC datagram");

    let received_frame = tokio::time::timeout(Duration::from_secs(5), server_peer.receive_frame())
        .await
        .expect("datagram receive timeout")
        .expect("receive QUIC datagram");
    assert_eq!(received_frame, frame);

    client_peer.close(0, b"test complete");
    server_peer.close(0, b"test complete");
}

#[tokio::test]
async fn quic_handshake_binds_session_and_rejects_replayed_frame_sequences() {
    let (server, client, client_certificate_der) = loopback_endpoints_with_client_certificate();
    let server_address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming connection");
        let connection = incoming.await.expect("complete server TLS handshake");
        let peer = QuicPeer::new(connection);
        let state = Mutex::new(nstp_transport_core::HandshakeServer::new(60, 8));
        let mut identities = nstp_transport_core::CertificateIdentityRegistry::new(8);
        identities
            .register_der(
                &client_certificate_der,
                nstp_transport_core::ParticipantId(9001),
            )
            .expect("register trusted test certificate fingerprint");
        let authenticated = peer
            .server_handshake_with_registry(&state, Duration::from_secs(2), || 100, &identities)
            .await
            .expect("identity-bound NSTP server handshake");
        let managed = Arc::new(Mutex::new(
            nstp_transport_core::ManagedConnectionRegistry::new(8),
        ));
        authenticated
            .register_connection(&managed)
            .expect("register authenticated connection");
        (authenticated, state, managed, server)
    });
    let connection = tokio::time::timeout(
        Duration::from_secs(5),
        client
            .connect(server_address, "localhost")
            .expect("start client TLS handshake"),
    )
    .await
    .expect("client TLS timeout")
    .expect("client TLS handshake");
    let client_peer = QuicPeer::new(connection);
    let client_session = client_peer
        .client_handshake(Duration::from_secs(2))
        .await
        .expect("NSTP client handshake");
    let (server_session, server_state, managed, _server_endpoint) =
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server NSTP handshake timeout")
            .expect("server task");
    assert_eq!(
        client_session.participant_id(),
        server_session.participant_id()
    );
    assert_eq!(
        server_session.participant_id(),
        nstp_transport_core::ParticipantId(9001),
        "verified certificate resolver principal must become session participant"
    );
    assert_eq!(client_session.session_id(), server_session.session_id());
    let frame = Frame {
        flags: 0,
        sequence: 41,
        timestamp_micros: 820_000,
        payload: b"authenticated semantic payload".to_vec(),
    };
    client_session
        .send_frame(&frame)
        .expect("send authenticated frame");
    let received = tokio::time::timeout(
        Duration::from_secs(5),
        server_session.receive_authorized_frame(&server_state, || 101),
    )
    .await
    .expect("authorized receive timeout")
    .expect("authorize first frame");
    assert_eq!(received, frame);

    // The client must apply the same sliding replay protection to inbound frames.
    server_session
        .send_frame(&frame)
        .expect("send server-to-client frame");
    let client_received = tokio::time::timeout(
        Duration::from_secs(5),
        client_session.receive_replay_protected_frame(),
    )
    .await
    .expect("client receive timeout")
    .expect("accept first server-to-client frame");
    assert_eq!(client_received, frame);
    server_session
        .send_frame(&frame)
        .expect("send server-to-client replay");
    let client_replay = tokio::time::timeout(
        Duration::from_secs(5),
        client_session.receive_replay_protected_frame(),
    )
    .await
    .expect("client replay receive timeout");
    assert!(matches!(
        client_replay,
        Err(nstp_transport_core::QuicTransportError::Authorization(ref reason))
            if reason == "Replay"
    ));

    client_session
        .send_frame(&frame)
        .expect("send replay frame");
    let replay = tokio::time::timeout(
        Duration::from_secs(5),
        server_session.receive_authorized_frame(&server_state, || 102),
    )
    .await
    .expect("replay receive timeout");
    assert!(matches!(
        replay,
        Err(nstp_transport_core::QuicTransportError::Authorization(_))
    ));
    assert_eq!(managed.lock().unwrap().len(), 1);
    let closed = QuicPeer::revoke_principal(
        &server_state,
        &managed,
        nstp_transport_core::ParticipantId(9001),
        0x101,
        b"principal revoked",
    )
    .expect("revoke principal and close tracked connection");
    assert_eq!(closed, 1);
    assert!(managed.lock().unwrap().is_empty());
    assert_eq!(
        server_session.register_connection(&managed),
        Err(nstp_transport_core::QuicTransportError::ParticipantRevoked),
        "late registration must be rejected after principal revocation"
    );
    assert!(managed.lock().unwrap().is_empty());
    assert!(
        server_state.lock().unwrap().registry().is_empty(),
        "principal revocation must invalidate sessions"
    );
    client_session.close(0, b"test complete");
    server_session.close(0, b"test complete");
}

#[tokio::test]
async fn silent_client_handshake_times_out_and_closes_connection() {
    let (server, client) = loopback_endpoints();
    let address = server.local_addr().expect("server address");
    let (outgoing, incoming) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            async {
                client
                    .connect(address, "localhost")
                    .expect("connect")
                    .await
                    .expect("client TLS")
            },
            async {
                server
                    .accept()
                    .await
                    .expect("incoming")
                    .await
                    .expect("server TLS")
            },
        )
    })
    .await
    .expect("TLS timeout");
    let client_peer = QuicPeer::new(outgoing);
    let server_peer = QuicPeer::new(incoming);
    let state = Mutex::new(nstp_transport_core::HandshakeServer::new(60, 8));
    let result = server_peer
        .server_handshake(&state, Duration::from_millis(40), || 100)
        .await;
    assert!(matches!(
        result,
        Err(nstp_transport_core::QuicTransportError::HandshakeTimeout)
    ));
    client_peer.close(0, b"test complete");
}

#[tokio::test]
async fn client_handshake_times_out_when_server_never_sends_welcome() {
    let (server, client) = loopback_endpoints();
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming");
        let connection = incoming.await.expect("server TLS");
        let _control = QuicPeer::new(connection)
            .accept_control_stream()
            .await
            .expect("control stream");
        tokio::time::sleep(Duration::from_millis(200)).await;
        server
    });
    let connection = client
        .connect(address, "localhost")
        .expect("connect")
        .await
        .expect("client TLS");
    let peer = QuicPeer::new(connection);
    let result = peer.client_handshake(Duration::from_millis(40)).await;
    assert!(matches!(
        result,
        Err(nstp_transport_core::QuicTransportError::HandshakeTimeout)
    ));
    peer.close(0, b"test complete");
    let _server = server_task.await.expect("server task");
}

#[tokio::test]
async fn authorization_clock_is_sampled_after_datagram_arrives() {
    let (server, client) = loopback_endpoints();
    let address = server.local_addr().expect("server address");
    let state = Arc::new(Mutex::new(nstp_transport_core::HandshakeServer::new(5, 8)));
    let shared = state.clone();
    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming");
        let connection = incoming.await.expect("server TLS");
        let peer = QuicPeer::new(connection);
        let session = peer
            .server_handshake(&shared, Duration::from_secs(2), || 100)
            .await
            .expect("server handshake");
        (session, shared, server)
    });
    let connection = client
        .connect(address, "localhost")
        .expect("connect")
        .await
        .expect("client TLS");
    let client_peer = QuicPeer::new(connection);
    let client_session = client_peer
        .client_handshake(Duration::from_secs(2))
        .await
        .expect("client handshake");
    let (server_session, server_state, _endpoint) = server_task.await.expect("server task");

    let frame = Frame {
        flags: 0,
        sequence: 1,
        timestamp_micros: 1,
        payload: vec![1],
    };
    client_session.send_frame(&frame).expect("send frame");
    let sampled = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let sampled_clock = sampled.clone();
    let result = server_session
        .receive_authorized_frame(&server_state, move || {
            sampled_clock.store(106, std::sync::atomic::Ordering::SeqCst);
            106
        })
        .await;
    assert!(
        matches!(result, Err(nstp_transport_core::QuicTransportError::Authorization(ref reason)) if reason == "Expired")
    );
    assert_eq!(sampled.load(std::sync::atomic::Ordering::SeqCst), 106);
    client_session.close(0, b"test complete");
}

#[tokio::test]
async fn silent_peer_does_not_block_another_peers_handshake() {
    let (server, client) = loopback_endpoints();
    let state = Arc::new(Mutex::new(nstp_transport_core::HandshakeServer::new(60, 8)));

    let address = server.local_addr().expect("server address");
    let (client_a, server_a) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            async {
                client
                    .connect(address, "localhost")
                    .expect("connect A")
                    .await
                    .expect("client A TLS")
            },
            async {
                server
                    .accept()
                    .await
                    .expect("incoming A")
                    .await
                    .expect("server A TLS")
            },
        )
    })
    .await
    .expect("A TLS timeout");
    let peer_a = QuicPeer::new(server_a);
    let shared_a = state.clone();
    let silent = tokio::spawn(async move {
        peer_a
            .server_handshake(&shared_a, Duration::from_secs(2), || 100)
            .await
    });
    let _client_a = QuicPeer::new(client_a);

    let (client_b, server_b) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            async {
                client
                    .connect(address, "localhost")
                    .expect("connect B")
                    .await
                    .expect("client B TLS")
            },
            async {
                server
                    .accept()
                    .await
                    .expect("incoming B")
                    .await
                    .expect("server B TLS")
            },
        )
    })
    .await
    .expect("B TLS timeout");
    let client_b = QuicPeer::new(client_b);
    let server_b = QuicPeer::new(server_b);
    let server_state = state.clone();
    let server_handshake = tokio::spawn(async move {
        server_b
            .server_handshake(&server_state, Duration::from_secs(2), || 101)
            .await
    });
    let client_session = client_b
        .client_handshake(Duration::from_secs(2))
        .await
        .expect("B client handshake");
    let server_session = server_handshake
        .await
        .expect("B server task")
        .expect("B server handshake");
    assert_eq!(client_session.session_id(), server_session.session_id());
    assert!(
        !silent.is_finished(),
        "silent peer should still be waiting independently"
    );

    client_session.close(0, b"test complete");
    server_session
        .close_and_revoke(&state, 0, b"test complete")
        .expect("revoke B");
    silent.abort();
}

#[tokio::test]
async fn rejected_client_certificate_identity_allocates_no_nstp_session() {
    let (server, client) = loopback_endpoints();
    let address = server.local_addr().expect("server address");
    let state = Arc::new(Mutex::new(nstp_transport_core::HandshakeServer::new(60, 8)));
    let server_state = state.clone();
    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming");
        let connection = incoming.await.expect("mutual TLS");
        QuicPeer::new(connection)
            .server_handshake_with_identity(
                &server_state,
                Duration::from_secs(2),
                || 100,
                |_verified_leaf_der| None,
            )
            .await
    });
    let connection = client
        .connect(address, "localhost")
        .expect("connect")
        .await
        .expect("mutual TLS client connection");
    let peer = QuicPeer::new(connection);
    // Start the NSTP handshake so the server can resolve the identity after
    // receiving ClientHello. An unmapped certificate must still allocate no session.
    let client_peer = peer.clone();
    let client_task =
        tokio::spawn(async move { client_peer.client_handshake(Duration::from_secs(2)).await });
    let result = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task timeout")
        .expect("server join");
    assert!(matches!(
        result,
        Err(nstp_transport_core::QuicTransportError::PeerIdentityRejected)
    ));
    assert!(
        state.lock().unwrap().registry().is_empty(),
        "rejected identity must not allocate a session"
    );
    client_task.abort();
    peer.close(0, b"identity rejected");
}
