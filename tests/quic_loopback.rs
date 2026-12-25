use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use nstp_transport_core::{Frame, QuicPeer};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::RootCertStore;

fn loopback_endpoints() -> (Endpoint, Endpoint) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate test certificate");
    let certificate = certified.cert.der().clone();
    let private_key = PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());

    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).expect("trust test certificate");

    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    let transport = Arc::new(transport);

    let mut server_config = ServerConfig::with_single_cert(
        vec![certificate],
        private_key.into(),
    )
    .expect("configure TLS server");
    server_config.transport_config(transport.clone());

    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = Endpoint::server(server_config, address).expect("bind QUIC server");

    let mut client = Endpoint::client(address).expect("bind QUIC client");
    let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots))
        .expect("configure trusted client roots");
    client_config.transport_config(transport);
    client.set_default_client_config(client_config);

    (server, client)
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
        client.connect(server_address, "localhost").expect("start client handshake"),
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

    let mut client_control = client_peer.open_control_stream().await.expect("open control stream");
    let message = b"NSTP loopback control handshake";
    client_control.send_message(message).await.expect("send control message");
    let mut server_control = server_peer.accept_control_stream().await.expect("accept control stream");
    let received = server_control.receive_message().await.expect("receive control message");
    assert_eq!(received, message);

    let frame = Frame {
        flags: 0,
        sequence: 7,
        timestamp_micros: 140_000,
        payload: b"simulated semantic frame".to_vec(),
    };
    client_peer.send_frame(&frame).expect("send QUIC datagram");

    let received_frame = tokio::time::timeout(
        Duration::from_secs(5),
        server_peer.receive_frame(),
    )
    .await
    .expect("datagram receive timeout")
    .expect("receive QUIC datagram");
    assert_eq!(received_frame, frame);

    client_peer.close(0, b"test complete");
    server_peer.close(0, b"test complete");
}

#[tokio::test]
async fn quic_handshake_binds_session_and_rejects_replayed_frame_sequences() {
    let (server, client) = loopback_endpoints();
    let server_address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming connection");
        let connection = incoming.await.expect("complete server TLS handshake");
        let peer = QuicPeer::new(connection);
        let mut state = nstp_transport_core::HandshakeServer::new(60, 8);
        let authenticated = peer.server_handshake(&mut state, 100).await.expect("NSTP server handshake");
        (authenticated, state, server)
    });
    let connection = tokio::time::timeout(
        Duration::from_secs(5),
        client.connect(server_address, "localhost").expect("start client TLS handshake"),
    ).await.expect("client TLS timeout").expect("client TLS handshake");
    let client_peer = QuicPeer::new(connection);
    let client_session = client_peer.client_handshake().await.expect("NSTP client handshake");
    let (server_session, mut server_state, _server_endpoint) = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await.expect("server NSTP handshake timeout").expect("server task");
    assert_eq!(client_session.participant_id(), server_session.participant_id());
    assert_eq!(client_session.session_id(), server_session.session_id());
    let frame = Frame { flags: 0, sequence: 41, timestamp_micros: 820_000, payload: b"authenticated semantic payload".to_vec() };
    client_session.send_frame(&frame).expect("send authenticated frame");
    let received = tokio::time::timeout(Duration::from_secs(5), server_session.receive_authorized_frame(&mut server_state, 101))
        .await.expect("authorized receive timeout").expect("authorize first frame");
    assert_eq!(received, frame);
    client_session.send_frame(&frame).expect("send replay frame");
    let replay = tokio::time::timeout(Duration::from_secs(5), server_session.receive_authorized_frame(&mut server_state, 102))
        .await.expect("replay receive timeout");
    assert!(matches!(replay, Err(nstp_transport_core::QuicTransportError::Authorization(_))));
    client_session.close(0, b"test complete");
    server_session.close_and_revoke(&mut server_state, 0, b"test complete").expect("revoke session and close connection");
    assert_eq!(server_state.registry_mut().remove_expired(103), 1);
    assert!(server_state.registry().is_empty());
}
