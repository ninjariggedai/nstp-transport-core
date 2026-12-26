# NSTP Transport Core

A Rust foundation for a low-latency, semantic voice transport experiment. Version 0.7.1 focuses on bounded and testable protocol primitives.

## Included

- Versioned binary frame codec with strict size and framing validation; stable flag bits classify reliable-path preference, semantic payloads, and four priority levels without changing the v1 header.
- Sequence-aware bounded jitter/reorder buffer plus a semantic-aware wrapper that preserves strict in-order delivery and exposes classification metadata; the awaited sequence can use one recovery slot beyond the configured future-frame capacity, and `u64::MAX` exhaustion is explicit rather than wrapping.
- In-memory session registry binding server-issued session IDs to participant identities.
- Server-side handshake state machine issuing unique participant/session identities, fresh nonces, and OS-random bearer tokens after transport authentication.
- Constant-time token comparison via the `subtle` crate.
- OS-CSPRNG session token generation with zeroization on drop.
- Configurable in-memory session capacity with a hard global ceiling.
- A 128-frame sliding anti-replay window that accepts reordered datagrams once, plus idle expiry, explicit closure that immediately frees live-session capacity, bounded closed-session markers, cleanup, and rejection of clock regressions during authorization.
- Seeded network impairment simulator for repeatable packet loss, jitter, and blackout scenarios.
- Bounded delivery scheduler with deterministic reordering, due-time polling, aggregate counters, and separate semantic/classical/unclassified attempt, drop, and delivery counters.
- In-memory bidirectional two-peer harness for framing, sequencing, and reorder tests.
- Quinn adapter for established QUIC connections: reliable length-delimited control streams, fixed-size hello/welcome wire messages, bounded NSTP frame datagrams, and access to the TLS-verified peer certificate chain when client authentication is configured.
- Connection-scoped session wrapper that negotiates a server-issued token over the control stream; server frame reception validates token, lifetime, and replay state against the in-memory registry using a post-receive clock sample, while the authenticated client exposes a bounded sliding-window replay-protected receive path.
- Bounded SHA-256 certificate identity registry mapping verified leaf certificates to stable participant IDs, supporting overlapping certificate rotation, explicit fingerprint revocation, direct identity-registry QUIC handshakes, and principal-wide session invalidation.
- Bounded client and server NSTP handshakes with an overall timeout that closes stalled connections; server state is protected by a short-held synchronous mutex and is never locked across network waits.
- Trusted localhost QUIC integration tests using a generated test certificate, covering control-stream exchange, session negotiation, datagram authorization, and replay rejection.
- Integration tests for core invariants, including fixed-size handshake message validation and connection-scoped QUIC session authorization with replay rejection.

## Reproducible semantic/classical comparison

Run the impairment-only comparison harness with:

```sh
cargo run --example semantic_comparison
```

It runs equal-sized classical and semantic NSTP frames through independent simulators initialized with the same impairment profile and seed, then reports delivered/dropped counts and mean/p95 delay. This isolates transport effects; it does not claim semantic traffic is more useful or better compressed.

## Build

```sh
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
```

## Semantic framing and telemetry

The v1 frame header remains 24 bytes. The existing flags byte is assigned as follows: bit 0 `RELIABLE` (a path preference only; it does not make a QUIC datagram reliable), bit 1 `SEMANTIC`, and bits 2–3 priority class 0–3. Higher bits remain reserved for future use. The codec preserves the full flags byte and does not currently reject unknown bits. Semantic classification is metadata, not payload validation, trust, or authorization. The impairment simulator classifies only successfully decoded NSTP frames; malformed or non-NSTP payloads are counted as unclassified. Priority does not currently reorder, skip, or preempt frames. The jitter wrapper remains strictly sequence ordered. Its configured capacity bounds future frames; one additional slot is reserved for the currently awaited frame so a full buffer can recover. Sequence exhaustion at `u64::MAX` is terminal and reported explicitly.

## Security boundary

This crate is not production-ready. The client must configure trusted server-certificate validation before `client_handshake`. The legacy `server_handshake` path allocates an anonymous participant and must not be used to grant identity-based privileges. For mTLS deployments, `server_handshake_with_identity` requires a verified TLS peer certificate and invokes an application-supplied resolver with the leaf certificate DER before allocating a session. `CertificateIdentityRegistry` provides a bounded SHA-256 DER-fingerprint map with stable participant bindings, overlapping rotation certificates, certificate revocation tombstones, and deterministic versioned snapshot import/export (`encode_snapshot` / `decode_snapshot`). The snapshot checksum detects accidental corruption but is not an authentication mechanism: store snapshots in a trusted, access-controlled location and authenticate them at the storage layer. `server_handshake_with_registry` uses the in-memory map directly. The resolver must map that certificate to a stable application principal (for example, by checking a SHA-256 fingerprint against an allowlist); returning no principal rejects the peer without allocating a session. `HandshakeServer::accept_for_participant` binds the resulting session to that principal ID. The localhost integration fixtures use mutual TLS: an ephemeral test CA issues separate server- and client-auth certificates, the server requires and validates the client certificate, and the client validates the server certificate. Integration tests verify that the resolved principal is bound to the session and that an unmapped certificate is rejected without consuming registry capacity. `QuicPeer::peer_certificate_chain` exposes the verified certificate chain only when the configured TLS policy authenticated the peer; applications must still map the leaf certificate to a principal and authorization policy. The crate does not silently treat a missing certificate or a caller-supplied label as an authenticated identity. Participant IDs use disjoint namespaces: certificate-mapped principals are restricted to `0..=0x7FFF_FFFF_FFFF_FFFF`, while server-assigned anonymous IDs begin at `0x8000_0000_0000_0000`. Certificate identity registration and snapshot restoration reject IDs in the anonymous range; identity-aware handshakes enforce the same boundary. The participant ID remains an 8-byte field, so the existing handshake wire encoding is unchanged. The session token is a bearer credential delivered over that TLS-protected control stream; it proves possession of the negotiated session credential, not a real-world identity.

The adapter does not provision endpoints/certificates, implement a trusted identity provider, perform a key exchange beyond QUIC/TLS, or persist sessions. `CertificateIdentityRegistry` is intentionally in-memory: the embedding application must load active bindings and revocation tombstones from durable trusted storage before accepting connections. Revoking a certificate blocks handshakes whose identity resolution occurs after revocation. `server_handshake_with_identity` resolves the principal only after the client hello arrives, so a peer waiting on the control stream cannot rely on an earlier identity lookup. Principal-wide revocation through `QuicPeer::revoke_principal_sessions` or `QuicPeer::revoke_principal` is serialized with session allocation under the same `HandshakeServer` mutex: if revocation wins, later allocation is rejected; if allocation wins, revocation immediately removes the new session. Revoked principal tombstones are bounded to 4096 entries; on overflow, identity-bound allocations fail closed globally while anonymous allocations remain available. `SessionRegistry::revoke_participant` and `QuicPeer::revoke_principal_sessions` immediately invalidate all sessions for that principal. For coordinated transport teardown, register each successful `AuthenticatedQuicPeer` with `ManagedConnectionRegistry` using `register_connection`; `QuicPeer::revoke_principal` then closes and removes every tracked connection for the principal and invalidates all corresponding sessions. Call `unregister_connection` after ordinary disconnects. The registry is bounded and in-memory; unregistered connections are not closed by this helper. It retains a bounded set of principal revocation tombstones: if a connection races with principal-wide revocation and attempts registration afterward, registration rejects and closes that connection. If the tombstone bound is exhausted, managed registration fails closed for all principals. `AuthenticatedQuicPeer` keeps the negotiated session handle paired with its QUIC connection, and `receive_authorized_frame` checks each received frame's sequence against the server registry using a clock callback invoked only after the datagram has arrived and decoded. Session authorization rejects timestamps earlier than the last accepted timestamp, and expiry cleanup retains sessions rather than accidentally deleting them on a backward clock step. Both NSTP handshake directions accept an overall timeout; timeout closes the stalled QUIC connection and returns `HandshakeTimeout`. If the server allocated a session but failed to deliver its welcome, that session is immediately revoked rather than left occupying registry capacity. The server's shared registry is locked only around synchronous state operations, never across network awaits. Tokio's `time` feature is enabled as a normal dependency. The embedding application remains responsible for authenticating client identities before assigning privileges, mapping identities to authorization policy, managing endpoint lifecycle, and never logging tokens.

## Roadmap

1. Add a durable identity-store adapter and persistent revocation audit; the core now provides bounded fingerprint mapping, rotation overlap, checksummed snapshot import/export, handshake-time revocation, principal-wide session invalidation, and an in-memory managed connection registry for coordinated teardown.
2. Production endpoint bootstrap, certificate issuance/rotation automation, and secure deployment configuration (the loopback certificates are ephemeral test-only credentials).
3. Deterministic network impairment simulator with bounded delivery scheduling and telemetry.
4. Metrics and comparison harness for semantic frames versus conventional encoded audio.
5. Persistence and operational hardening after threat-model review.

All voice/semantic processing remains a simulation until explicitly designed and reviewed as a separate, safe subsystem.
