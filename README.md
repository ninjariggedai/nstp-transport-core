# NSTP Transport Core

A Rust foundation for a low-latency, semantic voice transport experiment. Version 0.7.1 focuses on bounded and testable protocol primitives.

## Included

- Versioned binary frame codec with strict size and framing validation.
- Sequence-aware bounded jitter/reorder buffer.
- In-memory session registry binding server-issued session IDs to participant identities.
- Server-side handshake state machine issuing unique participant/session identities, fresh nonces, and OS-random bearer tokens after transport authentication.
- Constant-time token comparison via the `subtle` crate.
- OS-CSPRNG session token generation with zeroization on drop.
- Configurable in-memory session capacity with a hard global ceiling.
- Replay rejection, idle expiry, explicit closure, and cleanup.
- Seeded network impairment simulator for repeatable packet loss, jitter, and blackout scenarios.
- Bounded delivery scheduler with deterministic reordering, due-time polling, and delivery/drop counters.
- In-memory bidirectional two-peer harness for framing, sequencing, and reorder tests.
- Quinn adapter for established QUIC connections: reliable length-delimited control streams and bounded NSTP frame datagrams.
- Trusted localhost QUIC integration test using a generated test certificate, covering control-stream and datagram exchange.
- Integration tests for core invariants.

## Build

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

## Security boundary

This crate is not a complete network transport and is not production-ready. It does **not** implement endpoint/certificate provisioning, certificate/identity verification, network serialization for the handshake messages, key exchange, persistent storage, audio inference, or a trusted identity provider. The Quinn adapter uses QUIC/TLS through Quinn but assumes the caller has already established and authenticated the connection.

A future network adapter must use a maintained QUIC implementation with TLS 1.3 and certificate validation; use the built-in 32-byte OS-CSPRNG token generator and bounded registry (or equivalent reviewed controls); deliver tokens only over an authenticated encrypted control channel; assign participant IDs server-side; enforce authorization before accepting datagrams; and never log tokens. Do not treat this in-memory registry as a substitute for transport encryption or durable revocation.

## Roadmap

1. Production endpoint bootstrap and peer identity authorization (the current adapter wraps an already-established, authenticated connection; the loopback test uses an ephemeral test-only certificate).
2. Bind the server handshake state machine to a trusted QUIC control stream and enforce the authenticated transport identity at the connection boundary.
3. Deterministic network impairment simulator with bounded delivery scheduling and telemetry.
4. Metrics and comparison harness for semantic frames versus conventional encoded audio.
5. Persistence and operational hardening after threat-model review.

All voice/semantic processing remains a simulation until explicitly designed and reviewed as a separate, safe subsystem.
