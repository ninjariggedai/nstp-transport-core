use nstp_transport_core::{
    Frame, FrameCodec, FrameError, JitterBuffer, JitterError, ParticipantId, SessionError,
    SessionId, SessionRegistry, SessionToken,
};

#[test]
fn frame_round_trip() {
    let frame = Frame {
        flags: 3,
        sequence: 42,
        timestamp_micros: 1234,
        payload: vec![1, 2, 3],
    };
    let encoded = FrameCodec::encode(&frame).unwrap();
    assert_eq!(FrameCodec::decode(&encoded).unwrap(), frame);
}

#[test]
fn frame_rejects_truncation_and_bad_magic() {
    assert_eq!(FrameCodec::decode(&[0; 3]), Err(FrameError::TooShort));
    let mut bytes = FrameCodec::encode(&Frame {
        flags: 0,
        sequence: 1,
        timestamp_micros: 1,
        payload: vec![],
    })
    .unwrap();
    bytes[0] = 0;
    assert_eq!(FrameCodec::decode(&bytes), Err(FrameError::BadMagic));
}

#[test]
fn frame_rejects_trailing_bytes() {
    let mut bytes = FrameCodec::encode(&Frame {
        flags: 0,
        sequence: 1,
        timestamp_micros: 1,
        payload: vec![9],
    })
    .unwrap();
    bytes.push(10);
    assert_eq!(FrameCodec::decode(&bytes), Err(FrameError::LengthMismatch));
}

#[test]
fn jitter_buffer_reorders_and_bounds() {
    let mut b = JitterBuffer::new(10, 2);
    b.push(11, "b").unwrap();
    assert!(b.pop_next().is_none());
    b.push(10, "a").unwrap();
    assert_eq!(b.pop_next(), Some("a"));
    assert_eq!(b.pop_next(), Some("b"));
    assert_eq!(b.push(10, "old"), Err(JitterError::TooOld(10)));
}

#[test]
fn jitter_buffer_rejects_duplicate_and_overflow() {
    let mut b = JitterBuffer::new(0, 1);
    b.push(1, "one").unwrap();
    assert_eq!(b.push(1, "duplicate"), Err(JitterError::Duplicate(1)));
    assert_eq!(b.push(2, "overflow"), Err(JitterError::Full));
}

#[test]
fn session_binds_identity_token_and_sequence() {
    let mut registry = SessionRegistry::new(100);
    let token = [7u8; 32];
    registry
        .insert(
            SessionId(1),
            ParticipantId(9),
            SessionToken::from_bytes(token),
            1,
        )
        .unwrap();
    assert_eq!(
        registry.authorize_frame(SessionId(1), ParticipantId(8), &token, 1, 2),
        Err(SessionError::Unauthorized)
    );
    assert_eq!(
        registry.authorize_frame(SessionId(1), ParticipantId(9), &[8u8; 32], 1, 2),
        Err(SessionError::Unauthorized)
    );
    registry
        .authorize_frame(SessionId(1), ParticipantId(9), &token, 1, 2)
        .unwrap();
    assert_eq!(
        registry.authorize_frame(SessionId(1), ParticipantId(9), &token, 1, 3),
        Err(SessionError::Replay)
    );
}

#[test]
fn session_expires_and_can_be_closed() {
    let mut registry = SessionRegistry::new(5);
    let token = [3u8; 32];
    registry
        .insert(
            SessionId(2),
            ParticipantId(4),
            SessionToken::from_bytes(token),
            10,
        )
        .unwrap();
    assert_eq!(
        registry.authorize_frame(SessionId(2), ParticipantId(4), &token, 0, 16),
        Err(SessionError::Expired)
    );
    assert_eq!(registry.remove_expired(16), 1);
    assert!(registry.is_empty());
}

#[test]
fn network_simulator_repeats_seeded_impairment() {
    use nstp_transport_core::{NetworkProfile, NetworkSimulator, Transmission};

    let profile_a = NetworkProfile::new(0, 25, None).unwrap();
    let profile_b = NetworkProfile::new(0, 25, None).unwrap();
    let mut a = NetworkSimulator::new(profile_a, 12345);
    let mut b = NetworkSimulator::new(profile_b, 12345);

    for tick in 0..32 {
        assert_eq!(
            a.transmit(tick * 20, vec![tick as u8]),
            b.transmit(tick * 20, vec![tick as u8])
        );
    }

    let profile = NetworkProfile::new(0, 0, None).unwrap();
    let mut no_impairment = NetworkSimulator::new(profile, 7);
    assert_eq!(
        no_impairment.transmit(100, vec![1]),
        Transmission::Scheduled {
            deliver_at: 100,
            payload: vec![1]
        }
    );
}

#[test]
fn network_simulator_models_loss_and_blackout() {
    use nstp_transport_core::{DropReason, NetworkProfile, NetworkSimulator, Transmission};

    let blackout = NetworkProfile::new(0, 0, Some((200, 450))).unwrap();
    let mut sim = NetworkSimulator::new(blackout, 99);
    assert_eq!(
        sim.transmit(250, vec![1]),
        Transmission::Dropped(DropReason::Blackout)
    );
    assert!(matches!(
        sim.transmit(451, vec![2]),
        Transmission::Scheduled { .. }
    ));

    let total_loss = NetworkProfile::new(1000, 0, None).unwrap();
    let mut lossy = NetworkSimulator::new(total_loss, 99);
    assert_eq!(
        lossy.transmit(0, vec![3]),
        Transmission::Dropped(DropReason::RandomLoss)
    );
}

#[test]
fn network_profile_rejects_invalid_ranges() {
    use nstp_transport_core::{NetworkProfile, ProfileError};
    assert!(matches!(
        NetworkProfile::new(1001, 0, None),
        Err(ProfileError::LossOutOfRange)
    ));
    assert!(matches!(
        NetworkProfile::new(0, 0, Some((9, 2))),
        Err(ProfileError::InvalidBlackout)
    ));
    assert!(matches!(
        NetworkProfile::new(0, 60001, None),
        Err(ProfileError::JitterOutOfRange)
    ));
}

#[test]
fn network_emulator_delivers_in_due_time_order_and_tracks_metrics() {
    use nstp_transport_core::{NetworkEmulator, NetworkProfile, NetworkSimulator};
    let simulator = NetworkSimulator::new(NetworkProfile::new(0, 0, None).unwrap(), 5);
    let mut link = NetworkEmulator::new(simulator, 4);
    link.send(20, vec![2, 2]).unwrap();
    link.send(10, vec![1]).unwrap();
    assert!(link.poll_due(9).is_empty());
    let due = link.poll_due(20);
    assert_eq!(
        due.iter().map(|d| d.payload.clone()).collect::<Vec<_>>(),
        vec![vec![1], vec![2, 2]]
    );
    assert_eq!(link.stats().attempted, 2);
    assert_eq!(link.stats().delivered, 2);
    assert_eq!(link.stats().delivered_bytes, 3);
    assert_eq!(link.pending_len(), 0);
}

#[test]
fn network_emulator_bounds_pending_queue() {
    use nstp_transport_core::{EnqueueError, NetworkEmulator, NetworkProfile, NetworkSimulator};
    let simulator = NetworkSimulator::new(NetworkProfile::new(0, 0, None).unwrap(), 11);
    let mut link = NetworkEmulator::new(simulator, 1);
    link.send(0, vec![1]).unwrap();
    assert_eq!(link.send(1, vec![2]), Err(EnqueueError::QueueFull));
    assert_eq!(link.stats().rejected_queue_full, 1);
    assert_eq!(link.pending_len(), 1);
}

#[test]
fn two_peer_harness_exchanges_frames_bidirectionally() {
    use nstp_transport_core::TwoPeerHarness;
    let mut peers = TwoPeerHarness::new(8);
    peers.alice_send(20_000, vec![1, 2, 3]).unwrap();
    peers.bob_send(21_000, vec![4, 5]).unwrap();

    let at_bob = peers.bob.pop_received().unwrap();
    assert_eq!(at_bob.sequence, 0);
    assert_eq!(at_bob.timestamp_micros, 20_000);
    assert_eq!(at_bob.payload, vec![1, 2, 3]);

    let at_alice = peers.alice.pop_received().unwrap();
    assert_eq!(at_alice.sequence, 0);
    assert_eq!(at_alice.timestamp_micros, 21_000);
    assert_eq!(at_alice.payload, vec![4, 5]);
}

#[test]
fn two_peer_endpoint_holds_out_of_order_frames_until_gap_is_skipped() {
    use nstp_transport_core::{Frame, FrameCodec, PeerEndpoint};
    let mut receiver = PeerEndpoint::new(0, 4);
    let second = FrameCodec::encode(&Frame {
        flags: 0,
        sequence: 1,
        timestamp_micros: 20,
        payload: vec![2],
    })
    .unwrap();
    let first = FrameCodec::encode(&Frame {
        flags: 0,
        sequence: 0,
        timestamp_micros: 10,
        payload: vec![1],
    })
    .unwrap();
    receiver.receive(&second).unwrap();
    assert!(receiver.pop_received().is_none());
    receiver.receive(&first).unwrap();
    assert_eq!(receiver.pop_received().unwrap().payload, vec![1]);
    assert_eq!(receiver.pop_received().unwrap().payload, vec![2]);
}

#[test]
fn session_replay_window_accepts_reordering_once_and_rejects_old_frames() {
    let mut registry = SessionRegistry::new(100);
    let token = [5u8; 32];
    registry
        .insert(
            SessionId(11),
            ParticipantId(11),
            SessionToken::from_bytes(token),
            0,
        )
        .unwrap();
    let mut accept =
        |sequence| registry.authorize_frame(SessionId(11), ParticipantId(11), &token, sequence, 1);
    assert_eq!(accept(200), Ok(()));
    assert_eq!(accept(199), Ok(()));
    assert_eq!(accept(199), Err(SessionError::Replay));
    assert_eq!(accept(200), Err(SessionError::Replay));
    assert_eq!(accept(73), Ok(())); // 127 behind remains in the 128-frame window.
    assert_eq!(accept(72), Err(SessionError::Replay)); // 128 behind is too old.
    assert_eq!(accept(201), Ok(()));
    assert_eq!(accept(199), Err(SessionError::Replay));
    assert_eq!(accept(10_000), Ok(())); // Large forward jumps reset the bitmap safely.
    assert_eq!(accept(9_999), Ok(()));
    assert_eq!(accept(10_000), Err(SessionError::Replay));
}

#[test]
fn full_jitter_buffer_reserves_recovery_slot_for_awaited_frame() {
    let mut buffer = JitterBuffer::new(0, 2);
    buffer.push(1, "one").unwrap();
    buffer.push(2, "two").unwrap();
    assert_eq!(buffer.push(3, "three"), Err(JitterError::Full));
    buffer.push(0, "zero").unwrap();
    assert_eq!(buffer.pop_next(), Some("zero"));
    assert_eq!(buffer.pop_next(), Some("one"));
    assert_eq!(buffer.pop_next(), Some("two"));
}

#[test]
fn jitter_skip_does_not_discard_an_arrived_frame() {
    let mut buffer = JitterBuffer::new(0, 1);
    buffer.push(0, "ready").unwrap();
    buffer.advance_missing();
    assert_eq!(buffer.pop_next(), Some("ready"));
    assert_eq!(buffer.pending_len(), 0);
}

#[test]
fn failed_handshake_session_can_be_revoked_immediately() {
    let mut registry = SessionRegistry::new(60);
    registry
        .insert(
            SessionId(99),
            ParticipantId(99),
            SessionToken::from_bytes([9; 32]),
            0,
        )
        .unwrap();
    assert_eq!(registry.revoke(SessionId(99)), Ok(()));
    assert_eq!(
        registry.revoke(SessionId(99)),
        Err(SessionError::UnknownSession)
    );
    assert!(registry.is_empty());
}

#[test]
fn jitter_buffer_reports_sequence_exhaustion_without_wrapping() {
    let mut buffer = JitterBuffer::new(u64::MAX, 1);
    buffer.push(u64::MAX, "last").unwrap();
    assert_eq!(buffer.pop_next(), Some("last"));
    assert!(buffer.is_exhausted());
    assert_eq!(buffer.pop_next(), None);
    assert_eq!(
        buffer.push(u64::MAX, "wrapped"),
        Err(JitterError::SequenceExhausted)
    );

    let mut skipped = JitterBuffer::<()>::new(u64::MAX, 1);
    skipped.advance_missing();
    assert!(skipped.is_exhausted());
    assert_eq!(
        skipped.push(u64::MAX, ()),
        Err(JitterError::SequenceExhausted)
    );
}
