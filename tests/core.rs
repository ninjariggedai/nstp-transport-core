use nstp_transport_core::{
    Frame, FrameCodec, FrameError, JitterBuffer, JitterError, ParticipantId,
    SessionError, SessionId, SessionRegistry, SessionToken,
};

#[test]
fn frame_round_trip() {
    let frame = Frame { flags: 3, sequence: 42, timestamp_micros: 1234, payload: vec![1,2,3] };
    let encoded = FrameCodec::encode(&frame).unwrap();
    assert_eq!(FrameCodec::decode(&encoded).unwrap(), frame);
}

#[test]
fn frame_rejects_truncation_and_bad_magic() {
    assert_eq!(FrameCodec::decode(&[0; 3]), Err(FrameError::TooShort));
    let mut bytes = FrameCodec::encode(&Frame {
        flags: 0, sequence: 1, timestamp_micros: 1, payload: vec![]
    }).unwrap();
    bytes[0] = 0;
    assert_eq!(FrameCodec::decode(&bytes), Err(FrameError::BadMagic));
}

#[test]
fn frame_rejects_trailing_bytes() {
    let mut bytes = FrameCodec::encode(&Frame {
        flags: 0, sequence: 1, timestamp_micros: 1, payload: vec![9]
    }).unwrap();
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
    registry.insert(SessionId(1), ParticipantId(9), SessionToken::from_bytes(token), 1).unwrap();
    assert_eq!(registry.authorize_frame(SessionId(1), ParticipantId(8), &token, 1, 2),
               Err(SessionError::Unauthorized));
    assert_eq!(registry.authorize_frame(SessionId(1), ParticipantId(9), &[8u8; 32], 1, 2),
               Err(SessionError::Unauthorized));
    registry.authorize_frame(SessionId(1), ParticipantId(9), &token, 1, 2).unwrap();
    assert_eq!(registry.authorize_frame(SessionId(1), ParticipantId(9), &token, 1, 3),
               Err(SessionError::Replay));
}

#[test]
fn session_expires_and_can_be_closed() {
    let mut registry = SessionRegistry::new(5);
    let token = [3u8; 32];
    registry.insert(SessionId(2), ParticipantId(4), SessionToken::from_bytes(token), 10).unwrap();
    assert_eq!(registry.authorize_frame(SessionId(2), ParticipantId(4), &token, 0, 16),
               Err(SessionError::Expired));
    assert_eq!(registry.remove_expired(16), 1);
    assert!(registry.is_empty());
}
