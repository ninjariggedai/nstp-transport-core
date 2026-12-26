use std::convert::TryInto;

pub const MAX_PAYLOAD_LEN: usize = 4096;
const MAGIC: [u8; 4] = *b"NSTP";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 1 + 8 + 8 + 2;

/// Stable bit assignments for the existing one-byte flags field; v1 wire layout is unchanged.
pub mod frame_flags {
    /// Prefer a reliable path when the transport supports one.
    pub const RELIABLE: u8 = 1 << 0;
    /// Payload is semantic/latent data rather than classical media.
    pub const SEMANTIC: u8 = 1 << 1;
    /// Two-bit priority class (0 = lowest, 3 = highest).
    pub const PRIORITY_SHIFT: u8 = 2;
    pub const PRIORITY_MASK: u8 = 0b11 << PRIORITY_SHIFT;
    pub const fn priority(flags: u8) -> u8 {
        (flags & PRIORITY_MASK) >> PRIORITY_SHIFT
    }
    /// Replace priority bits while preserving all other flag bits.
    pub const fn with_priority(flags: u8, priority: u8) -> u8 {
        (flags & !PRIORITY_MASK) | ((priority & 0b11) << PRIORITY_SHIFT)
    }
    pub const fn is_semantic(flags: u8) -> bool {
        flags & SEMANTIC != 0
    }
    pub const fn prefers_reliable(flags: u8) -> bool {
        flags & RELIABLE != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub flags: u8,
    pub sequence: u64,
    pub timestamp_micros: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    TooShort,
    BadMagic,
    UnsupportedVersion(u8),
    PayloadTooLarge(usize),
    LengthMismatch,
}

pub struct FrameCodec;

impl FrameCodec {
    pub fn encode(frame: &Frame) -> Result<Vec<u8>, FrameError> {
        if frame.payload.len() > MAX_PAYLOAD_LEN {
            return Err(FrameError::PayloadTooLarge(frame.payload.len()));
        }
        let mut out = Vec::with_capacity(HEADER_LEN + frame.payload.len());
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(frame.flags);
        out.extend_from_slice(&frame.sequence.to_be_bytes());
        out.extend_from_slice(&frame.timestamp_micros.to_be_bytes());
        out.extend_from_slice(&(frame.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&frame.payload);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Frame, FrameError> {
        if bytes.len() < HEADER_LEN {
            return Err(FrameError::TooShort);
        }
        if bytes[..4] != MAGIC {
            return Err(FrameError::BadMagic);
        }
        if bytes[4] != VERSION {
            return Err(FrameError::UnsupportedVersion(bytes[4]));
        }
        let sequence = u64::from_be_bytes(bytes[6..14].try_into().unwrap());
        let timestamp_micros = u64::from_be_bytes(bytes[14..22].try_into().unwrap());
        let payload_len = u16::from_be_bytes(bytes[22..24].try_into().unwrap()) as usize;
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(FrameError::PayloadTooLarge(payload_len));
        }
        if bytes.len() != HEADER_LEN + payload_len {
            return Err(FrameError::LengthMismatch);
        }
        Ok(Frame {
            flags: bytes[5],
            sequence,
            timestamp_micros,
            payload: bytes[HEADER_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
mod flag_tests {
    use super::frame_flags;
    #[test]
    fn priority_helpers_preserve_other_flag_bits() {
        let flags = frame_flags::RELIABLE | frame_flags::SEMANTIC;
        let updated = frame_flags::with_priority(flags, 3);
        assert_eq!(frame_flags::priority(updated), 3);
        assert!(frame_flags::is_semantic(updated));
        assert!(frame_flags::prefers_reliable(updated));
        assert_eq!(frame_flags::with_priority(updated, 7), updated);
    }
}
