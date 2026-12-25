use std::convert::TryInto;

pub const MAX_PAYLOAD_LEN: usize = 4096;
const MAGIC: [u8; 4] = *b"NSTP";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 1 + 8 + 8 + 2;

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
