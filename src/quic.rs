//! QUIC adapter primitives for an already-authenticated Quinn connection.
//!
//! The caller is responsible for constructing the Quinn endpoint with trusted
//! certificate validation and for authenticating/authorizing the peer before
//! exposing this adapter to application code.

use bytes::Bytes;
use quinn::{Connection, RecvStream, SendStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{Frame, FrameCodec, FrameError, MAX_PAYLOAD_LEN};

/// Maximum encoded NSTP frame size (24-byte header plus maximum payload).
pub const MAX_ENCODED_FRAME_LEN: usize = 24 + MAX_PAYLOAD_LEN;
/// Maximum reliable control message accepted by this adapter.
pub const MAX_CONTROL_MESSAGE_LEN: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicTransportError {
    Transport(String),
    Io(String),
    Frame(FrameError),
    DatagramUnsupported,
    DatagramTooLarge { actual: usize, maximum: usize },
    ControlMessageTooLarge(usize),
}

impl From<FrameError> for QuicTransportError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

/// NSTP data-plane/control-plane operations over an established Quinn connection.
#[derive(Clone)]
pub struct QuicPeer {
    connection: Connection,
}

impl QuicPeer {
    /// Wrap an established connection. Authentication policy belongs to the
    /// endpoint setup and must be completed before calling this constructor.
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    /// Open a bidirectional reliable stream for length-delimited control messages.
    pub async fn open_control_stream(&self) -> Result<ControlStream, QuicTransportError> {
        let (send, receive) = self.connection.open_bi().await
            .map_err(|error| QuicTransportError::Transport(error.to_string()))?;
        Ok(ControlStream { send, receive })
    }

    /// Accept the peer's reliable control stream.
    pub async fn accept_control_stream(&self) -> Result<ControlStream, QuicTransportError> {
        let (send, receive) = self.connection.accept_bi().await
            .map_err(|error| QuicTransportError::Transport(error.to_string()))?;
        Ok(ControlStream { send, receive })
    }

    /// Send one encoded NSTP frame as a single unreliable QUIC datagram.
    /// Frames are never fragmented; callers should keep payloads small.
    pub fn send_frame(&self, frame: &Frame) -> Result<(), QuicTransportError> {
        let encoded = FrameCodec::encode(frame)?;
        let maximum = self.connection.max_datagram_size()
            .ok_or(QuicTransportError::DatagramUnsupported)?;
        if encoded.len() > maximum {
            return Err(QuicTransportError::DatagramTooLarge {
                actual: encoded.len(),
                maximum,
            });
        }
        self.connection.send_datagram(Bytes::from(encoded))
            .map_err(|error| QuicTransportError::Transport(error.to_string()))
    }

    /// Receive and decode one unreliable QUIC datagram.
    pub async fn receive_frame(&self) -> Result<Frame, QuicTransportError> {
        let datagram = self.connection.read_datagram().await
            .map_err(|error| QuicTransportError::Transport(error.to_string()))?;
        if datagram.len() > MAX_ENCODED_FRAME_LEN {
            return Err(QuicTransportError::DatagramTooLarge {
                actual: datagram.len(),
                maximum: MAX_ENCODED_FRAME_LEN,
            });
        }
        Ok(FrameCodec::decode(&datagram)?)
    }

    /// Close the underlying QUIC connection with an application code.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.connection.close(code.into(), reason);
    }
}

/// A reliable, ordered control channel. Each message is prefixed by a
/// big-endian u32 length and bounded before allocation.
pub struct ControlStream {
    send: SendStream,
    receive: RecvStream,
}

impl ControlStream {
    pub async fn send_message(&mut self, message: &[u8]) -> Result<(), QuicTransportError> {
        if message.len() > MAX_CONTROL_MESSAGE_LEN {
            return Err(QuicTransportError::ControlMessageTooLarge(message.len()));
        }
        let length = u32::try_from(message.len())
            .map_err(|_| QuicTransportError::ControlMessageTooLarge(message.len()))?;
        self.send.write_all(&length.to_be_bytes()).await
            .map_err(|error| QuicTransportError::Io(error.to_string()))?;
        self.send.write_all(message).await
            .map_err(|error| QuicTransportError::Io(error.to_string()))?;
        Ok(())
    }

    pub async fn receive_message(&mut self) -> Result<Vec<u8>, QuicTransportError> {
        let mut prefix = [0u8; 4];
        self.receive.read_exact(&mut prefix).await
            .map_err(|error| QuicTransportError::Io(error.to_string()))?;
        let length = u32::from_be_bytes(prefix) as usize;
        if length > MAX_CONTROL_MESSAGE_LEN {
            return Err(QuicTransportError::ControlMessageTooLarge(length));
        }
        let mut message = vec![0u8; length];
        self.receive.read_exact(&mut message).await
            .map_err(|error| QuicTransportError::Io(error.to_string()))?;
        Ok(message)
    }

    pub async fn finish(&mut self) -> Result<(), QuicTransportError> {
        self.send.finish()
            .map_err(|error| QuicTransportError::Transport(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_CONTROL_MESSAGE_LEN, MAX_ENCODED_FRAME_LEN};

    #[test]
    fn frame_bound_matches_codec_header_and_payload_limits() {
        assert_eq!(MAX_ENCODED_FRAME_LEN, 24 + 4096);
    }

    #[test]
    fn control_message_limit_is_bounded() {
        assert_eq!(MAX_CONTROL_MESSAGE_LEN, 16 * 1024);
    }
}
