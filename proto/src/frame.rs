//! Frames: the unit that crosses the transport.
//!
//! Before COBS encoding a frame is
//!
//! ```text
//! version (1) | flags (1) | request id (2, LE) | sequence (2, LE) | payload | CRC-32 (4, LE)
//! ```
//!
//! A message larger than [`MAX_PAYLOAD`] is split across frames that share a
//! request id and count up from sequence zero. Every frame but the last has
//! the `more` flag set.

use alloc::vec::Vec;
use core::fmt;

use crate::cobs;

/// Protocol version carried in every frame.
pub const VERSION: u8 = 1;
/// Largest payload of one frame. Keeps an encoded frame under 1,024 bytes.
pub const MAX_PAYLOAD: usize = 768;
/// Largest reassembled message.
pub const MAX_MESSAGE: usize = 16 * 1024;
/// Upper bound on one encoded frame, including the delimiter.
pub const MAX_WIRE: usize = 1024;

const HEADER_LEN: usize = 6;
const CRC_LEN: usize = 4;
const FLAG_RESPONSE: u8 = 0b01;
const FLAG_MORE: u8 = 0b10;

/// Which way a frame is travelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
}

/// One frame. Its payload is zeroed when it is dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub direction: Direction,
    pub more: bool,
    pub request_id: u16,
    pub sequence: u16,
    pub payload: Vec<u8>,
}

impl Drop for Frame {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.payload);
    }
}

/// A complete message, after reassembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub direction: Direction,
    pub request_id: u16,
    pub body: Vec<u8>,
}

/// Why a frame or a sequence of frames was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Not valid COBS.
    Encoding,
    /// Shorter than a header and checksum.
    TooShort,
    /// A protocol version this code does not speak.
    Version(u8),
    /// Reserved flag bits were set.
    Flags(u8),
    /// The checksum did not match.
    Checksum,
    /// The payload exceeds [`MAX_PAYLOAD`].
    PayloadTooLarge,
    /// A fragment arrived out of order or from a different message.
    Sequence,
    /// The message exceeds [`MAX_MESSAGE`].
    MessageTooLarge,
    /// A fragment with more to follow carried nothing.
    EmptyFragment,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encoding => f.write_str("frame is not valid COBS"),
            Self::TooShort => f.write_str("frame is too short"),
            Self::Version(v) => write!(f, "unsupported protocol version {v}"),
            Self::Flags(b) => write!(f, "reserved flag bits set: {b:#04x}"),
            Self::Checksum => f.write_str("frame checksum mismatch"),
            Self::PayloadTooLarge => f.write_str("frame payload too large"),
            Self::Sequence => f.write_str("fragment out of sequence"),
            Self::MessageTooLarge => f.write_str("message too large"),
            Self::EmptyFragment => f.write_str("empty fragment with more to follow"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for FrameError {}

impl Frame {
    /// Encodes the frame for the wire, including the trailing zero delimiter.
    pub fn to_wire(&self) -> Result<Vec<u8>, FrameError> {
        if self.payload.len() > MAX_PAYLOAD {
            return Err(FrameError::PayloadTooLarge);
        }
        let mut flags = 0;
        if self.direction == Direction::Response {
            flags |= FLAG_RESPONSE;
        }
        if self.more {
            flags |= FLAG_MORE;
        }
        // A request can carry a PIN, so the bytes before encoding are zeroed.
        // Sized to fit, so it never moves and leaves a copy.
        let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(
            HEADER_LEN + self.payload.len() + CRC_LEN,
        ));
        raw.push(VERSION);
        raw.push(flags);
        raw.extend_from_slice(&self.request_id.to_le_bytes());
        raw.extend_from_slice(&self.sequence.to_le_bytes());
        raw.extend_from_slice(&self.payload);
        let crc = crc32fast::hash(&raw);
        raw.extend_from_slice(&crc.to_le_bytes());

        let mut wire = cobs::encode(&raw);
        wire.push(0);
        Ok(wire)
    }

    /// Decodes one frame. A single trailing zero delimiter is accepted.
    pub fn from_wire(wire: &[u8]) -> Result<Self, FrameError> {
        let wire = wire.strip_suffix(&[0]).unwrap_or(wire);
        // A frame can carry a PIN or a key, so its decoded bytes are zeroed.
        let raw = zeroize::Zeroizing::new(cobs::decode(wire).map_err(|_| FrameError::Encoding)?);
        if raw.len() < HEADER_LEN + CRC_LEN {
            return Err(FrameError::TooShort);
        }
        let (body, crc) = raw.split_at(raw.len() - CRC_LEN);
        let crc = u32::from_le_bytes([crc[0], crc[1], crc[2], crc[3]]);
        if crc32fast::hash(body) != crc {
            return Err(FrameError::Checksum);
        }
        if body[0] != VERSION {
            return Err(FrameError::Version(body[0]));
        }
        let flags = body[1];
        if flags & !(FLAG_RESPONSE | FLAG_MORE) != 0 {
            return Err(FrameError::Flags(flags));
        }
        let payload = &body[HEADER_LEN..];
        if payload.len() > MAX_PAYLOAD {
            return Err(FrameError::PayloadTooLarge);
        }
        Ok(Self {
            direction: if flags & FLAG_RESPONSE != 0 {
                Direction::Response
            } else {
                Direction::Request
            },
            more: flags & FLAG_MORE != 0,
            request_id: u16::from_le_bytes([body[2], body[3]]),
            sequence: u16::from_le_bytes([body[4], body[5]]),
            payload: payload.to_vec(),
        })
    }
}

/// Splits a message body into frames.
pub fn fragment(
    direction: Direction,
    request_id: u16,
    body: &[u8],
) -> Result<Vec<Frame>, FrameError> {
    if body.len() > MAX_MESSAGE {
        return Err(FrameError::MessageTooLarge);
    }
    let count = body.len().div_ceil(MAX_PAYLOAD).max(1);
    let mut chunks = body.chunks(MAX_PAYLOAD);
    Ok((0..count)
        .map(|i| Frame {
            direction,
            more: i + 1 < count,
            request_id,
            sequence: i as u16,
            payload: chunks.next().unwrap_or(&[]).to_vec(),
        })
        .collect())
}

/// Joins frames back into a message. The part of a message gathered so far
/// is zeroed when it is dropped or given up, and when it moves to a larger
/// buffer.
#[derive(Debug, Default)]
pub struct Reassembler {
    current: Option<(Direction, u16)>,
    next_sequence: u16,
    body: Vec<u8>,
}

impl Drop for Reassembler {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.body);
    }
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a frame. Returns the message once its last frame arrives. After an
    /// error the reassembler is reset and ready for a new message.
    pub fn push(&mut self, frame: Frame) -> Result<Option<Message>, FrameError> {
        let result = self.push_inner(frame);
        if !matches!(result, Ok(None)) {
            self.current = None;
            self.next_sequence = 0;
            zeroize::Zeroize::zeroize(&mut self.body);
            self.body = Vec::new();
        }
        result
    }

    fn push_inner(&mut self, frame: Frame) -> Result<Option<Message>, FrameError> {
        let key = (frame.direction, frame.request_id);
        match self.current {
            None if frame.sequence == 0 => self.current = Some(key),
            Some(current) if current == key && frame.sequence == self.next_sequence => {}
            _ => return Err(FrameError::Sequence),
        }
        // A sender has no reason to split off nothing, and frames that add
        // nothing would let a message go on without end.
        if frame.more && frame.payload.is_empty() {
            return Err(FrameError::EmptyFragment);
        }
        if self.body.len() + frame.payload.len() > MAX_MESSAGE {
            return Err(FrameError::MessageTooLarge);
        }
        let needed = self.body.len() + frame.payload.len();
        if needed > self.body.capacity() {
            let mut larger =
                Vec::with_capacity(needed.max(2 * self.body.capacity()).min(MAX_MESSAGE));
            larger.extend_from_slice(&self.body);
            zeroize::Zeroize::zeroize(&mut self.body);
            self.body = larger;
        }
        self.body.extend_from_slice(&frame.payload);
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(FrameError::Sequence)?;
        if frame.more {
            return Ok(None);
        }
        Ok(Some(Message {
            direction: frame.direction,
            request_id: frame.request_id,
            body: core::mem::take(&mut self.body),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn frame(payload: Vec<u8>) -> Frame {
        Frame {
            direction: Direction::Response,
            more: false,
            request_id: 0xBEEF,
            sequence: 0,
            payload,
        }
    }

    #[test]
    fn wire_round_trip() {
        for payload in [
            vec![],
            vec![0; 16],
            (0..=255).collect(),
            vec![0xFF; MAX_PAYLOAD],
        ] {
            let original = frame(payload);
            let wire = original.to_wire().unwrap();
            assert!(wire.len() <= MAX_WIRE);
            assert_eq!(wire.last(), Some(&0));
            assert_eq!(wire.iter().filter(|&&b| b == 0).count(), 1);
            assert_eq!(Frame::from_wire(&wire).unwrap(), original);
        }
    }

    #[test]
    fn rejects_oversized_payload() {
        let big = frame(vec![1; MAX_PAYLOAD + 1]);
        assert_eq!(big.to_wire(), Err(FrameError::PayloadTooLarge));
    }

    #[test]
    fn detects_corruption() {
        let mut wire = frame(vec![1, 2, 3, 4]).to_wire().unwrap();
        wire[4] ^= 0x10;
        assert!(Frame::from_wire(&wire).is_err());
        assert_eq!(Frame::from_wire(&[0x02, 0x01]), Err(FrameError::TooShort));
    }

    #[test]
    fn rejects_other_versions() {
        let mut raw = vec![VERSION + 1, 0, 0, 0, 0, 0];
        let crc = crc32fast::hash(&raw);
        raw.extend_from_slice(&crc.to_le_bytes());
        let wire = cobs::encode(&raw);
        assert_eq!(
            Frame::from_wire(&wire),
            Err(FrameError::Version(VERSION + 1))
        );
    }

    #[test]
    fn fragments_and_reassembles() {
        for len in [0, 1, MAX_PAYLOAD, MAX_PAYLOAD + 1, 3309, MAX_MESSAGE] {
            let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let frames = fragment(Direction::Request, 7, &body).unwrap();
            assert_eq!(frames.len(), len.div_ceil(MAX_PAYLOAD).max(1));
            let mut reassembler = Reassembler::new();
            let mut message = None;
            for f in frames {
                assert!(message.is_none());
                let wire = f.to_wire().unwrap();
                message = reassembler.push(Frame::from_wire(&wire).unwrap()).unwrap();
            }
            let message = message.expect("last frame completes the message");
            assert_eq!(message.direction, Direction::Request);
            assert_eq!(message.request_id, 7);
            assert_eq!(message.body, body);
        }
        assert_eq!(
            fragment(Direction::Request, 0, &vec![0; MAX_MESSAGE + 1]),
            Err(FrameError::MessageTooLarge)
        );
    }

    #[test]
    fn rejects_out_of_order_fragments() {
        let body = vec![9; MAX_PAYLOAD * 3];
        let frames = fragment(Direction::Request, 1, &body).unwrap();
        let mut reassembler = Reassembler::new();
        assert_eq!(
            reassembler.push(frames[1].clone()),
            Err(FrameError::Sequence)
        );
        assert_eq!(reassembler.push(frames[0].clone()), Ok(None));
        assert_eq!(
            reassembler.push(frames[2].clone()),
            Err(FrameError::Sequence)
        );

        // A different request id mid-message is also rejected, and the
        // reassembler recovers for the next message.
        assert_eq!(reassembler.push(frames[0].clone()), Ok(None));
        let mut other = frames[1].clone();
        other.request_id = 2;
        assert_eq!(reassembler.push(other), Err(FrameError::Sequence));
        let single = fragment(Direction::Request, 3, b"ok").unwrap().remove(0);
        assert_eq!(reassembler.push(single).unwrap().unwrap().body, b"ok");
    }

    #[test]
    fn rejects_an_empty_fragment_with_more_to_follow() {
        let mut reassembler = Reassembler::new();
        let mut empty = frame(vec![]);
        empty.more = true;
        assert_eq!(
            reassembler.push(empty.clone()),
            Err(FrameError::EmptyFragment)
        );
        // Mid-message as well, and the reassembler recovers afterwards.
        let frames = fragment(Direction::Response, 0xBEEF, &[9; MAX_PAYLOAD + 1]).unwrap();
        assert_eq!(reassembler.push(frames[0].clone()), Ok(None));
        empty.sequence = 1;
        assert_eq!(reassembler.push(empty), Err(FrameError::EmptyFragment));
        // An empty message is one frame with nothing after it.
        let message = reassembler.push(frame(vec![])).unwrap().unwrap();
        assert!(message.body.is_empty());
    }
}
