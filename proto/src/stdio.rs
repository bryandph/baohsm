//! Blocking message transfer over `std::io`.

use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;

use crate::frame::{Direction, Frame, FrameError, MAX_WIRE, Message, Reassembler, fragment};

fn invalid(err: FrameError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

/// Writes one message as one or more frames, then flushes.
pub fn write_message<W: Write>(
    writer: &mut W,
    direction: Direction,
    request_id: u16,
    body: &[u8],
) -> io::Result<()> {
    for frame in fragment(direction, request_id, body).map_err(invalid)? {
        writer.write_all(&frame.to_wire().map_err(invalid)?)?;
    }
    writer.flush()
}

/// Reads one message. Returns `None` if the stream ended before a new message
/// began.
pub fn read_message<R: BufRead>(reader: &mut R) -> io::Result<Option<Message>> {
    let mut reassembler = Reassembler::new();
    let mut started = false;
    // Big enough for the longest read below, so it never moves and leaves a
    // copy of a frame behind; zeroed when this returns.
    let mut wire = zeroize::Zeroizing::new(Vec::with_capacity(MAX_WIRE + 1));
    loop {
        wire.clear();
        // One byte over the limit, so an over-long frame is seen as such and
        // not mistaken for the end of the stream.
        let limit = MAX_WIRE as u64 + 1;
        let read = reader.by_ref().take(limit).read_until(0, &mut wire)?;
        if read == 0 && !started {
            return Ok(None);
        }
        if wire.last() != Some(&0) {
            return Err(if wire.len() > MAX_WIRE {
                io::Error::new(io::ErrorKind::InvalidData, "frame exceeds the size limit")
            } else {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "stream ended inside a message",
                )
            });
        }
        // A delimiter with nothing before it is not a frame. A host may send
        // one to close off stray bytes, or to prompt a serial stack that has
        // data waiting, so it is skipped wherever it turns up.
        if wire.len() == 1 {
            continue;
        }
        started = true;
        let frame = Frame::from_wire(&wire).map_err(invalid)?;
        if let Some(message) = reassembler.push(frame).map_err(invalid)? {
            return Ok(Some(message));
        }
    }
}

/// Where the emulated device listens and the host module connects when no
/// device path is configured: `$BAOHSM_SOCKET`, else `baohsm.sock` in
/// `$XDG_RUNTIME_DIR`, else in the system temporary directory.
pub fn default_socket_path() -> PathBuf {
    if let Some(path) = std::env::var_os("BAOHSM_SOCKET").filter(|p| !p.is_empty()) {
        return PathBuf::from(path);
    }
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("baohsm.sock")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{MAX_MESSAGE, MAX_PAYLOAD};
    use std::io::Cursor;

    #[test]
    fn stream_round_trip() {
        let bodies: [Vec<u8>; 4] = [
            vec![],
            vec![0; 5],
            vec![7; MAX_PAYLOAD * 2 + 3],
            vec![0xA5; MAX_MESSAGE],
        ];
        let mut stream = Vec::new();
        for (id, body) in bodies.iter().enumerate() {
            write_message(&mut stream, Direction::Request, id as u16, body).unwrap();
        }
        let mut reader = Cursor::new(stream);
        for (id, body) in bodies.iter().enumerate() {
            let message = read_message(&mut reader).unwrap().unwrap();
            assert_eq!(message.request_id, id as u16);
            assert_eq!(&message.body, body);
        }
        assert!(read_message(&mut reader).unwrap().is_none());
    }

    #[test]
    fn truncated_stream_is_an_error() {
        let mut stream = Vec::new();
        write_message(&mut stream, Direction::Request, 1, &[1; 2000]).unwrap();
        stream.truncate(stream.len() - 10);
        let err = read_message(&mut Cursor::new(stream)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn unbounded_frame_is_rejected() {
        let stream = vec![0x55u8; MAX_WIRE * 4];
        let err = read_message(&mut Cursor::new(stream)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn skips_bare_delimiters() {
        let mut wire = vec![0, 0];
        write_message(&mut wire, Direction::Request, 3, &vec![7; MAX_PAYLOAD + 10]).unwrap();
        // One between the two frames of the message as well.
        let first_end = wire.iter().skip(2).position(|&b| b == 0).unwrap() + 2;
        wire.insert(first_end + 1, 0);
        wire.extend_from_slice(&[0, 0]);
        let mut reader = io::BufReader::new(&wire[..]);
        let message = read_message(&mut reader).unwrap().unwrap();
        assert_eq!(
            (message.request_id, message.body.len()),
            (3, MAX_PAYLOAD + 10)
        );
        assert!(read_message(&mut reader).unwrap().is_none());
    }
}
