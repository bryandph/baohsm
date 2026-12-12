//! Frames in any order: the reassembler never panics, never holds more than
//! a message's worth, and gives back exactly what the frames of a message
//! carried.
#![no_main]

use arbitrary::Arbitrary;
use baohsm_proto::frame::{Direction, Frame, MAX_MESSAGE, MAX_PAYLOAD, Reassembler};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Piece {
    response: bool,
    more: bool,
    /// Few ids and sequence numbers, so that frames often fit together.
    request_id: u8,
    sequence: u8,
    len: u16,
    fill: u8,
}

fuzz_target!(|pieces: Vec<Piece>| {
    let mut reassembler = Reassembler::new();
    // What the frames since the reassembler last started carried.
    let mut carried: Vec<u8> = Vec::new();
    for piece in pieces {
        let payload = vec![piece.fill; usize::from(piece.len) % (MAX_PAYLOAD + 1)];
        let frame = Frame {
            direction: if piece.response {
                Direction::Response
            } else {
                Direction::Request
            },
            more: piece.more,
            request_id: u16::from(piece.request_id % 4),
            sequence: u16::from(piece.sequence % 32),
            payload: payload.clone(),
        };
        let direction = frame.direction;
        let request_id = frame.request_id;
        match reassembler.push(frame) {
            Ok(None) => carried.extend_from_slice(&payload),
            Ok(Some(message)) => {
                carried.extend_from_slice(&payload);
                assert!(message.body.len() <= MAX_MESSAGE);
                assert_eq!(message.body, carried);
                assert_eq!(
                    (message.direction, message.request_id),
                    (direction, request_id)
                );
                carried.clear();
            }
            Err(_) => carried.clear(),
        }
        assert!(carried.len() <= MAX_MESSAGE);
    }
});
