//! Any message, of up to the largest size: COBS gives no zero byte and
//! decodes back, and the message split into frames, sent and joined again is
//! the message. This covers the long inputs and 254-byte runs the Kani
//! proofs leave out.
#![no_main]

use baohsm_proto::cobs;
use baohsm_proto::frame::{Direction, Frame, MAX_MESSAGE, MAX_WIRE, Reassembler, fragment};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let encoded = cobs::encode(data);
    assert!(!encoded.contains(&0));
    assert_eq!(cobs::decode(&encoded).expect("encoded, so decodable"), data);

    let Some((&id, body)) = data.split_first() else {
        return;
    };
    let body = &body[..body.len().min(MAX_MESSAGE)];
    let direction = if id & 1 == 0 {
        Direction::Request
    } else {
        Direction::Response
    };
    let frames = fragment(direction, u16::from(id), body).expect("not too large");
    let count = frames.len();
    let mut reassembler = Reassembler::new();
    for (n, frame) in frames.into_iter().enumerate() {
        let wire = frame.to_wire().expect("a fragment fits a frame");
        assert!(wire.len() <= MAX_WIRE);
        assert_eq!(wire.iter().position(|&b| b == 0), Some(wire.len() - 1));
        let read = Frame::from_wire(&wire).expect("written, so readable");
        match reassembler.push(read).expect("in order") {
            None => assert!(n + 1 < count),
            Some(message) => {
                assert_eq!(n + 1, count);
                assert_eq!(message.body, body);
                assert_eq!(
                    (message.direction, message.request_id),
                    (direction, u16::from(id))
                );
            }
        }
    }
});
