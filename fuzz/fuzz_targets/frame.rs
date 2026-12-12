//! A frame off the wire: decoding never panics, and a frame that decodes
//! encodes back to one that decodes the same.
#![no_main]

use baohsm_proto::frame::{Frame, MAX_PAYLOAD, MAX_WIRE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|wire: &[u8]| {
    let Ok(frame) = Frame::from_wire(wire) else {
        return;
    };
    assert!(frame.payload.len() <= MAX_PAYLOAD);
    let again = frame
        .to_wire()
        .expect("a frame that was read can be written");
    assert!(again.len() <= MAX_WIRE);
    assert_eq!(
        Frame::from_wire(&again).expect("written, so readable"),
        frame
    );
});
