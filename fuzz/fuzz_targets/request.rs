//! A request body: decoding never panics, and a request that decodes
//! encodes to one that decodes the same.
#![no_main]

use baohsm_proto::message::{self, Request};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|body: &[u8]| {
    let Ok(request) = message::decode::<Request>(body) else {
        return;
    };
    let again = message::encode(&request).expect("a request that was read can be written");
    assert!(again.len() <= body.len());
    assert_eq!(
        message::decode::<Request>(&again).expect("written, so readable"),
        request
    );
});
