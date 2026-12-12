//! Request bodies sent one after another to a token with PINs, keys and a
//! backup passphrase, as the host would send them, with restarts and closed
//! links between. Nothing panics, every answer is a response, and the token
//! still answers its status afterwards.
//!
//! The input is a list of items. An item starting with 0 restarts the
//! token on its storage, 1 closes the link, and anything else is followed
//! by a two-byte little-endian length and a request body of that length.
#![no_main]

use baohsm_fuzz::{Token, slow, token};
use baohsm_proto::message::{self, Request, Response};
use libfuzzer_sys::fuzz_target;

fn answer(hsm: &mut Token, body: &[u8]) -> Response {
    let reply = hsm.handle_bytes(body);
    message::decode::<Response>(&reply).expect("every answer is a response")
}

fuzz_target!(|data: &[u8]| {
    let mut hsm = token();
    let mut rest = data;
    while let Some((&op, after)) = rest.split_first() {
        rest = after;
        match op {
            0 => hsm = baohsm_core::Hsm::new(baohsm_fuzz::Repeatable(2), hsm.into_keystore()),
            1 => hsm.link_closed(),
            _ => {
                let Some((len, after)) = rest.split_first_chunk::<2>() else {
                    return;
                };
                let len = usize::from(u16::from_le_bytes(*len)).min(after.len());
                let (body, after) = after.split_at(len);
                rest = after;
                if !slow(body) {
                    answer(&mut hsm, body);
                }
            }
        }
    }
    let status = message::encode(&Request::Status).expect("encodes");
    assert!(matches!(answer(&mut hsm, &status), Response::Status(_)));
});
