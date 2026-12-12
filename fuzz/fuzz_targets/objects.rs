//! The key blocks as storage gives them back, under a known token key.
//! Blocks hold any bytes, or key records of any handle, kind and secret,
//! sealed as the device seals them, or any bytes sealed so. Indexing them
//! never panics or lists a handle twice, every key listed can be read, and
//! a key made in the room left takes no key's place.
#![no_main]

use arbitrary::Arbitrary;
use baohsm_core::fuzzing::{
    BLOCK_LEN, KEY_SLOTS_FROM, index_and_add, key_record, seal_key_record, secret_len,
};
use baohsm_core::{KeyStore, MemoryKeyStore};
use baohsm_proto::message::{KeyKind, Usage};
use libfuzzer_sys::fuzz_target;

const KEY: [u8; 32] = [0x42; 32];
const KINDS: [KeyKind; 7] = [
    KeyKind::Ed25519,
    KeyKind::EcP384,
    KeyKind::EcP521,
    KeyKind::MlDsa44,
    KeyKind::Aes256,
    KeyKind::Rsa3072,
    KeyKind::RetiredEcP256,
];

#[derive(Arbitrary, Debug)]
enum Contents {
    Raw(Vec<u8>),
    Record {
        handle: u8,
        kind: u8,
        label: String,
        secret: u8,
        sign: bool,
    },
    Sealed(Vec<u8>),
}

#[derive(Arbitrary, Debug)]
struct Block {
    at: u8,
    nonce: u8,
    contents: Contents,
}

fuzz_target!(|blocks: Vec<Block>| {
    let mut keystore = MemoryKeyStore::new();
    let extents = (keystore.slot_count() - KEY_SLOTS_FROM) / (BLOCK_LEN / 32);
    for block in blocks {
        let bytes = match block.contents {
            Contents::Raw(bytes) => bytes,
            Contents::Record {
                handle,
                kind,
                label,
                secret,
                sign,
            } => {
                let kind = KINDS[usize::from(kind) % KINDS.len()];
                let usage = Usage {
                    sign,
                    encrypt: !sign,
                    ..Usage::default()
                };
                let secret = vec![secret; secret_len(kind)];
                let plain = key_record(u32::from(handle % 8), kind, &label, &[], usage, &secret);
                seal_key_record(&KEY, [block.nonce; 12], &plain)
            }
            Contents::Sealed(plain) => seal_key_record(&KEY, [block.nonce; 12], &plain),
        };
        let first = KEY_SLOTS_FROM + usize::from(block.at) % extents * (BLOCK_LEN / 32);
        for (n, chunk) in bytes.chunks(32).enumerate() {
            let Some(slot) = (first + n < keystore.slot_count()).then_some(first + n) else {
                break;
            };
            let mut data = [0u8; 32];
            data[..chunk.len()].copy_from_slice(chunk);
            keystore.write_slot(slot, &data).unwrap();
        }
    }

    let Ok((before, after)) = index_and_add(&mut keystore, &KEY) else {
        return;
    };
    let mut handles: Vec<u32> = before.iter().map(|info| info.handle).collect();
    handles.sort_unstable();
    let count = handles.len();
    handles.dedup();
    assert_eq!(handles.len(), count, "a handle is listed twice: {before:?}");
    for info in &before {
        assert!(
            after.contains(info),
            "{} is gone after a key was made",
            info.handle
        );
    }
    assert!(after.len() <= before.len() + 1);
});
