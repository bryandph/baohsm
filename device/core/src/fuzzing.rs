//! Hooks for the fuzz targets in `fuzz/`, built only with the `fuzzing`
//! feature.
//!
//! What the device reads back from storage, and what a backup holds, sits
//! behind encryption that random bytes never get through. These hooks put
//! chosen bytes behind it, so that the code that reads what is inside is
//! fuzzed too, and count the Argon2id work done, so that a target can bound
//! it.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use baohsm_proto::message::{ErrorCode, KeyKind, ObjectInfo, Usage};
use zeroize::Zeroizing;

use crate::objects::{self, ObjectStore};
use crate::platform::MemoryKeyStore;
use crate::rsa_engine::NoEngine;
use crate::{backup, store};

/// The most Argon2id work, in KiB times passes, a backup may ask for.
pub const MAX_BACKUP_WORK: u64 = backup::MAX_WORK;
/// The Argon2id work of a passphrase this firmware sets.
pub const OWN_WORK: u64 = backup::MEMORY_KIB as u64 * backup::PASSES as u64;

static WORK: AtomicU64 = AtomicU64::new(0);

/// Counts an Argon2id derivation.
pub(crate) fn spend(memory: u32, passes: u32) {
    WORK.fetch_add(u64::from(memory) * u64::from(passes), Ordering::Relaxed);
}

/// The Argon2id work done since the last call, in KiB times passes.
pub fn take_work() -> u64 {
    WORK.swap(0, Ordering::Relaxed)
}

/// Stores `data` as the token record, as the device does.
pub fn save_token_record(keystore: &mut MemoryKeyStore, sequence: u32, data: &[u8]) -> bool {
    store::save(keystore, sequence, data).is_ok()
}

/// The token record storage holds, with its sequence number.
pub fn token_record(keystore: &mut MemoryKeyStore) -> Option<(u32, Vec<u8>)> {
    let loaded = store::load(keystore).ok()??;
    Some((loaded.sequence, loaded.data.to_vec()))
}

/// The first slot of the key blocks, and the bytes in a block.
pub const KEY_SLOTS_FROM: usize = store::SLOTS_USED;
pub const BLOCK_LEN: usize = objects::OBJECT_SLOTS * 32;

/// The length of a key's secret.
pub fn secret_len(kind: KeyKind) -> usize {
    objects::secret_len(kind)
}

/// A key record, before it is sealed.
pub fn key_record(
    handle: u32,
    kind: KeyKind,
    label: &str,
    key_id: &[u8],
    usage: Usage,
    secret: &[u8],
) -> Vec<u8> {
    objects::encode_record(handle, kind, label, key_id, usage, secret)
}

/// `plain` sealed under `key` as a stored key record is: length, nonce and
/// ciphertext. It goes at the start of a block.
pub fn seal_key_record(key: &[u8; 32], nonce: [u8; 12], plain: &[u8]) -> Vec<u8> {
    let sealed = Aes256Gcm::new_from_slice(key)
        .expect("a 32-byte key")
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain,
                aad: objects::RECORD_AAD,
            },
        )
        .expect("sealing does not fail");
    let len = (nonce.len() + sealed.len()) as u16;
    let mut bytes = len.to_le_bytes().to_vec();
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&sealed);
    bytes
}

/// Indexes the keys in `keystore` under `key`, as a login does, and reads
/// each one's secret back. Then makes a key in the room that is left, and
/// indexes again. Returns the keys before and after.
pub fn index_and_add(
    keystore: &mut MemoryKeyStore,
    key: &[u8; 32],
) -> Result<(Vec<ObjectInfo>, Vec<ObjectInfo>), ErrorCode> {
    let key = Zeroizing::new(*key);
    let mut store = ObjectStore::new(keystore, store::SLOTS_USED);
    store.unlock(keystore, &key, &mut NoEngine)?;
    let before = listing(&store)?;
    for info in &before {
        store.secret(keystore, &key, info.handle)?;
    }

    let kind = KeyKind::Ed25519;
    let secret = [7u8; 32];
    let handle = before.iter().map(|info| info.handle).max().unwrap_or(0) + 1;
    if store.has_room([(kind, 3, 0)]) {
        let info = ObjectInfo {
            handle,
            kind,
            label: "new".into(),
            key_id: Vec::new(),
            usage: Usage {
                sign: true,
                ..Usage::default()
            },
            public: objects::public_part(kind, &secret).ok_or(ErrorCode::Device)?,
        };
        store.create(keystore, &key, [9; 12], info, &secret)?;
    }

    let mut again = ObjectStore::new(keystore, store::SLOTS_USED);
    again.unlock(keystore, &key, &mut NoEngine)?;
    let after = listing(&again)?;
    Ok((before, after))
}

fn listing(store: &ObjectStore) -> Result<Vec<ObjectInfo>, ErrorCode> {
    store
        .handles()
        .into_iter()
        .map(|handle| store.get(handle).cloned())
        .collect()
}

/// A backup of `plain`, which would be its contents, sealed under
/// `passphrase` at the given cost.
pub fn seal_backup(
    passphrase: &[u8],
    memory: u32,
    passes: u32,
    salt: [u8; backup::SALT_LEN],
    nonce: [u8; backup::NONCE_LEN],
    plain: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    let key = backup::BackupKey::derive(passphrase, memory, passes, salt)?;
    backup::seal_bytes(&key, nonce, plain)
}

/// The contents of a backup, before sealing: `postcard` of the handle last
/// given out and each key.
pub fn backup_contents(last_handle: u32, keys: &[(u32, KeyKind, Usage, &[u8])]) -> Vec<u8> {
    let contents = backup::Contents {
        last_handle,
        keys: keys
            .iter()
            .map(|&(handle, kind, usage, secret)| backup::Entry {
                handle,
                kind,
                label: "restored".into(),
                key_id: Vec::new(),
                usage,
                secret: secret.to_vec(),
            })
            .collect(),
    };
    postcard::to_allocvec(&contents).expect("encodes")
}
