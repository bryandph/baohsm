//! The keys the token holds.
//!
//! Each key is one record in its own run of storage slots, encrypted under
//! the token key. A record is written once and never changed in place: it is
//! created whole and destroyed by overwriting its slots. A run of slots that
//! holds data which does not decrypt is therefore a creation or destruction
//! that power loss cut short, and is treated as free. In the first case the
//! host never got an answer; in the second the key was meant to go.
//!
//! The token key is only available once a PIN has been given, so nothing
//! here can be read, listed or counted before the first login. The index is
//! built then. It holds only what describes a key, and is kept until power
//! is lost. A secret is read from storage when an operation needs it.

use alloc::string::String;
use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use baohsm_proto::message::{ErrorCode, KeyFamily, KeyKind, ObjectInfo, Usage};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::platform::KeyStore;
use crate::token::TokenKey;

/// Slots one key occupies.
pub const OBJECT_SLOTS: usize = 8;
const SLOT_LEN: usize = 32;
const EXTENT_LEN: usize = OBJECT_SLOTS * SLOT_LEN;
const LEN_PREFIX: usize = 2;
pub const NONCE_LEN: usize = 12;
/// Bound into every record, so that nothing else encrypted under the token
/// key can be passed off as a key.
const RECORD_AAD: &[u8] = b"baohsm.object.v2";

/// A key as stored.
#[derive(Serialize, Deserialize)]
struct KeyRecord {
    handle: u32,
    kind: KeyKind,
    label: String,
    key_id: Vec<u8>,
    usage: Usage,
    secret: Vec<u8>,
}

impl Drop for KeyRecord {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Length of the secret for each kind of key, in bytes.
pub fn secret_len(kind: KeyKind) -> usize {
    match kind {
        KeyKind::Aes256 | KeyKind::EcP256 => 32,
        KeyKind::EcP384 => 48,
        KeyKind::EcP521 => 66,
        // An ML-DSA key is stored as the seed it is expanded from.
        KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 => 32,
    }
}

/// The public half of a key: the uncompressed SEC1 point for an
/// elliptic-curve key, the encoded public key for an ML-DSA key, nothing for
/// a symmetric one. `None` means the secret is not a valid private key of
/// that kind.
pub fn public_part(kind: KeyKind, secret: &[u8]) -> Option<Vec<u8>> {
    match kind {
        KeyKind::Aes256 => (secret.len() == secret_len(kind)).then(Vec::new),
        KeyKind::EcP256 => {
            use p256::elliptic_curve::sec1::ToSec1Point;
            let key = p256::SecretKey::from_slice(secret).ok()?;
            Some(key.public_key().to_sec1_point(false).as_bytes().to_vec())
        }
        KeyKind::EcP384 => {
            use p384::elliptic_curve::sec1::ToSec1Point;
            let key = p384::SecretKey::from_slice(secret).ok()?;
            Some(key.public_key().to_sec1_point(false).as_bytes().to_vec())
        }
        KeyKind::EcP521 => {
            use p521::elliptic_curve::sec1::ToSec1Point;
            let key = p521::SecretKey::from_slice(secret).ok()?;
            Some(key.public_key().to_sec1_point(false).as_bytes().to_vec())
        }
        KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 => {
            crate::crypto::ml_dsa_public(kind, secret)
        }
    }
}

/// Whether `usage` makes sense for a key of this kind.
pub fn usage_fits(kind: KeyKind, usage: &Usage) -> bool {
    match kind.family() {
        KeyFamily::Aes => !(usage.sign || usage.verify),
        KeyFamily::Ec | KeyFamily::MlDsa => {
            !(usage.encrypt || usage.decrypt || usage.wrap || usage.unwrap)
        }
    }
}

struct Entry {
    extent: usize,
    info: ObjectInfo,
}

/// The index of keys, and where each lives.
pub struct ObjectStore {
    /// First slot this store owns.
    first_slot: usize,
    /// Number of key-sized runs of slots.
    extents: usize,
    entries: Vec<Entry>,
    /// Whether `entries` has been read from storage.
    indexed: bool,
}

fn cipher(key: &TokenKey) -> Result<Aes256Gcm, ErrorCode> {
    Aes256Gcm::new_from_slice(&key[..]).map_err(|_| ErrorCode::Device)
}

fn read_extent<K: KeyStore>(keystore: &mut K, first_slot: usize) -> Result<Vec<u8>, ErrorCode> {
    let mut bytes = Vec::with_capacity(EXTENT_LEN);
    for slot in 0..OBJECT_SLOTS {
        let data = keystore
            .read_slot(first_slot + slot)
            .map_err(|_| ErrorCode::Device)?;
        bytes.extend_from_slice(&data);
    }
    Ok(bytes)
}

fn is_blank(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == bytes[0])
}

fn decode_extent(key: &TokenKey, bytes: &[u8]) -> Option<KeyRecord> {
    let len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
    let sealed = bytes.get(LEN_PREFIX..LEN_PREFIX + len)?;
    let (nonce, ciphertext) = sealed.split_at_checked(NONCE_LEN)?;
    let nonce = Nonce::try_from(nonce).ok()?;
    let payload = Payload {
        msg: ciphertext,
        aad: RECORD_AAD,
    };
    let mut plain = cipher(key).ok()?.decrypt(&nonce, payload).ok()?;
    let record = postcard::from_bytes(&plain).ok();
    plain.zeroize();
    record
}

impl ObjectStore {
    /// An empty index over the slots from `first_slot` on, the first slot
    /// not used by anything else. Nothing is read until [`Self::unlock`].
    pub fn new<K: KeyStore>(keystore: &K, first_slot: usize) -> Self {
        Self {
            first_slot,
            extents: keystore.slot_count().saturating_sub(first_slot) / OBJECT_SLOTS,
            entries: Vec::new(),
            indexed: false,
        }
    }

    /// Reads the index from storage, unless that has been done since power
    /// came up. Working out each public key takes a while, so it is done
    /// once and not at every login.
    pub fn unlock<K: KeyStore>(
        &mut self,
        keystore: &mut K,
        key: &TokenKey,
    ) -> Result<(), ErrorCode> {
        if self.indexed {
            return Ok(());
        }
        let mut entries = Vec::new();
        for extent in 0..self.extents {
            let bytes = read_extent(keystore, self.slot_of(extent))?;
            if is_blank(&bytes) {
                continue;
            }
            let Some(record) = decode_extent(key, &bytes) else {
                continue;
            };
            let Some(public) = public_part(record.kind, &record.secret) else {
                continue;
            };
            entries.push(Entry {
                extent,
                info: ObjectInfo {
                    handle: record.handle,
                    kind: record.kind,
                    label: record.label.clone(),
                    key_id: record.key_id.clone(),
                    usage: record.usage,
                    public,
                },
            });
        }
        self.entries = entries;
        self.indexed = true;
        Ok(())
    }

    fn slot_of(&self, extent: usize) -> usize {
        self.first_slot + extent * OBJECT_SLOTS
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Room for this many more keys.
    pub fn free(&self) -> usize {
        self.extents.saturating_sub(self.entries.len())
    }

    pub fn is_full(&self) -> bool {
        self.entries.len() >= self.extents
    }

    pub fn handles(&self) -> Vec<u32> {
        self.entries.iter().map(|entry| entry.info.handle).collect()
    }

    pub fn get(&self, handle: u32) -> Result<&ObjectInfo, ErrorCode> {
        self.entries
            .iter()
            .find(|entry| entry.info.handle == handle)
            .map(|entry| &entry.info)
            .ok_or(ErrorCode::ObjectNotFound)
    }

    /// Reads a key's secret from storage.
    pub fn secret<K: KeyStore>(
        &self,
        keystore: &mut K,
        key: &TokenKey,
        handle: u32,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.info.handle == handle)
            .ok_or(ErrorCode::ObjectNotFound)?;
        let bytes = read_extent(keystore, self.slot_of(entry.extent))?;
        // The record was readable when the index was built. If it is not
        // now, the storage has changed underneath us.
        let mut record = decode_extent(key, &bytes).ok_or(ErrorCode::StorageCorrupt)?;
        if record.handle != handle || record.kind != entry.info.kind {
            return Err(ErrorCode::StorageCorrupt);
        }
        Ok(Zeroizing::new(core::mem::take(&mut record.secret)))
    }

    /// Stores a new key. `info.public` must be the public part of `secret`,
    /// and `nonce` must be fresh random bytes.
    pub fn create<K: KeyStore>(
        &mut self,
        keystore: &mut K,
        key: &TokenKey,
        nonce: [u8; NONCE_LEN],
        info: ObjectInfo,
        secret: &[u8],
    ) -> Result<(), ErrorCode> {
        // Without the index there is no telling which slots are free.
        if !self.indexed {
            return Err(ErrorCode::Device);
        }
        let extent = (0..self.extents)
            .find(|extent| self.entries.iter().all(|entry| entry.extent != *extent))
            .ok_or(ErrorCode::StorageFull)?;
        let record = KeyRecord {
            handle: info.handle,
            kind: info.kind,
            label: info.label.clone(),
            key_id: info.key_id.clone(),
            usage: info.usage,
            secret: secret.to_vec(),
        };
        let mut plain = postcard::to_allocvec(&record).map_err(|_| ErrorCode::Device)?;
        let payload = Payload {
            msg: &plain,
            aad: RECORD_AAD,
        };
        let sealed = cipher(key).and_then(|cipher| {
            cipher
                .encrypt(&Nonce::from(nonce), payload)
                .map_err(|_| ErrorCode::Device)
        });
        plain.zeroize();
        let sealed = sealed?;
        let len = NONCE_LEN + sealed.len();
        if LEN_PREFIX + len > EXTENT_LEN {
            return Err(ErrorCode::Device);
        }
        let mut bytes = Vec::with_capacity(EXTENT_LEN);
        bytes.extend_from_slice(&(len as u16).to_le_bytes());
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&sealed);
        bytes.resize(EXTENT_LEN, 0);
        self.write_extent(keystore, extent, &bytes)?;
        self.entries.push(Entry { extent, info });
        Ok(())
    }

    fn write_extent<K: KeyStore>(
        &self,
        keystore: &mut K,
        extent: usize,
        bytes: &[u8],
    ) -> Result<(), ErrorCode> {
        for (slot, chunk) in bytes.chunks(SLOT_LEN).enumerate() {
            let mut data = [0u8; SLOT_LEN];
            data.copy_from_slice(chunk);
            keystore
                .write_slot(self.slot_of(extent) + slot, &data)
                .map_err(|_| ErrorCode::Device)?;
        }
        Ok(())
    }

    pub fn destroy<K: KeyStore>(&mut self, keystore: &mut K, handle: u32) -> Result<(), ErrorCode> {
        let position = self
            .entries
            .iter()
            .position(|entry| entry.info.handle == handle)
            .ok_or(ErrorCode::ObjectNotFound)?;
        self.write_extent(keystore, self.entries[position].extent, &[0; EXTENT_LEN])?;
        self.entries.remove(position);
        Ok(())
    }

    /// Destroys every key, including any half-written ones. This needs no
    /// token key.
    pub fn wipe<K: KeyStore>(&mut self, keystore: &mut K) -> Result<(), ErrorCode> {
        // Whatever happens below, the index no longer describes the storage.
        self.entries.clear();
        self.indexed = false;
        for extent in 0..self.extents {
            if !is_blank(&read_extent(keystore, self.slot_of(extent))?) {
                self.write_extent(keystore, extent, &[0; EXTENT_LEN])?;
            }
        }
        Ok(())
    }
}
