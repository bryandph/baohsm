//! The keys the token holds.
//!
//! Each key is one wrapped record in its own run of storage slots. A record
//! is written once and never changed in place: it is created whole and
//! destroyed by overwriting its slots. A run of slots that holds data which
//! does not unwrap is therefore a creation or destruction that power loss
//! cut short, and is treated as free. In the first case the host never got
//! an answer; in the second the key was meant to go.
//!
//! Only what is needed to describe a key stays in memory. The secret is read
//! from storage when an operation needs it.

use alloc::string::String;
use alloc::vec::Vec;

use baohsm_proto::message::{ErrorCode, KeyKind, ObjectInfo, Usage};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::platform::KeyStore;

/// Slots one key occupies.
pub const OBJECT_SLOTS: usize = 8;
const SLOT_LEN: usize = 32;
const EXTENT_LEN: usize = OBJECT_SLOTS * SLOT_LEN;
const LEN_PREFIX: usize = 2;
const DOMAIN: &str = "baohsm.object.v1";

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

fn decode_extent<K: KeyStore>(keystore: &mut K, bytes: &[u8]) -> Option<KeyRecord> {
    let len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
    let wrapped = bytes.get(LEN_PREFIX..LEN_PREFIX + len)?;
    let mut plain = keystore.unwrap(DOMAIN, wrapped).ok()?;
    let record = postcard::from_bytes(&plain).ok();
    plain.zeroize();
    record
}

impl ObjectStore {
    /// Reads the index from storage. `first_slot` is the first slot not used
    /// by anything else.
    pub fn load<K: KeyStore>(keystore: &mut K, first_slot: usize) -> Result<Self, ErrorCode> {
        let extents = keystore.slot_count().saturating_sub(first_slot) / OBJECT_SLOTS;
        let mut store = Self {
            first_slot,
            extents,
            entries: Vec::new(),
        };
        for extent in 0..extents {
            let bytes = read_extent(keystore, store.slot_of(extent))?;
            if is_blank(&bytes) {
                continue;
            }
            let Some(record) = decode_extent(keystore, &bytes) else {
                continue;
            };
            let Some(public) = public_part(record.kind, &record.secret) else {
                continue;
            };
            store.entries.push(Entry {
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
        Ok(store)
    }

    fn slot_of(&self, extent: usize) -> usize {
        self.first_slot + extent * OBJECT_SLOTS
    }

    pub fn len(&self) -> usize {
        self.entries.len()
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
        let mut record = decode_extent(keystore, &bytes).ok_or(ErrorCode::StorageCorrupt)?;
        if record.handle != handle || record.kind != entry.info.kind {
            return Err(ErrorCode::StorageCorrupt);
        }
        Ok(Zeroizing::new(core::mem::take(&mut record.secret)))
    }

    /// Stores a new key. `info.public` must be the public part of `secret`.
    pub fn create<K: KeyStore>(
        &mut self,
        keystore: &mut K,
        info: ObjectInfo,
        secret: &[u8],
    ) -> Result<(), ErrorCode> {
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
        let wrapped = keystore.wrap(DOMAIN, &plain);
        plain.zeroize();
        let wrapped = wrapped.map_err(|_| ErrorCode::Device)?;
        if LEN_PREFIX + wrapped.len() > EXTENT_LEN {
            return Err(ErrorCode::Device);
        }
        let mut bytes = Vec::with_capacity(EXTENT_LEN);
        bytes.extend_from_slice(&(wrapped.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&wrapped);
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

    /// Destroys every key, including any half-written ones.
    pub fn wipe<K: KeyStore>(&mut self, keystore: &mut K) -> Result<(), ErrorCode> {
        for extent in 0..self.extents {
            if !is_blank(&read_extent(keystore, self.slot_of(extent))?) {
                self.write_extent(keystore, extent, &[0; EXTENT_LEN])?;
            }
            self.entries.retain(|entry| entry.extent != extent);
        }
        Ok(())
    }
}
