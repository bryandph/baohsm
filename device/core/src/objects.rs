//! The keys the token holds.
//!
//! Each key is one record, encrypted under the token key, in a run of one or
//! more consecutive blocks of eight storage slots. Most keys fit in one
//! block; an RSA key takes two or three. A record starts with its length, in
//! the clear, which says how many blocks it covers.
//!
//! A record is written once and never changed in place: it is created whole
//! and destroyed by overwriting its blocks. A block that starts something
//! which does not decrypt is therefore part of a creation or destruction
//! that power loss cut short, and is treated as free. In the first case the
//! host never got an answer; in the second the key was meant to go. The
//! blocks after such a block are looked at on their own, since a damaged
//! length could claim blocks that belong to the next key.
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

/// Slots in one block. A key takes one or more whole blocks.
pub const OBJECT_SLOTS: usize = 8;
const SLOT_LEN: usize = 32;
const EXTENT_LEN: usize = OBJECT_SLOTS * SLOT_LEN;
const TAG_LEN: usize = 16;
const LEN_PREFIX: usize = 2;
pub const NONCE_LEN: usize = 12;
/// Bound into every record, so that nothing else encrypted under the token
/// key can be passed off as a key.
pub(crate) const RECORD_AAD: &[u8] = b"baohsm.object.v2";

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
        KeyKind::Aes256 | KeyKind::RetiredEcP256 | KeyKind::Ed25519 => 32,
        KeyKind::EcP384 => 48,
        KeyKind::EcP521 => 66,
        // An ML-DSA key is stored as the seed it is expanded from.
        KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 => 32,
        // An RSA key is stored as its two primes, each half the modulus.
        KeyKind::Rsa3072 => 384,
        KeyKind::Rsa4096 => 512,
    }
}

/// The public half of a key, as [`ObjectInfo::public`] describes it.
/// `None` means the secret is not a valid private key of that kind, or the
/// kind is one the device no longer supports.
pub fn public_part(kind: KeyKind, secret: &[u8]) -> Option<Vec<u8>> {
    public_part_on(kind, secret, &mut crate::rsa_engine::NoEngine)
}

/// [`public_part`], with an EC key's point multiplied on `engine` when it
/// can, in two random shares drawn from `engine`, and in software otherwise
/// or when that fails.
pub fn public_part_on<E>(kind: KeyKind, secret: &[u8], engine: &mut E) -> Option<Vec<u8>>
where
    E: rsa::rand_core::TryCryptoRng + crate::rsa_engine::ModExp + ?Sized,
{
    let use_engine = engine.has_base_mul(kind);
    match kind {
        KeyKind::Aes256 => (secret.len() == secret_len(kind)).then(Vec::new),
        KeyKind::RetiredEcP256 => None,
        KeyKind::EcP384 => {
            use p384::elliptic_curve::sec1::ToSec1Point;
            let key = p384::SecretKey::from_slice(secret).ok()?;
            let mask = use_engine
                .then(|| crate::ecdsa_engine::random_share::<p384::NistP384>(engine))
                .flatten();
            let on_engine = mask.and_then(|mask| {
                crate::ecdsa_engine::public_key::<p384::NistP384>(
                    &key.to_nonzero_scalar(),
                    &mask,
                    |k| engine.base_mul(kind, k),
                    |point| p384::PublicKey::from_sec1_bytes(point).is_ok(),
                )
            });
            if let Some(public) = on_engine {
                return Some(public);
            }
            Some(key.public_key().to_sec1_point(false).as_bytes().to_vec())
        }
        KeyKind::EcP521 => {
            use p521::elliptic_curve::sec1::ToSec1Point;
            let key = p521::SecretKey::from_slice(secret).ok()?;
            let mask = use_engine
                .then(|| crate::ecdsa_engine::random_share::<p521::NistP521>(engine))
                .flatten();
            let on_engine = mask.and_then(|mask| {
                crate::ecdsa_engine::public_key::<p521::NistP521>(
                    &key.to_nonzero_scalar(),
                    &mask,
                    |k| engine.base_mul(kind, k),
                    |point| p521::PublicKey::from_sec1_bytes(point).is_ok(),
                )
            });
            if let Some(public) = on_engine {
                return Some(public);
            }
            Some(key.public_key().to_sec1_point(false).as_bytes().to_vec())
        }
        KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 => {
            crate::crypto::ml_dsa_public(kind, secret)
        }
        KeyKind::Rsa3072 | KeyKind::Rsa4096 => crate::crypto::rsa_public(kind, secret),
        KeyKind::Ed25519 => crate::crypto::ed25519_public(secret),
    }
}

/// Whether `usage` makes sense for a key of this kind.
pub fn usage_fits(kind: KeyKind, usage: &Usage) -> bool {
    match kind.family() {
        KeyFamily::Aes => !(usage.sign || usage.verify),
        KeyFamily::Ec | KeyFamily::MlDsa | KeyFamily::Ed25519 => {
            !(usage.encrypt || usage.decrypt || usage.wrap || usage.unwrap)
        }
        // RSA signs and decrypts with OAEP. It does not wrap keys.
        KeyFamily::Rsa => !(usage.wrap || usage.unwrap),
        KeyFamily::Retired => false,
    }
}

/// A key record as it is sealed, for the fuzz targets.
#[cfg(feature = "fuzzing")]
pub(crate) fn encode_record(
    handle: u32,
    kind: KeyKind,
    label: &str,
    key_id: &[u8],
    usage: Usage,
    secret: &[u8],
) -> Vec<u8> {
    let record = KeyRecord {
        handle,
        kind,
        label: label.into(),
        key_id: key_id.to_vec(),
        usage,
        secret: secret.to_vec(),
    };
    postcard::to_allocvec(&record).expect("encodes")
}

/// Blocks a sealed record of `len` bytes, length prefix included, covers.
fn blocks_for(len: usize) -> usize {
    len.div_ceil(EXTENT_LEN)
}

/// Bytes a record takes in storage, length prefix included. The handle is
/// taken at its largest, so this is never less than the record will need.
fn stored_len(kind: KeyKind, label_len: usize, key_id_len: usize) -> usize {
    let record = KeyRecord {
        handle: u32::MAX,
        kind,
        label: "x".repeat(label_len),
        key_id: alloc::vec![0; key_id_len],
        usage: Usage::default(),
        secret: alloc::vec![0; secret_len(kind)],
    };
    let plain = postcard::to_allocvec(&record).map_or(usize::MAX / 2, |plain| plain.len());
    LEN_PREFIX + NONCE_LEN + plain + TAG_LEN
}

struct Entry {
    /// First block of the record.
    extent: usize,
    /// Blocks it covers.
    blocks: usize,
    info: ObjectInfo,
}

impl Entry {
    fn covers(&self, block: usize) -> bool {
        (self.extent..self.extent + self.blocks).contains(&block)
    }
}

/// The index of keys, and where each lives.
pub struct ObjectStore {
    /// First slot this store owns.
    first_slot: usize,
    /// Number of blocks.
    extents: usize,
    entries: Vec<Entry>,
    /// Whether `entries` has been read from storage.
    indexed: bool,
}

fn cipher(key: &TokenKey) -> Result<Aes256Gcm, ErrorCode> {
    Aes256Gcm::new_from_slice(&key[..]).map_err(|_| ErrorCode::Device)
}

/// Reads `blocks` blocks from `first_slot` on.
fn read_blocks<K: KeyStore>(
    keystore: &mut K,
    first_slot: usize,
    blocks: usize,
) -> Result<Vec<u8>, ErrorCode> {
    let mut bytes = Vec::with_capacity(blocks * EXTENT_LEN);
    for slot in 0..blocks * OBJECT_SLOTS {
        let data = keystore
            .read_slot(first_slot + slot)
            .map_err(|_| ErrorCode::Device)?;
        bytes.extend_from_slice(&data);
    }
    Ok(bytes)
}

/// The number of blocks the record starting with `first` says it covers.
fn claimed_blocks(first: &[u8]) -> usize {
    blocks_for(LEN_PREFIX + usize::from(u16::from_le_bytes([first[0], first[1]])))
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
    pub fn unlock<K: KeyStore, E>(
        &mut self,
        keystore: &mut K,
        key: &TokenKey,
        engine: &mut E,
    ) -> Result<(), ErrorCode>
    where
        E: rsa::rand_core::TryCryptoRng + crate::rsa_engine::ModExp + ?Sized,
    {
        if self.indexed {
            return Ok(());
        }
        let mut entries = Vec::new();
        let mut copies = Vec::new();
        let mut extent = 0;
        while extent < self.extents {
            let first = read_blocks(keystore, self.slot_of(extent), 1)?;
            let blocks = claimed_blocks(&first);
            if is_blank(&first) || extent + blocks > self.extents {
                extent += 1;
                continue;
            }
            let mut bytes = first;
            if blocks > 1 {
                bytes.extend(read_blocks(keystore, self.slot_of(extent + 1), blocks - 1)?);
            }
            let Some(record) = decode_extent(key, &bytes) else {
                extent += 1;
                continue;
            };
            let here = extent;
            extent += blocks;
            // A key of a kind the device no longer supports is not listed,
            // and its blocks are free.
            let Some(public) = public_part_on(record.kind, &record.secret, engine) else {
                continue;
            };
            // The device never writes two records with one handle. Storage
            // that holds them anyway, such as a record copied elsewhere,
            // gives the first, and the others are cleared: listed, a key
            // would show twice, and left, a copy would bring a destroyed key
            // back. A handle is never given out twice, so they are copies of
            // one key.
            if entries
                .iter()
                .any(|entry: &Entry| entry.info.handle == record.handle)
            {
                copies.push((here, blocks));
                continue;
            }
            entries.push(Entry {
                extent: here,
                blocks,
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
        for (extent, blocks) in copies {
            self.write_extent(keystore, extent, &alloc::vec![0; blocks * EXTENT_LEN])?;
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

    /// The first run of `blocks` free blocks, given which are taken.
    fn find_run(taken: &[bool], blocks: usize) -> Option<usize> {
        let mut run = 0;
        for (block, &used) in taken.iter().enumerate() {
            run = if used { 0 } else { run + 1 };
            if run == blocks {
                return Some(block + 1 - blocks);
            }
        }
        None
    }

    fn taken(&self) -> Vec<bool> {
        (0..self.extents)
            .map(|block| self.entries.iter().any(|entry| entry.covers(block)))
            .collect()
    }

    /// Whether keys of these kinds, labels and identifiers would all fit,
    /// each placed where [`Self::create`] would place it.
    pub fn has_room(&self, keys: impl IntoIterator<Item = (KeyKind, usize, usize)>) -> bool {
        let mut taken = self.taken();
        for (kind, label_len, key_id_len) in keys {
            let blocks = blocks_for(stored_len(kind, label_len, key_id_len));
            let Some(start) = Self::find_run(&taken, blocks) else {
                return false;
            };
            taken[start..start + blocks].fill(true);
        }
        true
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
        let bytes = read_blocks(keystore, self.slot_of(entry.extent), entry.blocks)?;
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
        let len_prefix = u16::try_from(len).map_err(|_| ErrorCode::Device)?;
        let blocks = blocks_for(LEN_PREFIX + len);
        let extent = Self::find_run(&self.taken(), blocks).ok_or(ErrorCode::StorageFull)?;
        let mut bytes = Vec::with_capacity(blocks * EXTENT_LEN);
        bytes.extend_from_slice(&len_prefix.to_le_bytes());
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&sealed);
        bytes.resize(blocks * EXTENT_LEN, 0);
        self.write_extent(keystore, extent, &bytes)?;
        self.entries.push(Entry {
            extent,
            blocks,
            info,
        });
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
        let entry = &self.entries[position];
        let zeros = alloc::vec![0; entry.blocks * EXTENT_LEN];
        self.write_extent(keystore, entry.extent, &zeros)?;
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
            if !is_blank(&read_blocks(keystore, self.slot_of(extent), 1)?) {
                self.write_extent(keystore, extent, &[0; EXTENT_LEN])?;
            }
        }
        Ok(())
    }
}
