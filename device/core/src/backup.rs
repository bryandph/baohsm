//! Backups of the token's keys, sealed under a passphrase.
//!
//! A backup holds every key on the token with its label, identifier and
//! usage, and nothing else: no PIN, no label, no device secret. It is one
//! AES-256-GCM message under a key derived from the backup passphrase with
//! Argon2id, so it can be restored onto any token that is given the
//! passphrase, and anyone who has a copy can guess passphrases offline at
//! the cost of one Argon2id run each.
//!
//! The security officer sets the passphrase. The token keeps the derived key,
//! not the passphrase, so taking a backup needs only the officer's login,
//! and replacing the passphrase needs the current one. Someone who learns
//! the officer's PIN can take a backup but cannot choose what it is sealed
//! under.
//!
//! The layout, with integers little-endian:
//!
//! | Field | Size |
//! |---|---|
//! | magic `BAOHSMBK` | 8 |
//! | format, `1` | 1 |
//! | Argon2id memory, KiB | 4 |
//! | Argon2id passes | 4 |
//! | salt | 16 |
//! | nonce | 12 |
//! | ciphertext and tag | rest |
//!
//! Everything before the ciphertext is the additional data.

use alloc::string::String;
use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use baohsm_proto::message::{
    ErrorCode, KeyKind, MAX_KEY_ID_LEN, MAX_OBJECT_LABEL_LEN, MAX_PASSPHRASE_LEN,
    MIN_PASSPHRASE_LEN, Usage,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::objects::{public_part, secret_len, usage_fits};

const MAGIC: &[u8; 8] = b"BAOHSMBK";
const FORMAT: u8 = 1;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const HEADER_LEN: usize = MAGIC.len() + 1 + 4 + 4 + SALT_LEN + NONCE_LEN;

/// Argon2id memory for new passphrases, in KiB. The chip has about 1 MiB
/// free while it runs, and must still have room for everything else.
#[cfg(not(test))]
pub const MEMORY_KIB: u32 = 256;
/// Argon2id passes for new passphrases. On a Dabao each pass at 256 KiB
/// takes about 30 ms, so a derivation takes about 2 s.
#[cfg(not(test))]
pub const PASSES: u32 = 64;
// The unit tests run many derivations in a debug build.
#[cfg(test)]
pub const MEMORY_KIB: u32 = 8;
#[cfg(test)]
pub const PASSES: u32 = 1;

/// The most memory and passes a backup may ask for. A backup comes from
/// outside, and must not be able to exhaust the device's memory or outlast
/// the host's 10 s wait for an answer.
const MAX_MEMORY_KIB: u32 = 512;
const MAX_PASSES: u32 = 256;
/// The most work a backup may ask for, in KiB times passes: twice what this
/// firmware asks of a new passphrase, about 4 s on a Dabao. Restoring also
/// derives the token's own key, about 2 s, and stores the keys.
pub(crate) const MAX_WORK: u64 = 2 * 256 * 64;

/// The key backups are sealed under, as the token keeps it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupKey {
    memory: u32,
    passes: u32,
    salt: [u8; SALT_LEN],
    key: [u8; KEY_LEN],
}

impl Drop for BackupKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

pub fn check_passphrase_length(passphrase: &[u8]) -> Result<(), ErrorCode> {
    if (MIN_PASSPHRASE_LEN..=MAX_PASSPHRASE_LEN).contains(&passphrase.len()) {
        Ok(())
    } else {
        Err(ErrorCode::PinLength)
    }
}

impl BackupKey {
    /// Derives the key for `passphrase` with the given cost and salt.
    pub fn derive(
        passphrase: &[u8],
        memory: u32,
        passes: u32,
        salt: [u8; SALT_LEN],
    ) -> Result<Self, ErrorCode> {
        let params = Params::new(memory, passes, 1, Some(KEY_LEN))
            .map_err(|_| ErrorCode::InvalidArgument)?;
        #[cfg(feature = "fuzzing")]
        crate::fuzzing::spend(memory, passes);
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase, &salt, &mut key[..])
            .map_err(|_| ErrorCode::Device)?;
        Ok(Self {
            memory,
            passes,
            salt,
            key: *key,
        })
    }

    /// Whether `passphrase` is the one this key was made from.
    pub fn matches(&self, passphrase: &[u8]) -> Result<bool, ErrorCode> {
        let other = Self::derive(passphrase, self.memory, self.passes, self.salt)?;
        let difference = self
            .key
            .iter()
            .zip(other.key.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        Ok(difference == 0)
    }

    fn cipher(&self) -> Result<Aes256Gcm, ErrorCode> {
        Aes256Gcm::new_from_slice(&self.key).map_err(|_| ErrorCode::Device)
    }

    fn header(&self, nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(MAGIC);
        header.push(FORMAT);
        header.extend_from_slice(&self.memory.to_le_bytes());
        header.extend_from_slice(&self.passes.to_le_bytes());
        header.extend_from_slice(&self.salt);
        header.extend_from_slice(nonce);
        header
    }
}

/// One key in a backup.
#[derive(Serialize, Deserialize)]
pub struct Entry {
    pub handle: u32,
    pub kind: KeyKind,
    pub label: String,
    pub key_id: Vec<u8>,
    pub usage: Usage,
    pub secret: Vec<u8>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Entry {
    /// Whether this could be a key the token made, and its public part if
    /// so.
    fn public(&self, last_handle: u32) -> Option<Vec<u8>> {
        let fits = (1..=last_handle).contains(&self.handle)
            && self.label.len() <= MAX_OBJECT_LABEL_LEN
            && self.key_id.len() <= MAX_KEY_ID_LEN
            && self.secret.len() == secret_len(self.kind)
            && usage_fits(self.kind, &self.usage);
        if fits {
            public_part(self.kind, &self.secret)
        } else {
            None
        }
    }
}

/// What a backup holds.
#[derive(Serialize, Deserialize)]
pub struct Contents {
    /// The handle last given out on the token the backup came from.
    pub last_handle: u32,
    pub keys: Vec<Entry>,
}

impl Contents {
    /// The public part of each key, in order, if every key is one the token
    /// could have made and no handle appears twice.
    pub fn check(&self) -> Result<Vec<Vec<u8>>, ErrorCode> {
        let mut publics = Vec::with_capacity(self.keys.len());
        for (i, entry) in self.keys.iter().enumerate() {
            if self.keys[..i]
                .iter()
                .any(|other| other.handle == entry.handle)
            {
                return Err(ErrorCode::InvalidArgument);
            }
            publics.push(
                entry
                    .public(self.last_handle)
                    .ok_or(ErrorCode::InvalidArgument)?,
            );
        }
        Ok(publics)
    }
}

/// Seals `contents` under `key`. `nonce` must be fresh random bytes.
pub fn seal(
    key: &BackupKey,
    nonce: [u8; NONCE_LEN],
    contents: &Contents,
) -> Result<Vec<u8>, ErrorCode> {
    let plain = Zeroizing::new(postcard::to_allocvec(contents).map_err(|_| ErrorCode::Device)?);
    seal_bytes(key, nonce, &plain)
}

/// Seals what [`seal`] would make of some contents.
pub(crate) fn seal_bytes(
    key: &BackupKey,
    nonce: [u8; NONCE_LEN],
    plain: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    let mut blob = key.header(&nonce);
    let sealed = key
        .cipher()?
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain,
                aad: &blob,
            },
        )
        .map_err(|_| ErrorCode::Device)?;
    blob.extend_from_slice(&sealed);
    Ok(blob)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0u8; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(word)
}

/// Opens a backup with `passphrase` and returns what it holds.
pub fn open(passphrase: &[u8], blob: &[u8]) -> Result<Contents, ErrorCode> {
    check_passphrase_length(passphrase)?;
    if blob.len() < HEADER_LEN || &blob[..MAGIC.len()] != MAGIC || blob[MAGIC.len()] != FORMAT {
        return Err(ErrorCode::InvalidArgument);
    }
    let at = MAGIC.len() + 1;
    let memory = u32_at(blob, at);
    let passes = u32_at(blob, at + 4);
    if memory > MAX_MEMORY_KIB
        || passes > MAX_PASSES
        || u64::from(memory) * u64::from(passes) > MAX_WORK
    {
        return Err(ErrorCode::InvalidArgument);
    }
    let at = at + 8;
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&blob[at..at + SALT_LEN]);
    let at = at + SALT_LEN;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&blob[at..at + NONCE_LEN]);
    let (header, sealed) = blob.split_at(HEADER_LEN);

    let key = BackupKey::derive(passphrase, memory, passes, salt)?;
    let plain = Zeroizing::new(
        key.cipher()?
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: sealed,
                    aad: header,
                },
            )
            .map_err(|_| ErrorCode::PassphraseIncorrect)?,
    );
    // It decrypted, so the device that sealed it wrote this. A record that
    // does not parse is from a firmware that writes another layout.
    postcard::from_bytes(&plain).map_err(|_| ErrorCode::InvalidArgument)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const PASSPHRASE: &[u8] = b"correct horse battery staple";

    fn key() -> BackupKey {
        BackupKey::derive(PASSPHRASE, MEMORY_KIB, PASSES, [4; SALT_LEN]).unwrap()
    }

    fn contents() -> Contents {
        Contents {
            last_handle: 3,
            keys: vec![Entry {
                handle: 2,
                kind: KeyKind::Aes256,
                label: "seal".into(),
                key_id: vec![1],
                usage: Usage {
                    encrypt: true,
                    decrypt: true,
                    ..Usage::default()
                },
                secret: vec![0x5a; 32],
            }],
        }
    }

    #[test]
    fn a_backup_opens_with_its_passphrase() {
        let blob = seal(&key(), [1; NONCE_LEN], &contents()).unwrap();
        let opened = open(PASSPHRASE, &blob).unwrap();
        assert_eq!(opened.last_handle, 3);
        assert_eq!(opened.keys[0].secret, vec![0x5a; 32]);
        assert_eq!(opened.check().unwrap(), vec![Vec::<u8>::new()]);
    }

    #[test]
    fn the_secret_is_not_in_the_clear() {
        let blob = seal(&key(), [1; NONCE_LEN], &contents()).unwrap();
        assert!(!blob.windows(32).any(|w| w == [0x5a; 32]));
    }

    #[test]
    fn a_wrong_passphrase_or_any_change_is_refused() {
        let blob = seal(&key(), [1; NONCE_LEN], &contents()).unwrap();
        assert_eq!(
            open(b"correct horse battery stapler", &blob).err(),
            Some(ErrorCode::PassphraseIncorrect)
        );
        // The header is authenticated as well as the ciphertext.
        for at in [HEADER_LEN - 1, HEADER_LEN, blob.len() - 1] {
            let mut altered = blob.clone();
            altered[at] ^= 1;
            assert_eq!(
                open(PASSPHRASE, &altered).err(),
                Some(ErrorCode::PassphraseIncorrect)
            );
        }
        assert_eq!(
            open(PASSPHRASE, &blob[..HEADER_LEN - 1]).err(),
            Some(ErrorCode::InvalidArgument)
        );
        assert_eq!(open(b"short", &blob).err(), Some(ErrorCode::PinLength));
    }

    #[test]
    fn a_backup_cannot_ask_for_unbounded_work() {
        let mut blob = seal(&key(), [1; NONCE_LEN], &contents()).unwrap();
        blob[9..13].copy_from_slice(&(MAX_MEMORY_KIB + 1).to_le_bytes());
        assert_eq!(
            open(PASSPHRASE, &blob).err(),
            Some(ErrorCode::InvalidArgument)
        );
        // Each within its own limit, but too much together.
        blob[9..13].copy_from_slice(&MAX_MEMORY_KIB.to_le_bytes());
        blob[13..17].copy_from_slice(&MAX_PASSES.to_le_bytes());
        assert_eq!(
            open(PASSPHRASE, &blob).err(),
            Some(ErrorCode::InvalidArgument)
        );
    }

    #[test]
    fn the_passphrase_is_checked_against_the_stored_key() {
        assert_eq!(key().matches(PASSPHRASE), Ok(true));
        assert_eq!(key().matches(b"correct horse battery stapler"), Ok(false));
    }

    #[test]
    fn keys_the_token_could_not_have_made_are_refused() {
        let check = |change: fn(&mut Contents)| {
            let mut contents = contents();
            change(&mut contents);
            contents.check().err()
        };
        assert_eq!(check(|_| {}), None);
        assert_eq!(
            check(|c| c.keys[0].handle = 4),
            Some(ErrorCode::InvalidArgument)
        );
        assert_eq!(
            check(|c| c.keys[0].secret.push(0)),
            Some(ErrorCode::InvalidArgument)
        );
        assert_eq!(
            check(|c| c.keys[0].usage.sign = true),
            Some(ErrorCode::InvalidArgument)
        );
        let signing = Usage {
            sign: true,
            ..Usage::default()
        };
        let mut ec = contents();
        ec.keys[0].kind = KeyKind::EcP384;
        ec.keys[0].usage = signing;
        // 48 bytes of 0x5a is a P-384 private key; 48 zero bytes is not.
        ec.keys[0].secret = vec![0x5a; 48];
        assert!(ec.check().is_ok());
        ec.keys[0].secret = vec![0; 48];
        assert_eq!(ec.check().err(), Some(ErrorCode::InvalidArgument));
        // A P-256 key is one the token can no longer hold.
        ec.keys[0].kind = KeyKind::RetiredEcP256;
        ec.keys[0].secret = vec![0x5a; 32];
        assert_eq!(ec.check().err(), Some(ErrorCode::InvalidArgument));
        assert_eq!(
            check(|c| {
                let mut twin = contents();
                c.keys.push(twin.keys.remove(0));
            }),
            Some(ErrorCode::InvalidArgument)
        );
    }
}
