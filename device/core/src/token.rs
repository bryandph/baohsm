//! Token state: label and PINs.
//!
//! Every key on the token is encrypted under one random token key. That key
//! is never stored in the clear. Each PIN record holds a copy of it,
//! encrypted under a key derived from the PIN, so a key is not readable
//! until a correct PIN has been presented, and checking a PIN means opening
//! its copy.
//!
//! The PIN key also takes in a device secret that is stored only under the
//! device root key. Guessing a PIN away from the device therefore needs the
//! chip's secrets as well as a copy of its storage.

use alloc::string::String;
use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use baohsm_proto::message::{ErrorCode, MAX_PIN_LEN, MIN_PIN_LEN, Role};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::backup::BackupKey;
use crate::tries::Tally;

/// Wrong user PIN attempts allowed before the PIN locks.
pub const USER_MAX_TRIES: u8 = 5;
/// Wrong security officer PIN attempts allowed before the PIN locks.
pub const SO_MAX_TRIES: u8 = 10;

pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

/// The key every object on the token is encrypted under.
pub type TokenKey = Zeroizing<[u8; KEY_LEN]>;

const PIN_KEY_INFO: &[u8] = b"baohsm.pin.v2";

fn role_byte(role: Role) -> u8 {
    match role {
        Role::User => 1,
        Role::SecurityOfficer => 2,
    }
}

/// A PIN, as stored: the token key encrypted under a key made from the PIN.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinRecord {
    salt: [u8; SALT_LEN],
    /// The token key and its authentication tag.
    sealed: Vec<u8>,
    /// Where attempts at this PIN are counted.
    pub tally: Tally,
}

/// The cipher for one PIN record. Every record has a fresh salt, so each
/// derived key encrypts exactly one message and the nonce can be fixed.
fn pin_cipher(
    device_secret: &[u8; KEY_LEN],
    role: Role,
    salt: &[u8; SALT_LEN],
    pin: &[u8],
) -> Result<Aes256Gcm, ErrorCode> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(device_secret), pin)
        .expand_multi_info(&[PIN_KEY_INFO, &[role_byte(role)], salt], &mut key[..])
        .map_err(|_| ErrorCode::Device)?;
    Aes256Gcm::new_from_slice(&key[..]).map_err(|_| ErrorCode::Device)
}

impl PinRecord {
    /// Seals `token_key` under `pin`.
    pub fn new(
        device_secret: &[u8; KEY_LEN],
        role: Role,
        pin: &[u8],
        salt: [u8; SALT_LEN],
        token_key: &TokenKey,
        tally: Tally,
    ) -> Result<Self, ErrorCode> {
        let role_tag = [role_byte(role)];
        let sealed = pin_cipher(device_secret, role, &salt, pin)?
            .encrypt(
                &Nonce::default(),
                Payload {
                    msg: &token_key[..],
                    aad: &role_tag,
                },
            )
            .map_err(|_| ErrorCode::Device)?;
        Ok(Self {
            salt,
            sealed,
            tally,
        })
    }

    /// The token key, if `pin` is the one this record was made with.
    pub fn open(&self, device_secret: &[u8; KEY_LEN], role: Role, pin: &[u8]) -> Option<TokenKey> {
        let role_tag = [role_byte(role)];
        let mut plain = pin_cipher(device_secret, role, &self.salt, pin)
            .ok()?
            .decrypt(
                &Nonce::default(),
                Payload {
                    msg: &self.sealed,
                    aad: &role_tag,
                },
            )
            .ok()?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        let fits = plain.len() == KEY_LEN;
        if fits {
            key.copy_from_slice(&plain);
        }
        plain.zeroize();
        fits.then_some(key)
    }
}

/// Everything about the token that outlives a power cycle. The device
/// secret is zeroed when it is dropped.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenState {
    pub label: String,
    pub so: Option<PinRecord>,
    pub user: Option<PinRecord>,
    /// Handle given to the most recently created object. Handles count up
    /// and are not reused until the token is initialised again.
    pub last_handle: u32,
    /// Mixed into every PIN key. Drawn afresh each time the token is
    /// initialised.
    pub device_secret: [u8; KEY_LEN],
    /// What backups are sealed under, once the officer has set a passphrase.
    pub backup: StoredBackupKey,
}

const BACKUP_KEY_AAD: &[u8] = b"baohsm.backup-key.v1";
pub const BACKUP_KEY_NONCE_LEN: usize = 12;

/// The backup key as the token state holds it. It opens every backup the
/// token has made, and a backup holds every key, so it is kept under the
/// token key as the keys are: reading it takes a PIN, not just the state.
///
/// The first two variants are encoded as `Option<BackupKey>` was, which is
/// what states written before the key was sealed hold.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub enum StoredBackupKey {
    /// The officer has set no passphrase.
    #[default]
    None,
    /// In the clear, as older firmware stored it. It is sealed at the next
    /// login.
    Plain(BackupKey),
    /// Encrypted under the token key.
    Sealed {
        nonce: [u8; BACKUP_KEY_NONCE_LEN],
        sealed: Vec<u8>,
    },
}

impl StoredBackupKey {
    pub fn is_set(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Seals `key` under the token key. `nonce` must be fresh random bytes.
    pub fn seal(
        key: &BackupKey,
        token_key: &TokenKey,
        nonce: [u8; BACKUP_KEY_NONCE_LEN],
    ) -> Result<Self, ErrorCode> {
        let plain = Zeroizing::new(postcard::to_allocvec(key).map_err(|_| ErrorCode::Device)?);
        let sealed = Aes256Gcm::new_from_slice(&token_key[..])
            .map_err(|_| ErrorCode::Device)?
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &plain,
                    aad: BACKUP_KEY_AAD,
                },
            )
            .map_err(|_| ErrorCode::Device)?;
        Ok(Self::Sealed { nonce, sealed })
    }

    /// The backup key, if one is set. A sealed key that the token key does
    /// not open means the state was altered.
    pub fn open(&self, token_key: &TokenKey) -> Result<Option<BackupKey>, ErrorCode> {
        match self {
            Self::None => Ok(None),
            Self::Plain(key) => Ok(Some(key.clone())),
            Self::Sealed { nonce, sealed } => {
                let plain = Aes256Gcm::new_from_slice(&token_key[..])
                    .map_err(|_| ErrorCode::Device)?
                    .decrypt(
                        &Nonce::from(*nonce),
                        Payload {
                            msg: sealed,
                            aad: BACKUP_KEY_AAD,
                        },
                    )
                    .map(Zeroizing::new)
                    .map_err(|_| ErrorCode::StorageCorrupt)?;
                postcard::from_bytes(&plain)
                    .map(Some)
                    .map_err(|_| ErrorCode::StorageCorrupt)
            }
        }
    }
}

/// The state as written before backups existed. Read so that a token keeps
/// its keys across the upgrade.
#[derive(Deserialize)]
struct TokenStateBeforeBackup {
    label: String,
    so: Option<PinRecord>,
    user: Option<PinRecord>,
    last_handle: u32,
    device_secret: [u8; KEY_LEN],
}

impl Drop for TokenState {
    fn drop(&mut self) {
        self.device_secret.zeroize();
    }
}

impl Drop for TokenStateBeforeBackup {
    fn drop(&mut self) {
        self.device_secret.zeroize();
    }
}

impl TokenState {
    pub fn pin(&self, role: Role) -> Option<&PinRecord> {
        match role {
            Role::User => self.user.as_ref(),
            Role::SecurityOfficer => self.so.as_ref(),
        }
    }

    pub fn pin_mut(&mut self, role: Role) -> Option<&mut PinRecord> {
        match role {
            Role::User => self.user.as_mut(),
            Role::SecurityOfficer => self.so.as_mut(),
        }
    }

    /// The state serialised. It holds the device secret and the backup key,
    /// so it is zeroed when dropped.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
        postcard::to_allocvec(self)
            .map(Zeroizing::new)
            .map_err(|_| ErrorCode::Device)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ErrorCode> {
        if let Ok(state) = postcard::from_bytes(bytes) {
            return Ok(state);
        }
        let mut old: TokenStateBeforeBackup =
            postcard::from_bytes(bytes).map_err(|_| ErrorCode::StorageCorrupt)?;
        Ok(Self {
            label: core::mem::take(&mut old.label),
            so: old.so.take(),
            user: old.user.take(),
            last_handle: old.last_handle,
            device_secret: old.device_secret,
            backup: StoredBackupKey::None,
        })
    }
}

pub fn max_tries(role: Role) -> u8 {
    match role {
        Role::User => USER_MAX_TRIES,
        Role::SecurityOfficer => SO_MAX_TRIES,
    }
}

pub fn check_pin_length(pin: &[u8]) -> Result<(), ErrorCode> {
    if (MIN_PIN_LEN..=MAX_PIN_LEN).contains(&pin.len()) {
        Ok(())
    } else {
        Err(ErrorCode::PinLength)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; KEY_LEN] = [7; KEY_LEN];
    const TALLY: Tally = Tally {
        counter: 0,
        baseline: 0,
    };

    fn record(role: Role, pin: &[u8]) -> (PinRecord, TokenKey) {
        let key = Zeroizing::new([9u8; KEY_LEN]);
        let record = PinRecord::new(&SECRET, role, pin, [3; SALT_LEN], &key, TALLY).unwrap();
        (record, key)
    }

    #[test]
    fn the_right_pin_opens_the_token_key() {
        let (record, key) = record(Role::User, b"123456");
        assert_eq!(record.open(&SECRET, Role::User, b"123456"), Some(key));
    }

    #[test]
    fn anything_else_does_not() {
        let (record, _) = record(Role::User, b"123456");
        assert!(record.open(&SECRET, Role::User, b"123457").is_none());
        assert!(
            record
                .open(&SECRET, Role::SecurityOfficer, b"123456")
                .is_none()
        );
        assert!(record.open(&[8; KEY_LEN], Role::User, b"123456").is_none());

        let mut altered = record.clone();
        altered.salt[0] ^= 1;
        assert!(altered.open(&SECRET, Role::User, b"123456").is_none());
        let mut altered = record;
        altered.sealed[0] ^= 1;
        assert!(altered.open(&SECRET, Role::User, b"123456").is_none());
    }

    #[test]
    fn state_from_before_backups_is_read() {
        #[derive(Serialize)]
        struct Old<'a> {
            label: &'a str,
            so: Option<PinRecord>,
            user: Option<PinRecord>,
            last_handle: u32,
            device_secret: [u8; KEY_LEN],
        }
        let (so, _) = record(Role::SecurityOfficer, b"so-secret");
        let bytes = postcard::to_allocvec(&Old {
            label: "old",
            so: Some(so),
            user: None,
            last_handle: 9,
            device_secret: SECRET,
        })
        .unwrap();
        let state = TokenState::decode(&bytes).unwrap();
        assert_eq!(
            (state.label.as_str(), state.last_handle, state.device_secret),
            ("old", 9, SECRET)
        );
        assert!(state.so.is_some() && state.user.is_none() && !state.backup.is_set());
        let again = TokenState::decode(&state.encode().unwrap()).unwrap();
        assert_eq!(again.last_handle, 9);
    }

    /// A state written while the backup key was an `Option<BackupKey>` in
    /// the clear is read as it was, and the key can then be sealed.
    #[test]
    fn a_backup_key_stored_in_the_clear_is_read_and_sealed() {
        #[derive(Serialize)]
        struct Old {
            label: String,
            so: Option<PinRecord>,
            user: Option<PinRecord>,
            last_handle: u32,
            device_secret: [u8; KEY_LEN],
            backup: Option<BackupKey>,
        }
        let passphrase = b"correct horse battery staple";
        let derive = || BackupKey::derive(passphrase, 8, 1, [4; 16]).unwrap();
        for backup in [None, Some(derive())] {
            let set = backup.is_some();
            let bytes = postcard::to_allocvec(&Old {
                label: "old".into(),
                so: None,
                user: None,
                last_handle: 2,
                device_secret: SECRET,
                backup,
            })
            .unwrap();
            let state = TokenState::decode(&bytes).unwrap();
            assert_eq!(state.last_handle, 2);
            assert_eq!(state.backup.is_set(), set);
            assert_eq!(matches!(state.backup, StoredBackupKey::Plain(_)), set);
        }

        let token_key = Zeroizing::new([9u8; KEY_LEN]);
        let sealed = StoredBackupKey::seal(&derive(), &token_key, [1; 12]).unwrap();
        let StoredBackupKey::Sealed { sealed: bytes, .. } = &sealed else {
            panic!("not sealed");
        };
        // The sealed form does not hold the key in the clear.
        let plain = postcard::to_allocvec(&derive()).unwrap();
        assert!(!bytes.windows(32).any(|w| w == &plain[plain.len() - 32..]));
        let opened = sealed.open(&token_key).unwrap().unwrap();
        assert_eq!(opened.matches(passphrase), Ok(true));
        // Another token key does not open it.
        let other = Zeroizing::new([8u8; KEY_LEN]);
        assert_eq!(sealed.open(&other).err(), Some(ErrorCode::StorageCorrupt));
    }

    #[test]
    fn the_token_key_is_not_stored_in_the_clear() {
        let (record, key) = record(Role::User, b"123456");
        assert!(!record.sealed.windows(KEY_LEN).any(|w| w == &key[..]));
    }
}
