//! Device-side HSM logic.
//!
//! This crate knows nothing about Xous, USB or files. Everything it needs
//! from its surroundings comes through [`Platform`] and [`KeyStore`]. The
//! same code runs in the workstation emulator, in Xous hosted mode and on the
//! chip.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod backup;
#[cfg(test)]
mod crash;
mod crypto;
mod ecdsa_engine;
#[cfg(any(test, feature = "engine-check", feature = "timing"))]
pub mod engine_check;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
#[cfg(test)]
mod model;
mod objects;
mod platform;
mod rsa_engine;
#[cfg(feature = "std")]
pub mod serve;
mod store;
#[cfg(any(test, feature = "timing"))]
pub mod timing;
mod token;
mod tries;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use baohsm_proto::frame;
use baohsm_proto::message::{
    self, BACKUP_CHUNK_LEN, ErrorCode, HelloInfo, KeyFamily, KeyKind, MAX_BACKUP_LEN,
    MAX_CRYPT_LEN, MAX_KEY_ID_LEN, MAX_LABEL_LEN, MAX_OBJECT_LABEL_LEN, MAX_RANDOM, ML_DSA_MU_LEN,
    ObjectInfo, Request, Response, Role, StatusInfo, Usage, Version,
};
use zeroize::Zeroizing;

pub use baohsm_proto::message::{CollateralInfo, CollateralState};
#[cfg(any(test, feature = "emulation"))]
pub use platform::MemoryKeyStore;
use platform::PlatformRng;
pub use platform::{KeyStore, Platform, PlatformError};
pub use store::SLOTS_USED;
pub use token::{SO_MAX_TRIES, USER_MAX_TRIES};

use objects::ObjectStore;
use token::{
    KEY_LEN, PinRecord, SALT_LEN, StoredBackupKey, TokenKey, TokenState, check_pin_length,
    max_tries,
};
use tries::Tally;

const fn parse_u8(text: &str) -> u8 {
    let bytes = text.as_bytes();
    let mut value = 0u8;
    let mut i = 0;
    while i < bytes.len() {
        value = value * 10 + (bytes[i] - b'0');
        i += 1;
    }
    value
}

/// Version reported to the host, taken from the crate version.
pub const FIRMWARE_VERSION: Version = Version {
    major: parse_u8(env!("CARGO_PKG_VERSION_MAJOR")),
    minor: parse_u8(env!("CARGO_PKG_VERSION_MINOR")),
    patch: parse_u8(env!("CARGO_PKG_VERSION_PATCH")),
};

/// A message being signed in parts.
struct Signing {
    handle: u32,
    message: crypto::MlDsaMessage,
}

/// A backup on its way out or in.
enum Transfer {
    /// Sealed by `BackupRead` at offset 0, and read out in pieces.
    Export(Vec<u8>),
    /// Collected by `RestoreWrite`, for `RestoreFinish`.
    Import(Vec<u8>),
}

/// The HSM state machine.
pub struct Hsm<P, K> {
    platform: P,
    keystore: K,
    /// The persistent state, or why it could not be read. A token whose
    /// storage is unreadable refuses everything that touches that state; it
    /// does not fall back to looking uninitialised.
    state: Result<TokenState, ErrorCode>,
    /// Number of the record last written.
    sequence: u32,
    /// The keys. Empty until the user first logs in.
    objects: ObjectStore,
    /// Who is logged in. Lives only as long as the link to the host.
    login: Option<Role>,
    /// The key the objects are encrypted under, opened by the PIN of whoever
    /// is logged in. Present exactly when `login` is.
    token_key: Option<TokenKey>,
    /// RSA blinding pairs, kept while someone is logged in.
    blinding: rsa_engine::Blinding,
    /// Expanded ML-DSA keys, kept while someone is logged in.
    ml_dsa_keys: crypto::MlDsaKeys,
    /// A message being signed in parts. Ends with the login.
    signing: Option<Signing>,
    /// A backup being read or written. Ends with the login.
    transfer: Option<Transfer>,
}

impl<P: Platform, K: KeyStore> Hsm<P, K> {
    /// Loads the token state from the key store.
    pub fn new(platform: P, mut keystore: K) -> Self {
        let (state, sequence) = match store::load(&mut keystore) {
            Ok(None) => (Ok(TokenState::default()), 0),
            Ok(Some(loaded)) => (TokenState::decode(&loaded.data), loaded.sequence),
            Err(store::StoreError::Corrupt) => (Err(ErrorCode::StorageCorrupt), 0),
            Err(_) => (Err(ErrorCode::Device), 0),
        };
        let objects = ObjectStore::new(&keystore, store::SLOTS_USED);
        Self {
            platform,
            keystore,
            state,
            sequence,
            objects,
            login: None,
            token_key: None,
            blinding: rsa_engine::Blinding::default(),
            ml_dsa_keys: crypto::MlDsaKeys::default(),
            signing: None,
            transfer: None,
        }
    }

    /// Gives back the key store, as power-off would leave it. Whoever was
    /// logged in and anything under way are gone.
    pub fn into_keystore(self) -> K {
        self.keystore
    }

    /// The link to the host closed. Whoever was logged in no longer is.
    pub fn link_closed(&mut self) {
        self.end_login();
    }

    /// Forgets who was logged in, the token key and any operation.
    fn end_login(&mut self) {
        self.login = None;
        self.token_key = None;
        self.blinding.clear();
        self.ml_dsa_keys.clear();
        self.signing = None;
        self.transfer = None;
    }

    /// Handles one request.
    pub fn handle(&mut self, request: Request) -> Response {
        let result = match request {
            Request::Reset => {
                self.link_closed();
                Ok(Response::Ok)
            }
            Request::Hello => Ok(Response::Hello(HelloInfo {
                protocol: frame::VERSION,
                firmware: FIRMWARE_VERSION,
                model: self.platform.model().into(),
                serial: self.platform.serial(),
                developer: self.platform.is_developer(),
            })),
            Request::Status => self.status().map(Response::Status),
            Request::Collateral => self
                .platform
                .collateral()
                .map(Response::Collateral)
                .ok_or(ErrorCode::Unsupported),
            Request::GetRandom { len } => self.random(len).map(Response::Random),
            // PINs and passphrases are zeroed once they have been used.
            Request::InitToken { so_pin, label } => self.init_token(&Zeroizing::new(so_pin), label),
            Request::InitPin { pin } => self.init_pin(&Zeroizing::new(pin)),
            Request::SetPin { old, new } => {
                self.set_pin(&Zeroizing::new(old), &Zeroizing::new(new))
            }
            Request::Login { role, pin } => self.log_in(role, &Zeroizing::new(pin)),
            Request::Logout => self.log_out(),
            Request::GenerateKey {
                kind,
                label,
                key_id,
                usage,
            } => self.generate_key(kind, label, key_id, usage),
            Request::ListObjects => self.list_objects(),
            Request::GetObject { handle } => self.get_object(handle),
            Request::DestroyObject { handle } => self.destroy_object(handle),
            Request::AesGcmEncrypt {
                handle,
                nonce,
                aad,
                plaintext,
            } => {
                let plaintext = Zeroizing::new(plaintext);
                self.key(
                    handle,
                    |kind| kind == KeyKind::Aes256,
                    |usage| usage.encrypt,
                )
                .and_then(|(_, key)| {
                    crypto::aes_gcm_encrypt(
                        &key,
                        &nonce,
                        &aad,
                        &plaintext,
                        &mut PlatformRng(&mut self.platform),
                    )
                })
                .map(Response::Data)
            }
            Request::AesGcmDecrypt {
                handle,
                nonce,
                aad,
                ciphertext,
            } => self
                .key(
                    handle,
                    |kind| kind == KeyKind::Aes256,
                    |usage| usage.decrypt,
                )
                .and_then(|(_, key)| {
                    crypto::aes_gcm_decrypt(
                        &key,
                        &nonce,
                        &aad,
                        &ciphertext,
                        &mut PlatformRng(&mut self.platform),
                    )
                })
                .map(Response::Data),
            Request::EcdsaSign { handle, digest } => self
                .key(
                    handle,
                    |kind| kind.family() == KeyFamily::Ec,
                    |usage| usage.sign,
                )
                .and_then(|(kind, key)| {
                    let public = &self.objects.get(handle)?.public;
                    crypto::ecdsa_sign(
                        kind,
                        &key,
                        public,
                        &digest,
                        &mut PlatformRng(&mut self.platform),
                    )
                })
                .map(Response::Data),
            Request::MlDsaSign {
                handle,
                context,
                message,
            } => self.ml_dsa_start(handle, &context).and_then(|mut signing| {
                if message.len() > MAX_CRYPT_LEN {
                    return Err(ErrorCode::InvalidArgument);
                }
                signing.message.update(&message);
                self.ml_dsa_finish(signing)
            }),
            Request::MlDsaSignInit { handle, context } => {
                // Whatever was in progress is dropped, even if this fails.
                self.signing = None;
                self.ml_dsa_start(handle, &context).map(|signing| {
                    self.signing = Some(signing);
                    Response::Ok
                })
            }
            Request::MlDsaSignUpdate { data } => self.ml_dsa_update(&data),
            Request::MlDsaSignFinal => self
                .require_user()
                .and_then(|()| self.signing.take().ok_or(ErrorCode::NoOperation))
                .and_then(|signing| self.ml_dsa_finish(signing)),
            Request::SetBackupPassphrase { old, new } => {
                self.set_backup_passphrase(&Zeroizing::new(old), &Zeroizing::new(new))
            }
            Request::BackupRead { offset } => self.backup_read(offset),
            Request::RestoreWrite { offset, data } => self.restore_write(offset, data),
            Request::RestoreFinish { passphrase } => {
                self.restore_finish(&Zeroizing::new(passphrase))
            }
            Request::MlDsaSignMu { handle, mu } => self.ml_dsa_sign_mu(handle, &mu),
            Request::RsaPkcs1Sign { handle, data } => self
                .key(
                    handle,
                    |kind| kind.family() == KeyFamily::Rsa,
                    |usage| usage.sign,
                )
                .and_then(|(kind, key)| {
                    crypto::rsa_pkcs1_sign(
                        kind,
                        &key,
                        &data,
                        &mut PlatformRng(&mut self.platform),
                        &mut self.blinding,
                    )
                })
                .map(Response::Data),
            Request::RsaPssSign {
                handle,
                hash,
                salt_len,
                digest,
            } => self
                .key(
                    handle,
                    |kind| kind.family() == KeyFamily::Rsa,
                    |usage| usage.sign,
                )
                .and_then(|(kind, key)| {
                    crypto::rsa_pss_sign(
                        kind,
                        &key,
                        hash,
                        usize::from(salt_len),
                        &digest,
                        &mut PlatformRng(&mut self.platform),
                        &mut self.blinding,
                    )
                })
                .map(Response::Data),
            Request::RsaOaepDecrypt {
                handle,
                hash,
                label,
                ciphertext,
            } => self
                .key(
                    handle,
                    |kind| kind.family() == KeyFamily::Rsa,
                    |usage| usage.decrypt,
                )
                .and_then(|(kind, key)| {
                    crypto::rsa_oaep_decrypt(
                        kind,
                        &key,
                        hash,
                        &label,
                        &ciphertext,
                        &mut PlatformRng(&mut self.platform),
                        &mut self.blinding,
                    )
                })
                .map(Response::Data),
            Request::Ed25519Sign { handle, message } => self
                .key(
                    handle,
                    |kind| kind.family() == KeyFamily::Ed25519,
                    |usage| usage.sign,
                )
                .and_then(|(_, key)| crypto::ed25519_sign(&key, &message))
                .map(Response::Data),
        };
        result.unwrap_or_else(Response::Error)
    }

    /// Handles one serialised request and returns the serialised response.
    pub fn handle_bytes(&mut self, request: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut response = match message::decode::<Request>(request) {
            Ok(request) => self.handle(request),
            Err(_) => Response::Error(ErrorCode::Malformed),
        };
        // Encoding into a growable buffer does not fail for these types. An
        // empty body is undecodable, so the host reports a device error.
        let encoded = Zeroizing::new(message::encode(&response).unwrap_or_default());
        if let Response::Data(bytes) = &mut response {
            zeroize::Zeroize::zeroize(bytes);
        }
        encoded
    }

    fn state(&self) -> Result<&TokenState, ErrorCode> {
        self.state.as_ref().map_err(|&code| code)
    }

    fn state_mut(&mut self) -> Result<&mut TokenState, ErrorCode> {
        self.state.as_mut().map_err(|&mut code| code)
    }

    /// Writes the state to storage. Nothing that depends on the new state may
    /// happen before this returns `Ok`.
    fn persist(&mut self) -> Result<(), ErrorCode> {
        let data = self.state()?.encode()?;
        let sequence = self.sequence.checked_add(1).ok_or(ErrorCode::Device)?;
        store::save(&mut self.keystore, sequence, &data).map_err(|_| ErrorCode::Device)?;
        self.sequence = sequence;
        Ok(())
    }

    /// Attempts left before the role's PIN locks. Zero when locked or unset.
    fn tries_left(&mut self, role: Role) -> Result<u8, ErrorCode> {
        let Some(tally) = self.state()?.pin(role).map(|pin| pin.tally) else {
            return Ok(0);
        };
        let used = tries::used(&mut self.keystore, role, tally)?;
        let left = u32::from(max_tries(role)).saturating_sub(used);
        Ok(left as u8)
    }

    fn status(&mut self) -> Result<StatusInfo, ErrorCode> {
        let user_tries_left = self.tries_left(Role::User)?;
        let so_tries_left = self.tries_left(Role::SecurityOfficer)?;
        let state = self.state()?;
        Ok(StatusInfo {
            initialized: state.so.is_some(),
            label: state.label.clone(),
            user_pin_set: state.user.is_some(),
            login: self.login,
            user_tries_left,
            so_tries_left,
            // The keys cannot be counted, or even told from damaged
            // storage, without the user's PIN.
            objects: if self.login == Some(Role::User) {
                self.objects.len() as u16
            } else {
                0
            },
        })
    }

    fn random(&mut self, len: u16) -> Result<Vec<u8>, ErrorCode> {
        if len > MAX_RANDOM {
            return Err(ErrorCode::InvalidArgument);
        }
        let mut bytes = vec![0u8; usize::from(len)];
        self.platform
            .fill_random(&mut bytes)
            .map_err(|_| ErrorCode::Device)?;
        Ok(bytes)
    }

    /// Checks a PIN, counting the attempt, and returns the token key it
    /// opens.
    ///
    /// The attempt is counted on a one-way counter before the PIN is tried,
    /// and forgiven in storage only after it works. Neither cutting power
    /// nor putting back an older copy of storage buys a free guess.
    fn verify_pin(&mut self, role: Role, pin: &[u8]) -> Result<TokenKey, ErrorCode> {
        let unset = match role {
            Role::User => ErrorCode::UserPinNotSet,
            Role::SecurityOfficer => ErrorCode::TokenNotInitialized,
        };
        let tally = self.state()?.pin(role).ok_or(unset)?.tally;
        tries::settle(&mut self.keystore, role, tally)?;
        if tries::used(&mut self.keystore, role, tally)? >= u32::from(max_tries(role)) {
            return Err(ErrorCode::PinLocked);
        }
        // A PIN of a length that could never have been set is not a guess.
        check_pin_length(pin)?;
        let value = tries::count(&mut self.keystore, role, tally)?;

        let state = self.state()?;
        let token_key = state
            .pin(role)
            .ok_or(ErrorCode::Device)?
            .open(&state.device_secret, role, pin)
            .ok_or(ErrorCode::PinIncorrect)?;
        let forgiven = tries::forgive(&mut self.keystore, role, tally, value)?;
        self.state_mut()?
            .pin_mut(role)
            .ok_or(ErrorCode::Device)?
            .tally = forgiven;
        self.persist()?;
        tries::settle(&mut self.keystore, role, forgiven)?;
        Ok(token_key)
    }

    fn random_key(&mut self) -> Result<TokenKey, ErrorCode> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        self.platform
            .fill_random(&mut key[..])
            .map_err(|_| ErrorCode::Device)?;
        Ok(key)
    }

    /// A record that gives `pin` access to `token_key`. Once it is stored,
    /// [`Self::settle`] has to be called with the tally it returns, to lock
    /// every older record of the role.
    fn new_pin(
        &mut self,
        device_secret: &[u8; KEY_LEN],
        role: Role,
        pin: &[u8],
        token_key: &TokenKey,
    ) -> Result<(PinRecord, Tally), ErrorCode> {
        check_pin_length(pin)?;
        let mut salt = [0u8; SALT_LEN];
        self.platform
            .fill_random(&mut salt)
            .map_err(|_| ErrorCode::Device)?;
        // Unreadable storage has no record to replace. Initialising
        // retires both roles first in that case.
        let current = self
            .state
            .as_ref()
            .ok()
            .and_then(|state| state.pin(role))
            .map(|pin| pin.tally);
        let tally = tries::fresh(&mut self.keystore, role, current)?;
        let record = PinRecord::new(device_secret, role, pin, salt, token_key, tally)?;
        Ok((record, tally))
    }

    /// Raises a role's counter to the baseline of its new record.
    fn settle(&mut self, role: Role, tally: Tally) -> Result<(), ErrorCode> {
        tries::settle(&mut self.keystore, role, tally)
    }

    fn init_token(&mut self, so_pin: &[u8], label: String) -> Result<Response, ErrorCode> {
        if label.len() > MAX_LABEL_LEN {
            return Err(ErrorCode::InvalidArgument);
        }
        match &self.state {
            // Re-initialising keeps the security officer PIN and needs it.
            Ok(state) if state.so.is_some() => {
                self.verify_pin(Role::SecurityOfficer, so_pin)?;
            }
            Ok(_) => check_pin_length(so_pin)?,
            // A record that cannot be read took the token key with it, so
            // the keys are already beyond reach and there is no PIN left to
            // ask for. Starting again is the only way out, and it gives
            // nothing away: the wipe below destroys what remains.
            Err(ErrorCode::StorageCorrupt) => {
                check_pin_length(so_pin)?;
                // The records that cannot be read may include one stored
                // just before power failed, with a baseline above its
                // counter. Retiring each role once raises its counter past
                // any such baseline, so that the new records below lock
                // whatever an older copy of storage holds.
                tries::retire(&mut self.keystore, Role::SecurityOfficer, None)?;
                tries::retire(&mut self.keystore, Role::User, None)?;
            }
            Err(code) => return Err(*code),
        }
        // The keys go first. If power fails part-way the token still has its
        // old PINs and fewer keys, and initialising again finishes the job.
        self.end_login();
        self.objects.wipe(&mut self.keystore)?;

        // The user record about to be dropped is settled while it is still
        // the stored one. Were power to fail once the new state is written
        // and before the role is retired below, nothing would be left to
        // say where its counter has to reach.
        let old_user = self
            .state
            .as_ref()
            .ok()
            .and_then(|state| state.user.as_ref())
            .map(|pin| pin.tally);
        if let Some(tally) = old_user {
            self.settle(Role::User, tally)?;
        }

        // A new token key and device secret. Even a copy of the old storage
        // is of no use with the PINs of the new token.
        let device_secret = self.random_key()?;
        let token_key = self.random_key()?;
        let (so, tally) =
            self.new_pin(&device_secret, Role::SecurityOfficer, so_pin, &token_key)?;
        self.state = Ok(TokenState {
            label,
            so: Some(so),
            user: None,
            last_handle: 0,
            device_secret: *device_secret,
            backup: StoredBackupKey::None,
        });
        self.persist()?;
        self.settle(Role::SecurityOfficer, tally)?;
        // The old user PIN is gone from storage. Retire its counter too, so
        // that putting the old storage back does not bring it back.
        tries::retire(&mut self.keystore, Role::User, old_user)?;
        Ok(Response::Ok)
    }

    /// The security officer sets the user PIN. The officer's own PIN opened
    /// the token key at login, which is what lets a forgotten user PIN be
    /// replaced without losing the keys.
    fn init_pin(&mut self, pin: &[u8]) -> Result<Response, ErrorCode> {
        if self.login != Some(Role::SecurityOfficer) {
            return Err(ErrorCode::NotLoggedIn);
        }
        let token_key = self.token_key.clone().ok_or(ErrorCode::NotLoggedIn)?;
        let device_secret = Zeroizing::new(self.state()?.device_secret);
        let (record, tally) = self.new_pin(&device_secret, Role::User, pin, &token_key)?;
        self.state_mut()?.user = Some(record);
        self.persist()?;
        self.settle(Role::User, tally)?;
        Ok(Response::Ok)
    }

    fn set_pin(&mut self, old: &[u8], new: &[u8]) -> Result<Response, ErrorCode> {
        let role = self.login.unwrap_or(Role::User);
        check_pin_length(new)?;
        let token_key = self.verify_pin(role, old)?;
        let device_secret = Zeroizing::new(self.state()?.device_secret);
        let (record, tally) = self.new_pin(&device_secret, role, new, &token_key)?;
        *self.state_mut()?.pin_mut(role).ok_or(ErrorCode::Device)? = record;
        self.persist()?;
        self.settle(role, tally)?;
        Ok(Response::Ok)
    }

    fn log_in(&mut self, role: Role, pin: &[u8]) -> Result<Response, ErrorCode> {
        match self.login {
            Some(current) if current == role => return Err(ErrorCode::AlreadyLoggedIn),
            Some(_) => return Err(ErrorCode::AnotherRoleLoggedIn),
            None => {}
        }
        let token_key = self.verify_pin(role, pin)?;
        // A backup key that older firmware left in the clear is sealed now
        // that there is a token key to seal it under.
        if let StoredBackupKey::Plain(key) = &self.state()?.backup {
            let key = key.clone();
            let sealed = self.seal_backup_key(&key, &token_key)?;
            self.state_mut()?.backup = sealed;
            // Twice, to overwrite both stored copies of the state: the
            // older one still holds the key in the clear.
            self.persist()?;
            self.persist()?;
        }
        if role == Role::User {
            self.objects.unlock(
                &mut self.keystore,
                &token_key,
                &mut PlatformRng(&mut self.platform),
            )?;
        }
        self.login = Some(role);
        self.token_key = Some(token_key);
        Ok(Response::Ok)
    }

    fn log_out(&mut self) -> Result<Response, ErrorCode> {
        let was = self.login;
        self.end_login();
        was.map(|_| Response::Ok).ok_or(ErrorCode::NotLoggedIn)
    }

    /// Keys are only for the user. The security officer manages the token
    /// and is refused them, though the officer's PIN does open the token
    /// key: that is the price of being able to replace a lost user PIN.
    fn require_user(&self) -> Result<(), ErrorCode> {
        if self.login == Some(Role::User) {
            Ok(())
        } else {
            Err(ErrorCode::NotLoggedIn)
        }
    }

    fn generate_key(
        &mut self,
        kind: KeyKind,
        label: String,
        key_id: Vec<u8>,
        usage: Usage,
    ) -> Result<Response, ErrorCode> {
        self.require_user()?;
        if label.len() > MAX_OBJECT_LABEL_LEN || key_id.len() > MAX_KEY_ID_LEN {
            return Err(ErrorCode::InvalidArgument);
        }
        // Also refuses the kinds the device no longer makes.
        if !objects::usage_fits(kind, &usage) {
            return Err(ErrorCode::InvalidArgument);
        }
        // Checked first: an RSA key takes minutes to make.
        if !self.objects.has_room([(kind, label.len(), key_id.len())]) {
            return Err(ErrorCode::StorageFull);
        }

        let (secret, public) = if kind.family() == KeyFamily::Rsa {
            let secret = crypto::rsa_generate(kind, &mut PlatformRng(&mut self.platform))?;
            let public = objects::public_part(kind, &secret).ok_or(ErrorCode::Device)?;
            (secret, public)
        } else {
            // Random bytes are a valid key of the other kinds, except for an
            // elliptic-curve key that is zero or not below the group order.
            // Drawing again in that rare case keeps the key uniform.
            let mut secret = Zeroizing::new(vec![0u8; objects::secret_len(kind)]);
            let mut public = None;
            for _ in 0..8 {
                self.platform
                    .fill_random(&mut secret)
                    .map_err(|_| ErrorCode::Device)?;
                // A P-521 key is 521 bits in 66 bytes. Clearing the seven
                // spare bits leaves a uniform 521-bit number.
                if kind == KeyKind::EcP521 {
                    secret[0] &= 1;
                }
                // In software, not on the engine: this is the public key
                // the world is told, and the engine's answer could only be
                // checked to lie on the curve. A wrong one would be a
                // multiple of the base point by a number close to the key.
                public = objects::public_part(kind, &secret);
                if public.is_some() {
                    break;
                }
            }
            (secret, public.ok_or(ErrorCode::Device)?)
        };

        // Past any key already there, too: a restore cut short leaves keys
        // that the stored last handle does not count.
        let highest = self.objects.handles().into_iter().max().unwrap_or(0);
        let state = self.state_mut()?;
        let handle = state
            .last_handle
            .max(highest)
            .checked_add(1)
            .ok_or(ErrorCode::Device)?;
        state.last_handle = handle;
        self.persist()?;

        let info = ObjectInfo {
            handle,
            kind,
            label,
            key_id,
            usage,
            public,
        };
        let mut nonce = [0u8; objects::NONCE_LEN];
        self.platform
            .fill_random(&mut nonce)
            .map_err(|_| ErrorCode::Device)?;
        let token_key = self.token_key.as_ref().ok_or(ErrorCode::NotLoggedIn)?;
        self.objects
            .create(&mut self.keystore, token_key, nonce, info.clone(), &secret)?;
        Ok(Response::Object(info))
    }

    fn list_objects(&self) -> Result<Response, ErrorCode> {
        self.require_user()?;
        Ok(Response::ObjectHandles(self.objects.handles()))
    }

    fn get_object(&self, handle: u32) -> Result<Response, ErrorCode> {
        self.require_user()?;
        Ok(Response::Object(self.objects.get(handle)?.clone()))
    }

    /// Checks that the key may sign and starts a message for it.
    fn ml_dsa_start(&mut self, handle: u32, context: &[u8]) -> Result<Signing, ErrorCode> {
        self.key(
            handle,
            |kind| kind.family() == KeyFamily::MlDsa,
            |usage| usage.sign,
        )?;
        let public = &self.objects.get(handle)?.public;
        Ok(Signing {
            handle,
            message: crypto::MlDsaMessage::new(public, context)?,
        })
    }

    fn ml_dsa_update(&mut self, data: &[u8]) -> Result<Response, ErrorCode> {
        self.require_user()?;
        let signing = self.signing.as_mut().ok_or(ErrorCode::NoOperation)?;
        if data.len() > MAX_CRYPT_LEN {
            return Err(ErrorCode::InvalidArgument);
        }
        signing.message.update(data);
        Ok(Response::Ok)
    }

    /// Signs a complete message. The key is fetched and checked again here,
    /// so one destroyed since the start is not used.
    fn ml_dsa_finish(&mut self, signing: Signing) -> Result<Response, ErrorCode> {
        let (kind, seed) = self.key(
            signing.handle,
            |kind| kind.family() == KeyFamily::MlDsa,
            |usage| usage.sign,
        )?;
        // Fresh randomness in every signature, as the standard recommends.
        // It also blunts attacks that make the device sign the same message
        // twice while disturbing it.
        let mut randomness = Zeroizing::new([0u8; 32]);
        self.platform
            .fill_random(&mut randomness[..])
            .map_err(|_| ErrorCode::Device)?;
        self.ml_dsa_keys
            .sign(
                signing.handle,
                kind,
                &seed,
                &signing.message.finish(),
                &randomness,
            )
            .map(Response::Data)
    }

    /// Signs a mu the host computed. The device cannot tell which message
    /// it stands for, but the host could as well have sent the message.
    fn ml_dsa_sign_mu(&mut self, handle: u32, mu: &[u8]) -> Result<Response, ErrorCode> {
        let (kind, seed) = self.key(
            handle,
            |kind| kind.family() == KeyFamily::MlDsa,
            |usage| usage.sign,
        )?;
        let mu: &[u8; ML_DSA_MU_LEN] = mu.try_into().map_err(|_| ErrorCode::InvalidArgument)?;
        let mut randomness = Zeroizing::new([0u8; 32]);
        self.platform
            .fill_random(&mut randomness[..])
            .map_err(|_| ErrorCode::Device)?;
        self.ml_dsa_keys
            .sign(handle, kind, &seed, mu, &randomness)
            .map(Response::Data)
    }

    /// Fetches a key for one operation, if the user is logged in, the key is
    /// of the right kind and its usage flags allow the operation. The key is
    /// read from storage for this use and wiped from memory when the caller
    /// drops it.
    fn key(
        &mut self,
        handle: u32,
        right_kind: fn(KeyKind) -> bool,
        allowed: fn(&Usage) -> bool,
    ) -> Result<(KeyKind, Zeroizing<Vec<u8>>), ErrorCode> {
        self.require_user()?;
        let info = self.objects.get(handle)?;
        let kind = info.kind;
        if !right_kind(kind) {
            return Err(ErrorCode::KeyTypeMismatch);
        }
        if !allowed(&info.usage) {
            return Err(ErrorCode::KeyNotPermitted);
        }
        let token_key = self.token_key.as_ref().ok_or(ErrorCode::NotLoggedIn)?;
        let secret = self.objects.secret(&mut self.keystore, token_key, handle)?;
        Ok((kind, secret))
    }

    fn destroy_object(&mut self, handle: u32) -> Result<Response, ErrorCode> {
        self.require_user()?;
        self.objects.destroy(&mut self.keystore, handle)?;
        self.blinding.clear();
        self.ml_dsa_keys.clear();
        Ok(Response::Ok)
    }

    /// Backups are the officer's. The officer's PIN opens the token key
    /// already, so this gives the role nothing it could not reach.
    fn require_officer(&self) -> Result<&TokenKey, ErrorCode> {
        match (self.login, &self.token_key) {
            (Some(Role::SecurityOfficer), Some(key)) => Ok(key),
            _ => Err(ErrorCode::NotLoggedIn),
        }
    }

    /// The officer's login does not read the keys, so a backup reads them
    /// first.
    fn index_keys(&mut self) -> Result<(), ErrorCode> {
        let token_key = self.require_officer()?.clone();
        self.objects.unlock(
            &mut self.keystore,
            &token_key,
            &mut PlatformRng(&mut self.platform),
        )
    }

    /// Seals a backup key under the token key, for the token state.
    fn seal_backup_key(
        &mut self,
        key: &backup::BackupKey,
        token_key: &TokenKey,
    ) -> Result<StoredBackupKey, ErrorCode> {
        let mut nonce = [0u8; token::BACKUP_KEY_NONCE_LEN];
        self.platform
            .fill_random(&mut nonce)
            .map_err(|_| ErrorCode::Device)?;
        StoredBackupKey::seal(key, token_key, nonce)
    }

    /// Derives the backup key for `passphrase` at this firmware's cost, with
    /// a fresh salt, and stores it sealed under the token key.
    fn store_backup_passphrase(&mut self, passphrase: &[u8]) -> Result<(), ErrorCode> {
        let token_key = self.require_officer()?.clone();
        let mut salt = [0u8; backup::SALT_LEN];
        self.platform
            .fill_random(&mut salt)
            .map_err(|_| ErrorCode::Device)?;
        let key = backup::BackupKey::derive(passphrase, backup::MEMORY_KIB, backup::PASSES, salt)?;
        let sealed = self.seal_backup_key(&key, &token_key)?;
        self.state_mut()?.backup = sealed;
        Ok(())
    }

    fn set_backup_passphrase(&mut self, old: &[u8], new: &[u8]) -> Result<Response, ErrorCode> {
        let token_key = self.require_officer()?.clone();
        backup::check_passphrase_length(new)?;
        if let Some(current) = self.state()?.backup.open(&token_key)? {
            if !current.matches(old)? {
                return Err(ErrorCode::PassphraseIncorrect);
            }
        }
        self.store_backup_passphrase(new)?;
        self.persist()?;
        Ok(Response::Ok)
    }

    /// Seals every key into a new backup.
    fn seal_backup(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let token_key = self.require_officer()?.clone();
        let key = self
            .state()?
            .backup
            .open(&token_key)?
            .ok_or(ErrorCode::NoBackupPassphrase)?;
        self.index_keys()?;
        let mut keys = Vec::new();
        for handle in self.objects.handles() {
            let info = self.objects.get(handle)?.clone();
            let secret = self
                .objects
                .secret(&mut self.keystore, &token_key, handle)?;
            keys.push(backup::Entry {
                handle,
                kind: info.kind,
                label: info.label,
                key_id: info.key_id,
                usage: info.usage,
                secret: secret.to_vec(),
            });
        }
        let contents = backup::Contents {
            last_handle: self.state()?.last_handle,
            keys,
        };
        let mut nonce = [0u8; backup::NONCE_LEN];
        self.platform
            .fill_random(&mut nonce)
            .map_err(|_| ErrorCode::Device)?;
        backup::seal(&key, nonce, &contents)
    }

    fn backup_read(&mut self, offset: u32) -> Result<Response, ErrorCode> {
        self.require_officer()?;
        if offset == 0 {
            self.transfer = None;
            let blob = self.seal_backup()?;
            self.transfer = Some(Transfer::Export(blob));
        }
        let Some(Transfer::Export(blob)) = &self.transfer else {
            return Err(ErrorCode::NoOperation);
        };
        let start = offset as usize;
        let chunk = blob
            .get(start..blob.len().min(start.saturating_add(BACKUP_CHUNK_LEN)))
            .ok_or(ErrorCode::InvalidArgument)?;
        Ok(Response::Data(chunk.to_vec()))
    }

    fn restore_write(&mut self, offset: u32, data: Vec<u8>) -> Result<Response, ErrorCode> {
        self.require_officer()?;
        if data.len() > BACKUP_CHUNK_LEN {
            return Err(ErrorCode::InvalidArgument);
        }
        if offset == 0 {
            self.transfer = Some(Transfer::Import(Vec::new()));
        }
        let Some(Transfer::Import(blob)) = &mut self.transfer else {
            return Err(ErrorCode::NoOperation);
        };
        if offset as usize != blob.len() || blob.len() + data.len() > MAX_BACKUP_LEN {
            return Err(ErrorCode::InvalidArgument);
        }
        blob.extend_from_slice(&data);
        Ok(Response::Ok)
    }

    /// Stores the keys of the backup that was sent.
    ///
    /// Only a token on which no key has been made since it was initialised
    /// takes a backup, so handles cannot collide. A restore that power cut
    /// short can be run again: keys already there are left as they are.
    fn restore_finish(&mut self, passphrase: &[u8]) -> Result<Response, ErrorCode> {
        self.require_officer()?;
        let blob = match self.transfer.take() {
            Some(Transfer::Import(blob)) => blob,
            _ => return Err(ErrorCode::NoOperation),
        };
        if self.state()?.last_handle != 0 {
            return Err(ErrorCode::TokenNotEmpty);
        }
        let contents = backup::open(passphrase, &blob)?;
        let publics = contents.check()?;
        self.index_keys()?;

        let mut missing = Vec::new();
        for (entry, public) in contents.keys.iter().zip(publics) {
            let info = ObjectInfo {
                handle: entry.handle,
                kind: entry.kind,
                label: entry.label.clone(),
                key_id: entry.key_id.clone(),
                usage: entry.usage,
                public,
            };
            match self.objects.get(entry.handle) {
                Ok(there) if *there == info => {}
                Ok(_) => return Err(ErrorCode::TokenNotEmpty),
                Err(_) => missing.push((info, &entry.secret)),
            }
        }
        let room = missing
            .iter()
            .map(|(info, _)| (info.kind, info.label.len(), info.key_id.len()));
        if !self.objects.has_room(room) {
            return Err(ErrorCode::StorageFull);
        }
        let token_key = self.require_officer()?.clone();
        for (info, secret) in missing {
            let mut nonce = [0u8; objects::NONCE_LEN];
            self.platform
                .fill_random(&mut nonce)
                .map_err(|_| ErrorCode::Device)?;
            self.objects
                .create(&mut self.keystore, &token_key, nonce, info, secret)?;
        }

        // Handles go on from the highest the backup's token gave out, or
        // from a key a restore cut short left behind, if that is higher.
        let highest = self.objects.handles().into_iter().max().unwrap_or(0);
        self.state_mut()?.last_handle = contents.last_handle.max(highest);
        // The passphrase that opened the backup protects the next one too,
        // unless the officer has set another. The key is derived again at
        // this firmware's cost and with a new salt: the cost a backup names
        // is whatever its writer chose, and must not become the token's.
        if !self.state()?.backup.is_set() {
            self.store_backup_passphrase(passphrase)?;
        }
        self.persist()?;
        Ok(Response::Ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) struct TestPlatform {
        rng_ok: bool,
        next: u64,
    }

    impl Platform for TestPlatform {
        fn model(&self) -> &str {
            "test"
        }
        fn serial(&self) -> String {
            "T0000001".into()
        }
        fn is_developer(&self) -> bool {
            true
        }
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), PlatformError> {
            if !self.rng_ok {
                return Err(PlatformError);
            }
            // A counter run through SHAKE256: repeatable, and random enough
            // for RSA key generation, which a bare counter is not.
            use shake::{ExtendableOutput, Shake256, Update, XofReader};
            self.next = self.next.wrapping_add(1);
            let mut hasher = Shake256::default();
            hasher.update(b"baohsm test randomness");
            hasher.update(&self.next.to_le_bytes());
            hasher.finalize_xof().read(buf);
            Ok(())
        }
    }

    type TestHsm = Hsm<TestPlatform, MemoryKeyStore>;

    const SO_PIN: &[u8] = b"so-secret";
    const USER_PIN: &[u8] = b"123456";

    pub(crate) fn platform() -> TestPlatform {
        TestPlatform {
            rng_ok: true,
            next: 0,
        }
    }

    fn hsm() -> TestHsm {
        Hsm::new(platform(), MemoryKeyStore::new())
    }

    fn error(code: ErrorCode) -> Response {
        Response::Error(code)
    }

    fn login(hsm: &mut TestHsm, role: Role, pin: &[u8]) -> Response {
        hsm.handle(Request::Login {
            role,
            pin: pin.to_vec(),
        })
    }

    fn status(hsm: &mut TestHsm) -> StatusInfo {
        match hsm.handle(Request::Status) {
            Response::Status(info) => info,
            other => panic!("expected status, got {other:?}"),
        }
    }

    /// A token with both PINs set and nobody logged in.
    fn ready() -> TestHsm {
        let mut hsm = hsm();
        let init = Request::InitToken {
            so_pin: SO_PIN.to_vec(),
            label: "test token".into(),
        };
        assert_eq!(hsm.handle(init), Response::Ok);
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::InitPin {
                pin: USER_PIN.to_vec()
            }),
            Response::Ok
        );
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        hsm
    }

    /// Restarts the device, keeping its storage.
    fn power_cycle(hsm: TestHsm) -> TestHsm {
        Hsm::new(platform(), hsm.keystore)
    }

    #[test]
    fn hello_reports_identity() {
        let Response::Hello(info) = hsm().handle(Request::Hello) else {
            panic!("expected a hello response");
        };
        assert_eq!(info.protocol, frame::VERSION);
        assert_eq!(info.firmware, FIRMWARE_VERSION);
        assert_eq!(info.model, "test");
        assert_eq!(info.serial, "T0000001");
        assert!(info.developer);
    }

    #[test]
    fn collateral_needs_a_chip() {
        // The test platform, like the emulator, has no collateral to show,
        // and the request needs no login.
        assert_eq!(
            hsm().handle(Request::Collateral),
            Response::Error(ErrorCode::Unsupported)
        );
    }

    #[test]
    fn firmware_version_matches_the_crate() {
        let text = alloc::format!(
            "{}.{}.{}",
            FIRMWARE_VERSION.major,
            FIRMWARE_VERSION.minor,
            FIRMWARE_VERSION.patch
        );
        assert_eq!(text, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn random_respects_the_limit() {
        let Response::Random(bytes) = hsm().handle(Request::GetRandom { len: 4 }) else {
            panic!("expected random bytes");
        };
        assert_eq!(bytes.len(), 4);
        assert_eq!(
            hsm().handle(Request::GetRandom {
                len: MAX_RANDOM + 1
            }),
            error(ErrorCode::InvalidArgument)
        );
        let mut broken = Hsm::new(
            TestPlatform {
                rng_ok: false,
                next: 0,
            },
            MemoryKeyStore::new(),
        );
        assert_eq!(
            broken.handle(Request::GetRandom { len: 4 }),
            error(ErrorCode::Device)
        );
    }

    #[test]
    fn malformed_bytes_get_an_error_response() {
        let reply = hsm().handle_bytes(&[0xFF, 0xFF]);
        assert_eq!(
            message::decode::<Response>(&reply),
            Ok(error(ErrorCode::Malformed))
        );
    }

    #[test]
    fn a_fresh_token_is_uninitialised() {
        let mut hsm = hsm();
        let info = status(&mut hsm);
        assert!(!info.initialized && !info.user_pin_set);
        assert_eq!(info.login, None);
        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::UserPinNotSet)
        );
        assert_eq!(
            login(&mut hsm, Role::SecurityOfficer, SO_PIN),
            error(ErrorCode::TokenNotInitialized)
        );
        assert_eq!(
            hsm.handle(Request::InitPin {
                pin: USER_PIN.to_vec()
            }),
            error(ErrorCode::NotLoggedIn)
        );
    }

    #[test]
    fn setup_then_login() {
        let mut hsm = ready();
        let info = status(&mut hsm);
        assert!(info.initialized && info.user_pin_set);
        assert_eq!(info.label, "test token");
        assert_eq!(
            (info.user_tries_left, info.so_tries_left),
            (USER_MAX_TRIES, SO_MAX_TRIES)
        );

        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(status(&mut hsm).login, Some(Role::User));
        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::AlreadyLoggedIn)
        );
        assert_eq!(
            login(&mut hsm, Role::SecurityOfficer, SO_PIN),
            error(ErrorCode::AnotherRoleLoggedIn)
        );
        // The user may not set the user PIN the way the security officer does.
        assert_eq!(
            hsm.handle(Request::InitPin {
                pin: USER_PIN.to_vec()
            }),
            error(ErrorCode::NotLoggedIn)
        );
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(hsm.handle(Request::Logout), error(ErrorCode::NotLoggedIn));
    }

    #[test]
    fn pins_are_role_specific() {
        let mut hsm = ready();
        assert_eq!(
            login(&mut hsm, Role::User, SO_PIN),
            error(ErrorCode::PinIncorrect)
        );
        assert_eq!(
            login(&mut hsm, Role::SecurityOfficer, b"123456"),
            error(ErrorCode::PinIncorrect)
        );
    }

    #[test]
    fn pin_length_is_enforced_without_spending_a_try() {
        let mut hsm = ready();
        assert_eq!(
            login(&mut hsm, Role::User, b"12345"),
            error(ErrorCode::PinLength)
        );
        assert_eq!(
            login(&mut hsm, Role::User, &[b'1'; 65]),
            error(ErrorCode::PinLength)
        );
        assert_eq!(status(&mut hsm).user_tries_left, USER_MAX_TRIES);

        let mut fresh = self::hsm();
        let short = Request::InitToken {
            so_pin: b"short".to_vec(),
            label: String::new(),
        };
        assert_eq!(fresh.handle(short), error(ErrorCode::PinLength));
        let long_label = Request::InitToken {
            so_pin: SO_PIN.to_vec(),
            label: "x".repeat(33),
        };
        assert_eq!(fresh.handle(long_label), error(ErrorCode::InvalidArgument));
        assert!(!status(&mut fresh).initialized);
    }

    #[test]
    fn wrong_pins_lock_the_user_and_the_officer_unlocks() {
        let mut hsm = ready();
        for left in (0..USER_MAX_TRIES).rev() {
            assert_eq!(
                login(&mut hsm, Role::User, b"wrong-pin"),
                error(ErrorCode::PinIncorrect)
            );
            assert_eq!(status(&mut hsm).user_tries_left, left);
        }
        // Locked: even the right PIN is refused.
        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::PinLocked)
        );

        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::InitPin {
                pin: b"new-user-pin".to_vec()
            }),
            Response::Ok
        );
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::PinIncorrect)
        );
        assert_eq!(login(&mut hsm, Role::User, b"new-user-pin"), Response::Ok);
        assert_eq!(status(&mut hsm).user_tries_left, USER_MAX_TRIES);
    }

    #[test]
    fn a_correct_pin_resets_the_count() {
        let mut hsm = ready();
        assert_eq!(
            login(&mut hsm, Role::User, b"wrong-pin"),
            error(ErrorCode::PinIncorrect)
        );
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(status(&mut hsm).user_tries_left, USER_MAX_TRIES);
    }

    #[test]
    fn state_survives_a_power_cycle_and_login_does_not() {
        let mut hsm = ready();
        assert_eq!(
            login(&mut hsm, Role::User, b"wrong-pin"),
            error(ErrorCode::PinIncorrect)
        );
        assert_eq!(
            login(&mut hsm, Role::User, b"wrong-pin"),
            error(ErrorCode::PinIncorrect)
        );
        let mut hsm = power_cycle(hsm);
        let info = status(&mut hsm);
        assert!(info.initialized && info.user_pin_set);
        assert_eq!(info.label, "test token");
        assert_eq!(info.user_tries_left, USER_MAX_TRIES - 2);

        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        let mut hsm = power_cycle(hsm);
        assert_eq!(status(&mut hsm).login, None);
    }

    #[test]
    fn closing_the_link_logs_out() {
        let mut hsm = ready();
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        hsm.link_closed();
        assert_eq!(status(&mut hsm).login, None);
    }

    #[test]
    fn the_attempt_is_counted_before_the_answer() {
        // If the counter cannot be raised the PIN is not checked at all.
        struct Stuck(MemoryKeyStore);
        impl KeyStore for Stuck {
            fn wrap(&mut self, d: &str, p: &[u8]) -> Result<Vec<u8>, PlatformError> {
                self.0.wrap(d, p)
            }
            fn unwrap(&mut self, d: &str, w: &[u8]) -> Result<Vec<u8>, PlatformError> {
                self.0.unwrap(d, w)
            }
            fn read_slot(&mut self, i: usize) -> Result<[u8; 32], PlatformError> {
                self.0.read_slot(i)
            }
            fn write_slot(&mut self, i: usize, d: &[u8; 32]) -> Result<(), PlatformError> {
                self.0.write_slot(i, d)
            }
            fn slot_count(&self) -> usize {
                self.0.slot_count()
            }
            fn counter(&mut self, i: usize) -> Result<u32, PlatformError> {
                self.0.counter(i)
            }
            fn increment_counter(&mut self, _: usize) -> Result<(), PlatformError> {
                Err(PlatformError)
            }
        }
        let ready = ready();
        let mut hsm = Hsm::new(platform(), Stuck(ready.keystore));
        let reply = hsm.handle(Request::Login {
            role: Role::User,
            pin: USER_PIN.to_vec(),
        });
        assert_eq!(reply, error(ErrorCode::Device));
        assert!(
            matches!(hsm.handle(Request::Status), Response::Status(info) if info.login.is_none())
        );
    }

    /// The token's storage, to be put back later.
    fn snapshot(hsm: &mut TestHsm) -> Vec<[u8; 32]> {
        (0..SLOTS_USED)
            .map(|slot| hsm.keystore.read_slot(slot).unwrap())
            .collect()
    }

    /// Puts storage back as it was, as someone with the chip could. The
    /// counters stay where they are.
    fn roll_back(hsm: TestHsm, slots: &[[u8; 32]]) -> TestHsm {
        let mut keystore = hsm.keystore;
        for (slot, data) in slots.iter().enumerate() {
            keystore.write_slot(slot, data).unwrap();
        }
        Hsm::new(platform(), keystore)
    }

    #[test]
    fn rolling_storage_back_gives_no_more_guesses() {
        let mut hsm = ready();
        let before = snapshot(&mut hsm);
        for _ in 0..USER_MAX_TRIES {
            assert_eq!(
                login(&mut hsm, Role::User, b"wrong-pin"),
                error(ErrorCode::PinIncorrect)
            );
        }
        let mut hsm = roll_back(hsm, &before);
        assert_eq!(status(&mut hsm).user_tries_left, 0);
        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::PinLocked)
        );
    }

    #[test]
    fn a_replaced_pin_cannot_be_rolled_back_in() {
        let mut hsm = ready();
        let before = snapshot(&mut hsm);
        let change = Request::SetPin {
            old: USER_PIN.to_vec(),
            new: b"abcdef".to_vec(),
        };
        assert_eq!(hsm.handle(change), Response::Ok);
        let mut hsm = roll_back(hsm, &before);
        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::PinLocked)
        );
    }

    #[test]
    fn a_worn_counter_is_left_behind() {
        let mut hsm = ready();
        let counter = tries::bank(Role::User).start;
        while hsm.keystore.counter(counter).unwrap() < tries::ROTATE_AT {
            hsm.keystore.increment_counter(counter).unwrap();
        }
        // The raised counter shows as wrong attempts until the PIN works.
        assert_eq!(status(&mut hsm).user_tries_left, 0);
        let before = snapshot(&mut hsm);
        // Locked, so put the old baseline in reach: log in as the officer
        // and set the user PIN again.
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::InitPin {
                pin: USER_PIN.to_vec()
            }),
            Response::Ok
        );
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.keystore.counter(counter + 1).unwrap(),
            u32::from(USER_MAX_TRIES) + 1
        );
        assert_eq!(status(&mut hsm).user_tries_left, USER_MAX_TRIES);

        let mut hsm = roll_back(hsm, &before);
        assert_eq!(status(&mut hsm).user_tries_left, 0);
    }

    #[test]
    fn a_wiped_token_cannot_be_rolled_back_in() {
        let mut hsm = ready();
        let before = snapshot(&mut hsm);
        let init = Request::InitToken {
            so_pin: SO_PIN.to_vec(),
            label: "again".into(),
        };
        assert_eq!(hsm.handle(init), Response::Ok);
        let mut hsm = roll_back(hsm, &before);
        let info = status(&mut hsm);
        assert_eq!((info.user_tries_left, info.so_tries_left), (0, 0));
        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::PinLocked)
        );
    }

    #[test]
    fn changing_a_pin_needs_the_old_one() {
        let mut hsm = ready();
        let change = |old: &[u8], new: &[u8]| Request::SetPin {
            old: old.to_vec(),
            new: new.to_vec(),
        };
        // Nobody logged in: the user PIN is the one changed.
        assert_eq!(
            hsm.handle(change(b"wrong-pin", b"abcdef")),
            error(ErrorCode::PinIncorrect)
        );
        assert_eq!(status(&mut hsm).user_tries_left, USER_MAX_TRIES - 1);
        assert_eq!(
            hsm.handle(change(USER_PIN, b"abc")),
            error(ErrorCode::PinLength)
        );
        assert_eq!(hsm.handle(change(USER_PIN, b"abcdef")), Response::Ok);
        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::PinIncorrect)
        );
        assert_eq!(login(&mut hsm, Role::User, b"abcdef"), Response::Ok);
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);

        // Security officer logged in: their own PIN is the one changed.
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(hsm.handle(change(SO_PIN, b"new-so-pin")), Response::Ok);
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(
            login(&mut hsm, Role::SecurityOfficer, SO_PIN),
            error(ErrorCode::PinIncorrect)
        );
        assert_eq!(
            login(&mut hsm, Role::SecurityOfficer, b"new-so-pin"),
            Response::Ok
        );
    }

    #[test]
    fn reinitialising_needs_the_officer_pin_and_wipes_the_user_pin() {
        let mut hsm = ready();
        let init = |pin: &[u8]| Request::InitToken {
            so_pin: pin.to_vec(),
            label: "again".into(),
        };
        assert_eq!(
            hsm.handle(init(b"not-the-pin")),
            error(ErrorCode::PinIncorrect)
        );
        assert_eq!(status(&mut hsm).label, "test token");
        assert_eq!(status(&mut hsm).so_tries_left, SO_MAX_TRIES - 1);

        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(hsm.handle(init(SO_PIN)), Response::Ok);
        let info = status(&mut hsm);
        assert_eq!(info.label, "again");
        assert!(info.initialized && !info.user_pin_set);
        assert_eq!(info.login, None);
        assert_eq!(info.so_tries_left, SO_MAX_TRIES);
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
    }

    fn generate(hsm: &mut TestHsm, kind: KeyKind, label: &str) -> Response {
        let usage = match kind {
            KeyKind::Aes256 => Usage {
                encrypt: true,
                decrypt: true,
                ..Usage::default()
            },
            _ => Usage {
                sign: true,
                verify: true,
                ..Usage::default()
            },
        };
        hsm.handle(Request::GenerateKey {
            kind,
            label: label.into(),
            key_id: vec![0xAB],
            usage,
        })
    }

    fn object(response: Response) -> ObjectInfo {
        match response {
            Response::Object(info) => info,
            other => panic!("expected an object, got {other:?}"),
        }
    }

    /// A token with the user logged in.
    fn unlocked() -> TestHsm {
        let mut hsm = ready();
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        hsm
    }

    #[test]
    fn keys_need_the_user() {
        let mut hsm = ready();
        let denied = error(ErrorCode::NotLoggedIn);
        assert_eq!(generate(&mut hsm, KeyKind::Aes256, "k"), denied);
        assert_eq!(hsm.handle(Request::ListObjects), denied);
        assert_eq!(hsm.handle(Request::GetObject { handle: 1 }), denied);
        assert_eq!(hsm.handle(Request::DestroyObject { handle: 1 }), denied);
        // The security officer is not the user.
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(generate(&mut hsm, KeyKind::Aes256, "k"), denied);
        assert_eq!(hsm.handle(Request::ListObjects), denied);
    }

    #[test]
    fn generates_each_kind_of_key() {
        let mut hsm = unlocked();
        let aes = object(generate(&mut hsm, KeyKind::Aes256, "seal"));
        assert_eq!((aes.handle, aes.label.as_str()), (1, "seal"));
        assert_eq!(aes.key_id, [0xAB]);
        assert!(aes.public.is_empty() && aes.usage.encrypt && !aes.usage.sign);

        let ed = object(generate(&mut hsm, KeyKind::Ed25519, "leaf"));
        assert_eq!((ed.handle, ed.public.len()), (2, 32));
        let p384 = object(generate(&mut hsm, KeyKind::EcP384, "ca"));
        assert_eq!((p384.handle, p384.public.len(), p384.public[0]), (3, 97, 4));
        // An RSA key's public part is its modulus, whose top bit is set.
        let rsa = object(generate(&mut hsm, KeyKind::Rsa3072, "tls"));
        assert_eq!((rsa.handle, rsa.public.len()), (4, 384));
        assert!(rsa.public[0] & 0x80 != 0);

        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![1, 2, 3, 4])
        );
        assert_eq!(object(hsm.handle(Request::GetObject { handle: 3 })), p384);
        assert_eq!(status(&mut hsm).objects, 4);
    }

    #[test]
    fn rejects_keys_it_cannot_honour() {
        let mut hsm = unlocked();
        let request = |kind, label: &str, key_id: Vec<u8>, usage| Request::GenerateKey {
            kind,
            label: label.into(),
            key_id,
            usage,
        };
        let invalid = error(ErrorCode::InvalidArgument);
        let sign = Usage {
            sign: true,
            ..Usage::default()
        };
        let encrypt = Usage {
            encrypt: true,
            ..Usage::default()
        };
        assert_eq!(
            hsm.handle(request(KeyKind::Aes256, "k", vec![], sign)),
            invalid
        );
        assert_eq!(
            hsm.handle(request(KeyKind::EcP384, "k", vec![], encrypt)),
            invalid
        );
        assert_eq!(
            hsm.handle(request(KeyKind::Aes256, &"x".repeat(65), vec![], encrypt)),
            invalid
        );
        assert_eq!(
            hsm.handle(request(KeyKind::Aes256, "k", vec![0; 33], encrypt)),
            invalid
        );
        // P-256 is no longer made, and RSA keys do not wrap.
        assert_eq!(
            hsm.handle(request(KeyKind::RetiredEcP256, "k", vec![], sign)),
            invalid
        );
        let wrap = Usage {
            wrap: true,
            ..Usage::default()
        };
        assert_eq!(
            hsm.handle(request(KeyKind::Rsa3072, "k", vec![], wrap)),
            invalid
        );
        assert_eq!(status(&mut hsm).objects, 0);

        let mut broken = unlocked();
        broken.platform.rng_ok = false;
        assert_eq!(
            generate(&mut broken, KeyKind::Aes256, "k"),
            error(ErrorCode::Device)
        );
    }

    #[test]
    fn keys_survive_a_power_cycle() {
        let mut hsm = unlocked();
        let aes = object(generate(&mut hsm, KeyKind::Aes256, "seal"));
        let ec = object(generate(&mut hsm, KeyKind::EcP384, "ca"));
        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            object(hsm.handle(Request::GetObject { handle: aes.handle })),
            aes
        );
        // The public key is derived again from the stored secret, so a match
        // shows the same secret came back.
        assert_eq!(
            object(hsm.handle(Request::GetObject { handle: ec.handle })),
            ec
        );
    }

    #[test]
    fn destroyed_keys_are_gone_and_handles_are_not_reused() {
        let mut hsm = unlocked();
        generate(&mut hsm, KeyKind::Aes256, "a");
        generate(&mut hsm, KeyKind::Aes256, "b");
        assert_eq!(
            hsm.handle(Request::DestroyObject { handle: 2 }),
            Response::Ok
        );
        let missing = error(ErrorCode::ObjectNotFound);
        assert_eq!(hsm.handle(Request::DestroyObject { handle: 2 }), missing);
        assert_eq!(hsm.handle(Request::GetObject { handle: 2 }), missing);
        assert_eq!(object(generate(&mut hsm, KeyKind::Aes256, "c")).handle, 3);

        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![1, 3])
        );
        assert_eq!(object(generate(&mut hsm, KeyKind::Aes256, "d")).handle, 4);
    }

    #[test]
    fn the_token_fills_up() {
        let mut hsm = unlocked();
        let room = (hsm.keystore.slot_count() - SLOTS_USED) / objects::OBJECT_SLOTS;
        for _ in 0..room {
            object(generate(&mut hsm, KeyKind::Aes256, "k"));
        }
        assert_eq!(
            generate(&mut hsm, KeyKind::Aes256, "k"),
            error(ErrorCode::StorageFull)
        );
        // The refused request did not use up a handle.
        assert_eq!(
            hsm.handle(Request::DestroyObject { handle: 1 }),
            Response::Ok
        );
        assert_eq!(
            object(generate(&mut hsm, KeyKind::Aes256, "k")).handle,
            room as u32 + 1
        );
    }

    /// A key record copied to a second place, as someone with the chip
    /// could, is listed once, and destroying the key destroys the copy.
    #[test]
    fn a_copied_key_record_is_listed_once_and_destroyed_with_the_key() {
        let mut hsm = ready();
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        let key = object(generate(&mut hsm, KeyKind::Ed25519, "one"));
        // The record is in the first block; the second is free.
        for slot in 0..objects::OBJECT_SLOTS {
            let data = hsm.keystore.read_slot(SLOTS_USED + slot).unwrap();
            hsm.keystore
                .write_slot(SLOTS_USED + objects::OBJECT_SLOTS + slot, &data)
                .unwrap();
        }

        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![key.handle])
        );
        assert_eq!(
            hsm.handle(Request::DestroyObject { handle: key.handle }),
            Response::Ok
        );

        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![])
        );
    }

    /// An RSA key with every usage the token allows for one.
    fn rsa_key(hsm: &mut TestHsm, kind: KeyKind, label: &str) -> ObjectInfo {
        object(hsm.handle(Request::GenerateKey {
            kind,
            label: label.into(),
            key_id: vec![],
            usage: Usage {
                sign: true,
                verify: true,
                encrypt: true,
                decrypt: true,
                ..Usage::default()
            },
        }))
    }

    fn rsa_public(key: &ObjectInfo) -> rsa::PublicKey {
        use rsa::BoxedUint;
        let bits = key.kind.rsa_bits().unwrap() as u32;
        let n = BoxedUint::from_be_slice(&key.public, bits).unwrap();
        let e = BoxedUint::from(message::RSA_PUBLIC_EXPONENT);
        rsa::PublicKey::new(n, e).unwrap()
    }

    #[test]
    fn rsa_keys_sign_and_decrypt() {
        use message::HashAlg;
        use rsa::{Oaep, Pkcs1v15Sign, Pss};
        let mut hsm = unlocked();
        let key = rsa_key(&mut hsm, KeyKind::Rsa4096, "ca");
        let public = rsa_public(&key);

        // A SHA-256 DigestInfo, as the host builds it.
        let mut info = vec![
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        info.extend_from_slice(&[7; 32]);
        let request = Request::RsaPkcs1Sign {
            handle: key.handle,
            data: info.clone(),
        };
        let Response::Data(signature) = hsm.handle(request) else {
            panic!("expected a signature");
        };
        assert_eq!(signature.len(), 512);
        assert!(
            public
                .verify(Pkcs1v15Sign::new_unprefixed(), &info, &signature)
                .is_ok()
        );

        let request = Request::RsaPssSign {
            handle: key.handle,
            hash: HashAlg::Sha384,
            salt_len: 48,
            digest: vec![9; 48],
        };
        let Response::Data(signature) = hsm.handle(request) else {
            panic!("expected a signature");
        };
        let scheme = Pss::<sha2::Sha384>::new_with_salt(48);
        assert!(public.verify(scheme, &[9; 48], &signature).is_ok());

        let mut rng = platform();
        let ciphertext = public
            .encrypt(
                &mut PlatformRng(&mut rng),
                Oaep::<sha2::Sha256>::new_with_label(b"label".to_vec()),
                b"a wrapped key",
            )
            .unwrap();
        let decrypt = |label: &[u8], ciphertext: &[u8]| Request::RsaOaepDecrypt {
            handle: key.handle,
            hash: HashAlg::Sha256,
            label: label.to_vec(),
            ciphertext: ciphertext.to_vec(),
        };
        assert_eq!(
            hsm.handle(decrypt(b"label", &ciphertext)),
            Response::Data(b"a wrapped key".to_vec())
        );
        assert_eq!(
            hsm.handle(decrypt(b"other", &ciphertext)),
            error(ErrorCode::DecryptFailed)
        );

        // The key takes more than one block, and comes back whole.
        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            object(hsm.handle(Request::GetObject { handle: key.handle })),
            key
        );
        assert_eq!(
            hsm.handle(decrypt(b"label", &ciphertext)),
            Response::Data(b"a wrapped key".to_vec())
        );
    }

    #[test]
    fn rsa_and_ed25519_check_kind_and_usage() {
        use message::HashAlg;
        let mut hsm = unlocked();
        let signer = object(generate(&mut hsm, KeyKind::Rsa3072, "sign only")).handle;
        let ed = object(generate(&mut hsm, KeyKind::Ed25519, "ed")).handle;
        let decrypt = |handle| Request::RsaOaepDecrypt {
            handle,
            hash: HashAlg::Sha256,
            label: vec![],
            ciphertext: vec![1; 384],
        };
        assert_eq!(
            hsm.handle(decrypt(signer)),
            error(ErrorCode::KeyNotPermitted)
        );
        assert_eq!(hsm.handle(decrypt(ed)), error(ErrorCode::KeyTypeMismatch));
        let pkcs1 = |handle| Request::RsaPkcs1Sign {
            handle,
            data: vec![1; 32],
        };
        assert!(matches!(hsm.handle(pkcs1(signer)), Response::Data(_)));
        assert_eq!(hsm.handle(pkcs1(ed)), error(ErrorCode::KeyTypeMismatch));

        let ed_sign = |handle, message: &[u8]| Request::Ed25519Sign {
            handle,
            message: message.to_vec(),
        };
        let Response::Data(signature) = hsm.handle(ed_sign(ed, b"message")) else {
            panic!("expected a signature");
        };
        assert_eq!(signature.len(), 64);
        assert_eq!(
            hsm.handle(ed_sign(signer, b"message")),
            error(ErrorCode::KeyTypeMismatch)
        );
        let ecdsa = Request::EcdsaSign {
            handle: ed,
            digest: vec![1; 32],
        };
        assert_eq!(hsm.handle(ecdsa), error(ErrorCode::KeyTypeMismatch));
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(
            hsm.handle(ed_sign(ed, b"message")),
            error(ErrorCode::NotLoggedIn)
        );
    }

    #[test]
    fn room_is_checked_before_a_key_is_made() {
        let mut hsm = unlocked();
        let blocks = (hsm.keystore.slot_count() - SLOTS_USED) / objects::OBJECT_SLOTS;
        // Leave two free blocks at the end: room for an RSA-3072 key with a
        // short label, not for an RSA-4096 key.
        for _ in 0..blocks - 2 {
            object(generate(&mut hsm, KeyKind::Aes256, "k"));
        }
        let handles = status(&mut hsm).objects;
        assert_eq!(
            generate(&mut hsm, KeyKind::Rsa4096, "k"),
            error(ErrorCode::StorageFull)
        );
        let rsa = object(generate(&mut hsm, KeyKind::Rsa3072, "k"));
        assert_eq!(rsa.handle, u32::from(handles) + 1);
        assert_eq!(
            generate(&mut hsm, KeyKind::Aes256, "k"),
            error(ErrorCode::StorageFull)
        );
        // Freeing a block in the middle makes room for one block, not two.
        assert_eq!(
            hsm.handle(Request::DestroyObject { handle: 5 }),
            Response::Ok
        );
        assert_eq!(
            generate(&mut hsm, KeyKind::Rsa3072, "k"),
            error(ErrorCode::StorageFull)
        );
        assert!(matches!(
            generate(&mut hsm, KeyKind::Aes256, "k"),
            Response::Object(_)
        ));
    }

    #[test]
    fn a_damaged_long_key_frees_only_its_own_blocks() {
        let mut hsm = unlocked();
        generate(&mut hsm, KeyKind::Aes256, "a");
        let rsa = rsa_key(&mut hsm, KeyKind::Rsa4096, "long");
        generate(&mut hsm, KeyKind::Aes256, "c");
        // The RSA key covers blocks 1 to 3. Make its length claim far more,
        // over the next key, as a torn write could.
        let slot = SLOTS_USED + objects::OBJECT_SLOTS;
        let mut data = hsm.keystore.read_slot(slot).unwrap();
        data[..2].copy_from_slice(&3000u16.to_le_bytes());
        hsm.keystore.write_slot(slot, &data).unwrap();

        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![1, 3])
        );
        assert_eq!(
            hsm.handle(Request::GetObject { handle: rsa.handle }),
            error(ErrorCode::ObjectNotFound)
        );
        // Its blocks are free again.
        let again = rsa_key(&mut hsm, KeyKind::Rsa4096, "again");
        assert_eq!(again.handle, 4);
        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![1, 4, 3])
        );
    }

    #[test]
    fn a_half_written_key_is_free_space() {
        let mut hsm = unlocked();
        generate(&mut hsm, KeyKind::Aes256, "a");
        generate(&mut hsm, KeyKind::Aes256, "b");
        // Damage the second key's first slot, as a torn write would.
        let slot = SLOTS_USED + objects::OBJECT_SLOTS;
        let mut data = hsm.keystore.read_slot(slot).unwrap();
        data[4] ^= 0xFF;
        hsm.keystore.write_slot(slot, &data).unwrap();

        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![1])
        );
        assert_eq!(object(generate(&mut hsm, KeyKind::Aes256, "c")).handle, 3);
        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![1, 3])
        );
    }

    #[test]
    fn reinitialising_destroys_the_keys() {
        let mut hsm = unlocked();
        generate(&mut hsm, KeyKind::Aes256, "a");
        generate(&mut hsm, KeyKind::Rsa3072, "b");
        let init = Request::InitToken {
            so_pin: SO_PIN.to_vec(),
            label: "again".into(),
        };
        assert_eq!(hsm.handle(init), Response::Ok);
        assert_eq!(status(&mut hsm).objects, 0);
        for slot in SLOTS_USED..hsm.keystore.slot_count() {
            assert_eq!(hsm.keystore.read_slot(slot).unwrap(), [0; 32]);
        }
        // The new token's PINs open nothing of the old one.
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        let set = Request::InitPin {
            pin: USER_PIN.to_vec(),
        };
        assert_eq!(hsm.handle(set), Response::Ok);
        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![])
        );
    }

    fn seal(hsm: &mut TestHsm, handle: u32, plaintext: &[u8]) -> Response {
        hsm.handle(Request::AesGcmEncrypt {
            handle,
            nonce: vec![3; 12],
            aad: b"aad".to_vec(),
            plaintext: plaintext.to_vec(),
        })
    }

    fn open(hsm: &mut TestHsm, handle: u32, ciphertext: &[u8]) -> Response {
        hsm.handle(Request::AesGcmDecrypt {
            handle,
            nonce: vec![3; 12],
            aad: b"aad".to_vec(),
            ciphertext: ciphertext.to_vec(),
        })
    }

    #[test]
    fn encrypts_and_decrypts() {
        let mut hsm = unlocked();
        let key = object(generate(&mut hsm, KeyKind::Aes256, "seal")).handle;
        let Response::Data(sealed) = seal(&mut hsm, key, b"root key") else {
            panic!("expected ciphertext");
        };
        assert_eq!(sealed.len(), 8 + 16);
        assert_ne!(&sealed[..8], b"root key");
        assert_eq!(
            open(&mut hsm, key, &sealed),
            Response::Data(b"root key".to_vec())
        );

        let mut altered = sealed.clone();
        altered[2] ^= 1;
        assert_eq!(
            open(&mut hsm, key, &altered),
            error(ErrorCode::DecryptFailed)
        );

        // The same key comes back after a restart, and another key cannot
        // open what this one sealed.
        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            open(&mut hsm, key, &sealed),
            Response::Data(b"root key".to_vec())
        );
        let other = object(generate(&mut hsm, KeyKind::Aes256, "other")).handle;
        assert_eq!(
            open(&mut hsm, other, &sealed),
            error(ErrorCode::DecryptFailed)
        );
    }

    #[test]
    fn encryption_checks_login_key_kind_and_usage() {
        let mut hsm = unlocked();
        let aes = object(generate(&mut hsm, KeyKind::Aes256, "seal")).handle;
        let ec = object(generate(&mut hsm, KeyKind::Ed25519, "leaf")).handle;
        let encrypt_only = object(hsm.handle(Request::GenerateKey {
            kind: KeyKind::Aes256,
            label: "one way".into(),
            key_id: vec![],
            usage: Usage {
                encrypt: true,
                ..Usage::default()
            },
        }))
        .handle;
        let Response::Data(sealed) = seal(&mut hsm, encrypt_only, b"data") else {
            panic!("expected ciphertext");
        };

        assert_eq!(
            seal(&mut hsm, ec, b"data"),
            error(ErrorCode::KeyTypeMismatch)
        );
        assert_eq!(
            open(&mut hsm, encrypt_only, &sealed),
            error(ErrorCode::KeyNotPermitted)
        );
        assert_eq!(
            seal(&mut hsm, 99, b"data"),
            error(ErrorCode::ObjectNotFound)
        );
        let bad_nonce = Request::AesGcmEncrypt {
            handle: aes,
            nonce: vec![0; 8],
            aad: vec![],
            plaintext: vec![],
        };
        assert_eq!(hsm.handle(bad_nonce), error(ErrorCode::InvalidArgument));

        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(seal(&mut hsm, aes, b"data"), error(ErrorCode::NotLoggedIn));
        assert_eq!(open(&mut hsm, aes, &sealed), error(ErrorCode::NotLoggedIn));
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(seal(&mut hsm, aes, b"data"), error(ErrorCode::NotLoggedIn));
    }

    #[test]
    fn signing_checks_login_key_kind_and_usage() {
        let mut hsm = unlocked();
        let aes = object(generate(&mut hsm, KeyKind::Aes256, "seal")).handle;
        let ec = object(generate(&mut hsm, KeyKind::EcP384, "ca"));
        let verify_only = object(hsm.handle(Request::GenerateKey {
            kind: KeyKind::EcP384,
            label: "no signing".into(),
            key_id: vec![],
            usage: Usage {
                verify: true,
                ..Usage::default()
            },
        }))
        .handle;
        let sign = |hsm: &mut TestHsm, handle| {
            hsm.handle(Request::EcdsaSign {
                handle,
                digest: vec![7; 48],
            })
        };

        let Response::Data(signature) = sign(&mut hsm, ec.handle) else {
            panic!("expected a signature");
        };
        assert_eq!(signature.len(), 96);
        {
            use p384::ecdsa::signature::hazmat::PrehashVerifier;
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&ec.public).unwrap();
            let signature = p384::ecdsa::Signature::from_slice(&signature).unwrap();
            assert!(key.verify_prehash(&[7; 48], &signature).is_ok());
        }

        // P-521, with the longest label and identifier a key can have, so
        // that the largest record is known to fit in storage.
        let wide = object(hsm.handle(Request::GenerateKey {
            kind: KeyKind::EcP521,
            label: "x".repeat(MAX_OBJECT_LABEL_LEN),
            key_id: vec![0xEE; MAX_KEY_ID_LEN],
            usage: Usage {
                sign: true,
                verify: true,
                ..Usage::default()
            },
        }));
        assert_eq!((wide.public.len(), wide.public[0]), (133, 4));
        let Response::Data(signature) = hsm.handle(Request::EcdsaSign {
            handle: wide.handle,
            digest: vec![7; 64],
        }) else {
            panic!("expected a signature");
        };
        assert_eq!(signature.len(), 132);
        {
            use p521::ecdsa::signature::hazmat::PrehashVerifier;
            let key = p521::ecdsa::VerifyingKey::from_sec1_bytes(&wide.public).unwrap();
            let signature = p521::ecdsa::Signature::from_slice(&signature).unwrap();
            assert!(key.verify_prehash(&[7; 64], &signature).is_ok());
        }

        assert_eq!(sign(&mut hsm, aes), error(ErrorCode::KeyTypeMismatch));
        assert_eq!(
            sign(&mut hsm, verify_only),
            error(ErrorCode::KeyNotPermitted)
        );
        assert_eq!(sign(&mut hsm, 99), error(ErrorCode::ObjectNotFound));
        let short = Request::EcdsaSign {
            handle: ec.handle,
            digest: vec![7; 8],
        };
        assert_eq!(hsm.handle(short), error(ErrorCode::InvalidArgument));
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(sign(&mut hsm, ec.handle), error(ErrorCode::NotLoggedIn));
    }

    #[test]
    fn ml_dsa_keys_sign_and_survive_a_restart() {
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
        let mut hsm = unlocked();
        let key = object(generate(&mut hsm, KeyKind::MlDsa65, "pq-ca"));
        assert_eq!(key.public.len(), 1952);
        let ec = object(generate(&mut hsm, KeyKind::Ed25519, "leaf")).handle;
        let sign = |hsm: &mut TestHsm, handle, message: &[u8]| {
            hsm.handle(Request::MlDsaSign {
                handle,
                context: b"ctx".to_vec(),
                message: message.to_vec(),
            })
        };
        let verify = |signature: &[u8], message: &[u8]| {
            let public = EncodedVerifyingKey::<MlDsa65>::try_from(key.public.as_slice()).unwrap();
            let encoded = EncodedSignature::<MlDsa65>::try_from(signature).unwrap();
            let signature = Signature::<MlDsa65>::decode(&encoded).unwrap();
            VerifyingKey::<MlDsa65>::decode(&public)
                .verify_with_context(message, b"ctx", &signature)
        };

        let Response::Data(first) = sign(&mut hsm, key.handle, b"message") else {
            panic!("expected a signature");
        };
        assert_eq!(first.len(), 3309);
        assert!(verify(&first, b"message"));
        assert!(!verify(&first, b"another message"));
        // Each signature uses fresh randomness.
        let Response::Data(second) = sign(&mut hsm, key.handle, b"message") else {
            panic!("expected a signature");
        };
        assert_ne!(first, second);
        assert!(verify(&second, b"message"));

        assert_eq!(
            sign(&mut hsm, ec, b"message"),
            error(ErrorCode::KeyTypeMismatch)
        );
        let ecdsa = Request::EcdsaSign {
            handle: key.handle,
            digest: vec![1; 32],
        };
        assert_eq!(hsm.handle(ecdsa), error(ErrorCode::KeyTypeMismatch));
        let long_context = Request::MlDsaSign {
            handle: key.handle,
            context: vec![0; 256],
            message: vec![],
        };
        assert_eq!(hsm.handle(long_context), error(ErrorCode::InvalidArgument));

        // The same key comes back from its stored seed.
        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            object(hsm.handle(Request::GetObject { handle: key.handle })),
            key
        );
        let Response::Data(third) = sign(&mut hsm, key.handle, b"after restart") else {
            panic!("expected a signature");
        };
        assert!(verify(&third, b"after restart"));
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(
            sign(&mut hsm, key.handle, b"m"),
            error(ErrorCode::NotLoggedIn)
        );
    }

    #[test]
    fn ml_dsa_signs_a_mu_the_host_computed() {
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
        let mut hsm = unlocked();
        let key = object(generate(&mut hsm, KeyKind::MlDsa87, "pq"));
        let ec = object(generate(&mut hsm, KeyKind::EcP384, "ec"));
        let mut message = crypto::MlDsaMessage::new(&key.public, b"ctx").unwrap();
        message.update(b"a long ");
        message.update(b"message");
        let mu = message.finish().to_vec();
        let request = |handle, mu: &[u8]| Request::MlDsaSignMu {
            handle,
            mu: mu.to_vec(),
        };

        let Response::Data(signature) = hsm.handle(request(key.handle, &mu)) else {
            panic!("expected a signature");
        };
        let public = EncodedVerifyingKey::<MlDsa87>::try_from(key.public.as_slice()).unwrap();
        let verifying = VerifyingKey::<MlDsa87>::decode(&public);
        let encoded = EncodedSignature::<MlDsa87>::try_from(signature.as_slice()).unwrap();
        let signature = Signature::<MlDsa87>::decode(&encoded).unwrap();
        assert!(verifying.verify_with_context(b"a long message", b"ctx", &signature));
        assert!(!verifying.verify_with_context(b"a long message", b"", &signature));

        assert_eq!(
            hsm.handle(request(key.handle, &mu[..63])),
            error(ErrorCode::InvalidArgument)
        );
        assert_eq!(
            hsm.handle(request(ec.handle, &mu)),
            error(ErrorCode::KeyTypeMismatch)
        );
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(
            hsm.handle(request(key.handle, &mu)),
            error(ErrorCode::NotLoggedIn)
        );
    }

    #[test]
    fn ml_dsa_signs_a_message_sent_in_parts() {
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
        let mut hsm = unlocked();
        let key = object(generate(&mut hsm, KeyKind::MlDsa44, "pq"));
        let other = object(generate(&mut hsm, KeyKind::MlDsa44, "other"));
        let ec = object(generate(&mut hsm, KeyKind::Ed25519, "leaf")).handle;
        let verify = |key: &ObjectInfo, signature: &Response, message: &[u8], context: &[u8]| {
            let Response::Data(signature) = signature else {
                panic!("expected a signature, got {signature:?}");
            };
            let public = EncodedVerifyingKey::<MlDsa44>::try_from(key.public.as_slice()).unwrap();
            let encoded = EncodedSignature::<MlDsa44>::try_from(signature.as_slice()).unwrap();
            let signature = Signature::<MlDsa44>::decode(&encoded).unwrap();
            VerifyingKey::<MlDsa44>::decode(&public)
                .verify_with_context(message, context, &signature)
        };
        let init = |hsm: &mut TestHsm, handle, context: &[u8]| {
            hsm.handle(Request::MlDsaSignInit {
                handle,
                context: context.to_vec(),
            })
        };
        let update = |hsm: &mut TestHsm, data: &[u8]| {
            hsm.handle(Request::MlDsaSignUpdate {
                data: data.to_vec(),
            })
        };
        let none = error(ErrorCode::NoOperation);

        // A message well past what one request can carry.
        let message: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(init(&mut hsm, key.handle, b"ctx"), Response::Ok);
        for part in message.chunks(MAX_CRYPT_LEN) {
            assert_eq!(update(&mut hsm, part), Response::Ok);
        }
        // Other requests in between leave the operation alone.
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![1, 2, 3])
        );
        let signature = hsm.handle(Request::MlDsaSignFinal);
        assert!(verify(&key, &signature, &message, b"ctx"));
        assert!(!verify(&key, &signature, &message[1..], b"ctx"));
        // Finishing ends the operation.
        assert_eq!(hsm.handle(Request::MlDsaSignFinal), none);
        assert_eq!(update(&mut hsm, b"x"), none);

        // An empty message, and a part that is too long.
        assert_eq!(init(&mut hsm, key.handle, b""), Response::Ok);
        assert_eq!(
            update(&mut hsm, &vec![0; MAX_CRYPT_LEN + 1]),
            error(ErrorCode::InvalidArgument)
        );
        let signature = hsm.handle(Request::MlDsaSignFinal);
        assert!(verify(&key, &signature, b"", b""));

        // Starting again drops what was in progress, whether or not the new
        // start succeeds.
        assert_eq!(init(&mut hsm, key.handle, b""), Response::Ok);
        assert_eq!(update(&mut hsm, b"dropped"), Response::Ok);
        assert_eq!(init(&mut hsm, other.handle, b""), Response::Ok);
        assert_eq!(update(&mut hsm, b"kept"), Response::Ok);
        let signature = hsm.handle(Request::MlDsaSignFinal);
        assert!(verify(&other, &signature, b"kept", b""));
        assert_eq!(init(&mut hsm, key.handle, b""), Response::Ok);
        assert_eq!(init(&mut hsm, ec, b""), error(ErrorCode::KeyTypeMismatch));
        assert_eq!(hsm.handle(Request::MlDsaSignFinal), none);
        assert_eq!(
            init(&mut hsm, key.handle, &[0; 256]),
            error(ErrorCode::InvalidArgument)
        );
        assert_eq!(init(&mut hsm, 99, b""), error(ErrorCode::ObjectNotFound));

        // A key destroyed part-way is not used.
        assert_eq!(init(&mut hsm, other.handle, b""), Response::Ok);
        assert_eq!(
            hsm.handle(Request::DestroyObject {
                handle: other.handle
            }),
            Response::Ok
        );
        assert_eq!(
            hsm.handle(Request::MlDsaSignFinal),
            error(ErrorCode::ObjectNotFound)
        );

        // The operation ends with the login.
        assert_eq!(init(&mut hsm, key.handle, b""), Response::Ok);
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(update(&mut hsm, b"x"), error(ErrorCode::NotLoggedIn));
        assert_eq!(
            init(&mut hsm, key.handle, b""),
            error(ErrorCode::NotLoggedIn)
        );
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(hsm.handle(Request::MlDsaSignFinal), none);
        assert_eq!(init(&mut hsm, key.handle, b""), Response::Ok);
        hsm.link_closed();
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(update(&mut hsm, b"x"), none);
    }

    #[test]
    fn reset_ends_the_login_and_any_operation() {
        let mut hsm = unlocked();
        let key = object(generate(&mut hsm, KeyKind::MlDsa44, "pq")).handle;
        let init = Request::MlDsaSignInit {
            handle: key,
            context: vec![],
        };
        assert_eq!(hsm.handle(init), Response::Ok);
        assert_eq!(hsm.handle(Request::Reset), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            error(ErrorCode::NotLoggedIn)
        );
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::MlDsaSignFinal),
            error(ErrorCode::NoOperation)
        );
        // The key is still there, and a reset needs no login.
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![key])
        );
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(hsm.handle(Request::Reset), Response::Ok);
    }

    /// A copy of everything in storage.
    fn slots(hsm: &mut TestHsm) -> Vec<[u8; 32]> {
        (0..hsm.keystore.slot_count())
            .map(|slot| hsm.keystore.read_slot(slot).unwrap())
            .collect()
    }

    #[test]
    fn nothing_is_visible_before_the_user_logs_in() {
        let mut hsm = unlocked();
        generate(&mut hsm, KeyKind::Ed25519, "a");
        assert_eq!(status(&mut hsm).objects, 1);
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(status(&mut hsm).objects, 0);
        assert!(hsm.token_key.is_none());

        let mut hsm = power_cycle(hsm);
        assert_eq!(status(&mut hsm).objects, 0);
        assert!(hsm.token_key.is_none());
        // The officer's login shows no keys either.
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(status(&mut hsm).objects, 0);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            error(ErrorCode::NotLoggedIn)
        );
    }

    #[test]
    fn no_secret_is_stored_in_the_clear() {
        let mut hsm = unlocked();
        let handle = object(generate(&mut hsm, KeyKind::Aes256, "plain-label")).handle;
        let token_key = hsm.token_key.clone().unwrap();
        let secret = hsm
            .objects
            .secret(&mut hsm.keystore, &token_key, handle)
            .unwrap();
        let device_secret = hsm.state().unwrap().device_secret;

        let stored: Vec<u8> = slots(&mut hsm)[SLOTS_USED..].concat();
        let holds = |needle: &[u8]| stored.windows(needle.len()).any(|w| w == needle);
        assert!(!holds(&secret));
        assert!(!holds(b"plain-label"));
        assert!(!holds(&token_key[..]));
        // The test key store does not encrypt, so the token's own record is
        // readable here. It must still not give the token key away.
        let record: Vec<u8> = slots(&mut hsm)[..SLOTS_USED].concat();
        assert!(record.windows(32).any(|w| w == device_secret));
        assert!(!record.windows(32).any(|w| w == &token_key[..]));
    }

    #[test]
    fn the_officer_replaces_a_lost_user_pin_and_the_keys_survive() {
        let mut hsm = unlocked();
        let handle = object(generate(&mut hsm, KeyKind::Aes256, "k")).handle;
        let sealed = match seal(&mut hsm, handle, b"kept") {
            Response::Data(data) => data,
            other => panic!("unexpected response: {other:?}"),
        };
        let mut hsm = power_cycle(hsm);
        for _ in 0..USER_MAX_TRIES {
            assert_eq!(
                login(&mut hsm, Role::User, b"forgotten"),
                error(ErrorCode::PinIncorrect)
            );
        }
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        let set = Request::InitPin {
            pin: b"new-user-pin".to_vec(),
        };
        assert_eq!(hsm.handle(set), Response::Ok);
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);

        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::PinIncorrect)
        );
        assert_eq!(login(&mut hsm, Role::User, b"new-user-pin"), Response::Ok);
        assert_eq!(
            open(&mut hsm, handle, &sealed),
            Response::Data(b"kept".to_vec())
        );
    }

    #[test]
    fn changing_a_pin_keeps_the_keys() {
        let mut hsm = unlocked();
        let handle = object(generate(&mut hsm, KeyKind::Aes256, "k")).handle;
        let change = Request::SetPin {
            old: USER_PIN.to_vec(),
            new: b"another-pin".to_vec(),
        };
        assert_eq!(hsm.handle(change), Response::Ok);
        let mut hsm = power_cycle(hsm);
        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::PinIncorrect)
        );
        assert_eq!(login(&mut hsm, Role::User, b"another-pin"), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![handle])
        );
    }

    #[test]
    fn old_storage_is_useless_to_a_reinitialised_token() {
        let mut hsm = unlocked();
        generate(&mut hsm, KeyKind::Aes256, "k");
        let before = slots(&mut hsm);
        let init = Request::InitToken {
            so_pin: SO_PIN.to_vec(),
            label: "again".into(),
        };
        assert_eq!(hsm.handle(init), Response::Ok);
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        let set = Request::InitPin {
            pin: USER_PIN.to_vec(),
        };
        assert_eq!(hsm.handle(set), Response::Ok);
        // Put the old key back under the new token, as someone holding a
        // copy of the storage and the same PINs could.
        for (slot, data) in before.iter().enumerate().skip(SLOTS_USED) {
            hsm.keystore.write_slot(slot, data).unwrap();
        }
        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::ListObjects),
            Response::ObjectHandles(vec![])
        );
    }

    #[test]
    fn unreadable_storage_refuses_everything_but_starting_again() {
        let mut ready = unlocked();
        generate(&mut ready, KeyKind::Aes256, "k");
        let mut keystore = ready.keystore;
        for slot in 0..SLOTS_USED {
            let mut data = keystore.read_slot(slot).unwrap();
            data[0] ^= 0xA5;
            data[9] ^= 0x5A;
            keystore.write_slot(slot, &data).unwrap();
        }
        let mut hsm = Hsm::new(platform(), keystore);
        assert!(matches!(hsm.handle(Request::Hello), Response::Hello(_)));
        assert_eq!(
            hsm.handle(Request::Status),
            error(ErrorCode::StorageCorrupt)
        );
        assert_eq!(
            login(&mut hsm, Role::User, USER_PIN),
            error(ErrorCode::StorageCorrupt)
        );
        // Starting again needs no PIN, because none can be checked, and
        // leaves nothing of the old token behind.
        let init = Request::InitToken {
            so_pin: b"a-new-officer".to_vec(),
            label: "fresh".into(),
        };
        assert_eq!(hsm.handle(init), Response::Ok);
        let info = status(&mut hsm);
        assert!(info.initialized && !info.user_pin_set);
        assert_eq!(info.label, "fresh");
        for slot in SLOTS_USED..hsm.keystore.slot_count() {
            assert_eq!(hsm.keystore.read_slot(slot).unwrap(), [0; 32]);
        }
        assert_eq!(
            login(&mut hsm, Role::SecurityOfficer, b"a-new-officer"),
            Response::Ok
        );
    }

    const PASSPHRASE: &[u8] = b"correct horse battery staple";

    fn set_passphrase(hsm: &mut TestHsm, old: &[u8], new: &[u8]) -> Response {
        hsm.handle(Request::SetBackupPassphrase {
            old: old.to_vec(),
            new: new.to_vec(),
        })
    }

    /// Reads a whole backup, as the host does.
    fn take_backup(hsm: &mut TestHsm) -> Result<Vec<u8>, ErrorCode> {
        let mut blob = Vec::new();
        loop {
            let offset = blob.len() as u32;
            match hsm.handle(Request::BackupRead { offset }) {
                Response::Data(chunk) => {
                    let last = chunk.len() < BACKUP_CHUNK_LEN;
                    blob.extend_from_slice(&chunk);
                    if last {
                        return Ok(blob);
                    }
                }
                Response::Error(code) => return Err(code),
                other => panic!("expected data, got {other:?}"),
            }
        }
    }

    fn restore(hsm: &mut TestHsm, blob: &[u8], passphrase: &[u8]) -> Response {
        for (i, chunk) in blob.chunks(BACKUP_CHUNK_LEN).enumerate() {
            let write = Request::RestoreWrite {
                offset: (i * BACKUP_CHUNK_LEN) as u32,
                data: chunk.to_vec(),
            };
            assert_eq!(hsm.handle(write), Response::Ok);
        }
        hsm.handle(Request::RestoreFinish {
            passphrase: passphrase.to_vec(),
        })
    }

    /// A token with a few keys and a backup passphrase, the officer logged
    /// in.
    fn with_keys() -> (TestHsm, Vec<ObjectInfo>) {
        let mut hsm = unlocked();
        let keys = [
            KeyKind::Aes256,
            KeyKind::EcP384,
            KeyKind::MlDsa44,
            KeyKind::EcP521,
            KeyKind::Rsa3072,
            KeyKind::Ed25519,
        ]
        .into_iter()
        .map(|kind| object(generate(&mut hsm, kind, "kept")))
        .collect::<Vec<_>>();
        // A destroyed key stays out of the backup, and its handle unused.
        let gone = object(generate(&mut hsm, KeyKind::Ed25519, "gone"));
        assert_eq!(
            hsm.handle(Request::DestroyObject {
                handle: gone.handle
            }),
            Response::Ok
        );
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        let mut hsm = power_cycle(hsm);
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(set_passphrase(&mut hsm, b"", PASSPHRASE), Response::Ok);
        (hsm, keys)
    }

    /// A newly initialised token on another device, the officer logged in.
    fn other_token() -> TestHsm {
        let other = TestPlatform {
            rng_ok: true,
            next: 100,
        };
        let mut hsm = Hsm::new(other, MemoryKeyStore::new());
        let init = Request::InitToken {
            so_pin: b"other-officer".to_vec(),
            label: "spare".into(),
        };
        assert_eq!(hsm.handle(init), Response::Ok);
        assert_eq!(
            login(&mut hsm, Role::SecurityOfficer, b"other-officer"),
            Response::Ok
        );
        assert_eq!(
            hsm.handle(Request::InitPin {
                pin: b"other-user".to_vec()
            }),
            Response::Ok
        );
        hsm
    }

    fn listed(hsm: &mut TestHsm) -> Vec<ObjectInfo> {
        let Response::ObjectHandles(handles) = hsm.handle(Request::ListObjects) else {
            panic!("expected handles");
        };
        handles
            .into_iter()
            .map(|handle| object(hsm.handle(Request::GetObject { handle })))
            .collect()
    }

    #[test]
    fn backups_are_the_officers() {
        let mut hsm = unlocked();
        let refused = error(ErrorCode::NotLoggedIn);
        assert_eq!(set_passphrase(&mut hsm, b"", PASSPHRASE), refused);
        assert_eq!(take_backup(&mut hsm), Err(ErrorCode::NotLoggedIn));
        let write = Request::RestoreWrite {
            offset: 0,
            data: vec![1],
        };
        assert_eq!(hsm.handle(write), refused);
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(set_passphrase(&mut hsm, b"", PASSPHRASE), refused);

        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(take_backup(&mut hsm), Err(ErrorCode::NoBackupPassphrase));
        assert_eq!(
            set_passphrase(&mut hsm, b"", b"too short"),
            error(ErrorCode::PinLength)
        );
    }

    #[test]
    fn a_backup_restores_onto_another_token() {
        let (mut hsm, keys) = with_keys();
        let blob = take_backup(&mut hsm).unwrap();

        let mut spare = other_token();
        assert_eq!(restore(&mut spare, &blob, PASSPHRASE), Response::Ok);
        assert_eq!(spare.handle(Request::Logout), Response::Ok);
        let mut spare = power_cycle(spare);
        assert_eq!(login(&mut spare, Role::User, b"other-user"), Response::Ok);
        assert_eq!(listed(&mut spare), keys);

        // The same keys: what one token encrypts the other decrypts.
        let encrypt = Request::AesGcmEncrypt {
            handle: keys[0].handle,
            nonce: vec![3; 12],
            aad: vec![],
            plaintext: b"unseal".to_vec(),
        };
        let Response::Data(ciphertext) = spare.handle(encrypt) else {
            panic!("expected ciphertext");
        };
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        let decrypt = Request::AesGcmDecrypt {
            handle: keys[0].handle,
            nonce: vec![3; 12],
            aad: vec![],
            ciphertext,
        };
        assert_eq!(hsm.handle(decrypt), Response::Data(b"unseal".to_vec()));

        // Handles carry on past every handle the first token gave out.
        let next = object(generate(&mut spare, KeyKind::Aes256, "new"));
        assert_eq!(next.handle, 8);
    }

    #[test]
    fn a_restored_token_keeps_the_passphrase() {
        let (mut hsm, _) = with_keys();
        let blob = take_backup(&mut hsm).unwrap();
        let mut spare = other_token();
        assert_eq!(restore(&mut spare, &blob, PASSPHRASE), Response::Ok);
        let again = take_backup(&mut spare).unwrap();
        let mut third = other_token();
        assert_eq!(restore(&mut third, &again, PASSPHRASE), Response::Ok);
    }

    /// Every byte of the stored token state, both copies.
    fn stored_state(hsm: &mut TestHsm) -> Vec<u8> {
        (0..SLOTS_USED)
            .flat_map(|slot| hsm.keystore.read_slot(slot).unwrap())
            .collect()
    }

    /// The backup key opens every backup, so it is stored under the token
    /// key. The emulated key store does not encrypt, so the stored state
    /// shows what a chip whose root key is known would give away.
    #[test]
    fn the_backup_key_is_stored_under_the_token_key() {
        let mut hsm = other_token();
        assert_eq!(set_passphrase(&mut hsm, b"", PASSPHRASE), Response::Ok);
        let token_key = hsm.token_key.clone().unwrap();
        let state = hsm.state.as_ref().unwrap();
        assert!(matches!(state.backup, StoredBackupKey::Sealed { .. }));
        let key = state.backup.open(&token_key).unwrap().unwrap();
        // The key itself is the last 32 bytes of its encoding.
        let encoded = postcard::to_allocvec(&key).unwrap();
        let secret = encoded[encoded.len() - 32..].to_vec();
        let holds = |hsm: &mut TestHsm| stored_state(hsm).windows(32).any(|w| w == secret);
        assert!(!holds(&mut hsm));

        // A state from older firmware holds it in the clear, in both
        // copies. The next login seals it and overwrites both.
        hsm.state.as_mut().unwrap().backup = StoredBackupKey::Plain(key);
        hsm.persist().unwrap();
        hsm.persist().unwrap();
        assert!(holds(&mut hsm));
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        let mut hsm = power_cycle(hsm);
        assert!(holds(&mut hsm));
        assert_eq!(
            login(&mut hsm, Role::SecurityOfficer, b"other-officer"),
            Response::Ok
        );
        assert!(!holds(&mut hsm));
        assert!(matches!(
            hsm.state.as_ref().unwrap().backup,
            StoredBackupKey::Sealed { .. }
        ));
        // The passphrase is still the one that was set.
        assert_eq!(
            set_passphrase(&mut hsm, b"not the passphrase at all", PASSPHRASE),
            Response::Error(ErrorCode::PassphraseIncorrect)
        );
        assert!(take_backup(&mut hsm).is_ok());
    }

    /// A token that takes its passphrase from a backup derives its own key
    /// for it: the cost the backup names does not become the token's.
    #[test]
    fn a_restored_token_sets_its_own_cost() {
        let passes_of = |blob: &[u8]| u32::from_le_bytes(blob[13..17].try_into().unwrap());
        let cheap =
            backup::BackupKey::derive(PASSPHRASE, backup::MEMORY_KIB, backup::PASSES + 1, [7; 16])
                .unwrap();
        let contents = backup::Contents {
            last_handle: 0,
            keys: Vec::new(),
        };
        let blob = backup::seal(&cheap, [3; backup::NONCE_LEN], &contents).unwrap();
        assert_eq!(passes_of(&blob), backup::PASSES + 1);
        let mut hsm = other_token();
        assert_eq!(restore(&mut hsm, &blob, PASSPHRASE), Response::Ok);
        let again = take_backup(&mut hsm).unwrap();
        assert_eq!(passes_of(&again), backup::PASSES);
        // With a salt of its own.
        assert_ne!(again[17..33], blob[17..33]);
    }

    #[test]
    fn a_long_backup_comes_in_pieces() {
        let mut hsm = unlocked();
        let label = "l".repeat(MAX_OBJECT_LABEL_LEN);
        for _ in 0..150 {
            object(generate(&mut hsm, KeyKind::Aes256, &label));
        }
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(set_passphrase(&mut hsm, b"", PASSPHRASE), Response::Ok);
        let blob = take_backup(&mut hsm).unwrap();
        assert!(blob.len() > BACKUP_CHUNK_LEN);

        let mut spare = other_token();
        assert_eq!(restore(&mut spare, &blob, PASSPHRASE), Response::Ok);
        assert_eq!(spare.handle(Request::Logout), Response::Ok);
        assert_eq!(login(&mut spare, Role::User, b"other-user"), Response::Ok);
        assert_eq!(status(&mut spare).objects, 150);
    }

    #[test]
    fn the_passphrase_is_needed_to_restore_or_replace_it() {
        let (mut hsm, _) = with_keys();
        let blob = take_backup(&mut hsm).unwrap();
        let mut spare = other_token();
        assert_eq!(
            restore(&mut spare, &blob, b"not the passphrase"),
            error(ErrorCode::PassphraseIncorrect)
        );
        // A failed restore needs the backup sent again.
        assert_eq!(
            spare.handle(Request::RestoreFinish {
                passphrase: PASSPHRASE.to_vec()
            }),
            error(ErrorCode::NoOperation)
        );

        assert_eq!(
            set_passphrase(&mut hsm, b"not the passphrase", b"a whole new passphrase"),
            error(ErrorCode::PassphraseIncorrect)
        );
        assert_eq!(
            set_passphrase(&mut hsm, PASSPHRASE, b"a whole new passphrase"),
            Response::Ok
        );
        let blob = take_backup(&mut hsm).unwrap();
        assert_eq!(
            restore(&mut spare, &blob, PASSPHRASE),
            error(ErrorCode::PassphraseIncorrect)
        );
        assert_eq!(
            restore(&mut spare, &blob, b"a whole new passphrase"),
            Response::Ok
        );
    }

    #[test]
    fn only_a_token_without_keys_takes_a_backup() {
        let (mut hsm, _) = with_keys();
        let blob = take_backup(&mut hsm).unwrap();
        assert_eq!(
            restore(&mut hsm, &blob, PASSPHRASE),
            error(ErrorCode::TokenNotEmpty)
        );

        // Keys made and destroyed still count: their handles were given out.
        let mut spare = other_token();
        assert_eq!(spare.handle(Request::Logout), Response::Ok);
        assert_eq!(login(&mut spare, Role::User, b"other-user"), Response::Ok);
        let made = object(generate(&mut spare, KeyKind::Aes256, "x"));
        assert_eq!(
            spare.handle(Request::DestroyObject {
                handle: made.handle
            }),
            Response::Ok
        );
        assert_eq!(spare.handle(Request::Logout), Response::Ok);
        assert_eq!(
            login(&mut spare, Role::SecurityOfficer, b"other-officer"),
            Response::Ok
        );
        assert_eq!(
            restore(&mut spare, &blob, PASSPHRASE),
            error(ErrorCode::TokenNotEmpty)
        );
    }

    #[test]
    fn a_restore_cut_short_can_be_run_again() {
        let (mut hsm, keys) = with_keys();
        let blob = take_backup(&mut hsm).unwrap();
        let mut spare = other_token();
        let fresh = snapshot(&mut spare);
        assert_eq!(restore(&mut spare, &blob, PASSPHRASE), Response::Ok);
        // Put the token state back as it was before the restore, as if power
        // had failed after the keys were written and before the state was.
        let mut spare = roll_back(spare, &fresh);
        assert_eq!(
            login(&mut spare, Role::SecurityOfficer, b"other-officer"),
            Response::Ok
        );
        assert_eq!(restore(&mut spare, &blob, PASSPHRASE), Response::Ok);
        assert_eq!(spare.handle(Request::Logout), Response::Ok);
        assert_eq!(login(&mut spare, Role::User, b"other-user"), Response::Ok);
        assert_eq!(listed(&mut spare), keys);
    }

    #[test]
    fn a_backup_ends_with_the_login() {
        let (mut hsm, _) = with_keys();
        let Response::Data(_) = hsm.handle(Request::BackupRead { offset: 0 }) else {
            panic!("expected data");
        };
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(
            hsm.handle(Request::BackupRead { offset: 1 }),
            error(ErrorCode::NoOperation)
        );
        // Pieces of a restore have to follow on from each other.
        let write = |offset, data: &[u8]| Request::RestoreWrite {
            offset,
            data: data.to_vec(),
        };
        assert_eq!(hsm.handle(write(0, b"abc")), Response::Ok);
        assert_eq!(
            hsm.handle(write(2, b"d")),
            error(ErrorCode::InvalidArgument)
        );
    }

    #[test]
    fn reinitialising_forgets_the_passphrase() {
        let (mut hsm, _) = with_keys();
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        let init = Request::InitToken {
            so_pin: SO_PIN.to_vec(),
            label: "again".into(),
        };
        assert_eq!(hsm.handle(init), Response::Ok);
        assert_eq!(login(&mut hsm, Role::SecurityOfficer, SO_PIN), Response::Ok);
        assert_eq!(take_backup(&mut hsm), Err(ErrorCode::NoBackupPassphrase));
    }
}
