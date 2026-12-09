//! Token state: label, PINs and their failure counts.

use alloc::string::String;
use alloc::vec::Vec;

use baohsm_proto::message::{ErrorCode, MAX_PIN_LEN, MIN_PIN_LEN, Role};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Wrong user PIN attempts allowed before the PIN locks.
pub const USER_MAX_TRIES: u8 = 5;
/// Wrong security officer PIN attempts allowed before the PIN locks.
pub const SO_MAX_TRIES: u8 = 10;

pub const SALT_LEN: usize = 16;

/// A PIN, as stored. The record is wrapped under the device root key before
/// it reaches storage, so the hash is not exposed to offline guessing by
/// anything that cannot already unwrap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinRecord {
    salt: [u8; SALT_LEN],
    hash: [u8; 32],
    /// Wrong attempts since the last correct one.
    pub failures: u8,
}

impl PinRecord {
    pub fn new(role: Role, pin: &[u8], salt: [u8; SALT_LEN]) -> Self {
        Self {
            salt,
            hash: hash_pin(role, &salt, pin),
            failures: 0,
        }
    }

    pub fn matches(&self, role: Role, pin: &[u8]) -> bool {
        hash_pin(role, &self.salt, pin).ct_eq(&self.hash).into()
    }
}

fn hash_pin(role: Role, salt: &[u8; SALT_LEN], pin: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"baohsm.pin.v1");
    hasher.update([match role {
        Role::User => 1u8,
        Role::SecurityOfficer => 2,
    }]);
    hasher.update(salt);
    hasher.update(pin);
    hasher.finalize().into()
}

/// Everything about the token that outlives a power cycle.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenState {
    pub label: String,
    pub so: Option<PinRecord>,
    pub user: Option<PinRecord>,
    /// Handle given to the most recently created object. Handles count up
    /// and are not reused until the token is initialised again.
    pub last_handle: u32,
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

    /// Attempts left before the role's PIN locks. Zero when locked or unset.
    pub fn tries_left(&self, role: Role) -> u8 {
        self.pin(role)
            .map_or(0, |pin| max_tries(role).saturating_sub(pin.failures))
    }

    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        postcard::to_allocvec(self).map_err(|_| ErrorCode::Device)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ErrorCode> {
        postcard::from_bytes(bytes).map_err(|_| ErrorCode::StorageCorrupt)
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
