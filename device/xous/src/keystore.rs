//! The chip's keystore service behind the trait the device logic uses.

use bao1x_api::APP_OWC_BEGIN;
use baohsm_core::{KeyStore, PlatformError};
use keystore::Keystore;
use zeroize::Zeroize;

/// The application's data slots, 32 bytes each. The keystore service places
/// them in the chip's slot map and refuses anything outside the range.
const SLOTS: usize = 1536;
/// One-way counters left to applications, after [`APP_OWC_BEGIN`].
const COUNTERS: usize = 128;
/// The wrapped form is this much longer than what was wrapped.
const WRAP_OVERHEAD: usize = 8;
const LEN_PREFIX: usize = 2;

pub struct ChipKeyStore {
    names: xous_names::XousNames,
    /// For slots and counters.
    service: Keystore,
    /// One connection for each wrapping domain used so far.
    domains: Vec<(String, Keystore)>,
}

impl ChipKeyStore {
    pub fn new(names: &xous_names::XousNames) -> Self {
        Self {
            names: xous_names::XousNames::new().expect("no name server"),
            service: Keystore::new(names),
            domains: Vec::new(),
        }
    }

    fn domain(&mut self, domain: &str) -> &Keystore {
        let found = self.domains.iter().position(|(name, _)| name == domain);
        let index = found.unwrap_or_else(|| {
            let wrapper = Keystore::new_key(&self.names, domain);
            self.domains.push((domain.into(), wrapper));
            self.domains.len() - 1
        });
        &self.domains[index].1
    }
}

impl KeyStore for ChipKeyStore {
    /// The keystore's unwrap has to be told how long the plaintext is, and a
    /// wrapped blob alone does not say. So the plaintext is stored with its
    /// length in front and padded to a multiple of eight bytes, which makes
    /// the padded length follow from the blob's.
    fn wrap(&mut self, domain: &str, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        let len = u16::try_from(plaintext.len()).map_err(|_| PlatformError)?;
        let mut padded = Vec::with_capacity(LEN_PREFIX + plaintext.len() + 7);
        padded.extend_from_slice(&len.to_le_bytes());
        padded.extend_from_slice(plaintext);
        padded.resize(padded.len().next_multiple_of(8), 0);
        let wrapped = self.domain(domain).wrap_key(&padded);
        padded.zeroize();
        wrapped.map_err(|_| PlatformError)
    }

    fn unwrap(&mut self, domain: &str, wrapped: &[u8]) -> Result<Vec<u8>, PlatformError> {
        let padded_len = wrapped
            .len()
            .checked_sub(WRAP_OVERHEAD)
            .filter(|len| *len >= 8 && len % 8 == 0)
            .ok_or(PlatformError)?;
        let mut padded = self
            .domain(domain)
            .unwrap_key(wrapped, padded_len)
            .map_err(|_| PlatformError)?;
        let plaintext = (|| {
            let (prefix, rest) = padded.split_first_chunk::<LEN_PREFIX>()?;
            let len = usize::from(u16::from_le_bytes(*prefix));
            // The length must be the one that pads to this size, and the
            // padding must be zero.
            let (plaintext, padding) = rest.split_at_checked(len)?;
            (padding.len() < 8 && padding.iter().all(|&b| b == 0)).then(|| plaintext.to_vec())
        })();
        padded.zeroize();
        plaintext.ok_or(PlatformError)
    }

    fn read_slot(&mut self, index: usize) -> Result<[u8; 32], PlatformError> {
        self.service.read_app_key(index).map_err(|_| PlatformError)
    }

    fn write_slot(&mut self, index: usize, data: &[u8; 32]) -> Result<(), PlatformError> {
        self.service
            .write_app_key(index, data)
            .map_err(|_| PlatformError)?;
        // Detect a silent write failure before acknowledging a state change.
        if self.read_slot(index)? != *data {
            return Err(PlatformError);
        }
        Ok(())
    }

    fn slot_count(&self) -> usize {
        SLOTS
    }

    fn counter(&mut self, index: usize) -> Result<u32, PlatformError> {
        if index >= COUNTERS {
            return Err(PlatformError);
        }
        self.service
            .get_owc(APP_OWC_BEGIN + index)
            .map_err(|_| PlatformError)
    }

    fn increment_counter(&mut self, index: usize) -> Result<(), PlatformError> {
        if index >= COUNTERS {
            return Err(PlatformError);
        }
        // SAFETY: the offset is inside the range the chip leaves to
        // applications, which is the condition the function asks for.
        unsafe { self.service.inc_owc(APP_OWC_BEGIN + index) }.map_err(|_| PlatformError)
    }
}
