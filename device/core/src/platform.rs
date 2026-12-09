//! What the HSM logic needs from the platform it runs on.

use alloc::string::String;
use alloc::vec::Vec;

/// The platform could not do what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformError;

/// Identity and randomness.
pub trait Platform {
    /// Hardware model, such as `Dabao`.
    fn model(&self) -> &str;

    /// Public serial number.
    fn serial(&self) -> String;

    /// True when this platform cannot keep a secret. A chip in developer mode
    /// has its root key slots erased on every boot, and the emulator keeps
    /// nothing secret at all.
    fn is_developer(&self) -> bool;

    /// Fills `buf` from a cryptographic random number generator.
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), PlatformError>;
}

/// Key wrapping, persistent slots and one-way counters.
///
/// Three implementations are planned: a file on a workstation, the stock Xous
/// keystore on a developer board, and a collateral-derived keystore for
/// production. Nothing uses this trait yet; it is here to fix the seam.
pub trait KeyStore {
    /// Wraps key material under the device root key, in a named domain.
    fn wrap(&mut self, domain: &str, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError>;

    /// Reverses [`KeyStore::wrap`]. Fails if the blob was altered or belongs
    /// to another domain or device.
    fn unwrap(&mut self, domain: &str, wrapped: &[u8]) -> Result<Vec<u8>, PlatformError>;

    /// Reads a 32-byte persistent slot. Slots are readable by other firmware
    /// on the chip, so they may only hold wrapped data.
    fn read_slot(&mut self, index: usize) -> Result<[u8; 32], PlatformError>;

    /// Writes a 32-byte persistent slot.
    fn write_slot(&mut self, index: usize, data: &[u8; 32]) -> Result<(), PlatformError>;

    /// Number of slots available.
    fn slot_count(&self) -> usize;

    /// Reads a one-way counter.
    fn counter(&mut self, index: usize) -> Result<u32, PlatformError>;

    /// Increments a one-way counter. It can never go back, and the chip's
    /// counters wear out near 10,000 increments.
    fn increment_counter(&mut self, index: usize) -> Result<(), PlatformError>;
}
