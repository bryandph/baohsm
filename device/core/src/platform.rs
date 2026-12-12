//! What the HSM logic needs from the platform it runs on.

use alloc::string::String;
use alloc::vec::Vec;

/// The platform could not do what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformError;

impl core::fmt::Display for PlatformError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the platform could not do what was asked")
    }
}

impl core::error::Error for PlatformError {}

/// The platform's random number generator, for code that draws randomness
/// as it goes, such as RSA key generation. A failure to get randomness ends
/// that code with an error.
pub struct PlatformRng<'a, P: ?Sized>(pub &'a mut P);

impl<P: Platform + ?Sized> rsa::rand_core::TryRng for PlatformRng<'_, P> {
    type Error = PlatformError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.0.fill_random(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.0.fill_random(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_random(dst)
    }
}

impl<P: Platform + ?Sized> rsa::rand_core::TryCryptoRng for PlatformRng<'_, P> {}

impl<P: Platform + ?Sized> crate::rsa_engine::ModExp for PlatformRng<'_, P> {
    fn has_mod_exp(&self) -> bool {
        self.0.has_mod_exp()
    }

    fn mod_exp(
        &mut self,
        modulus: &[u8],
        base: &[u8],
        exponent: &[u8],
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        self.0.mod_exp(modulus, base, exponent)
    }

    fn forget_modulus(&mut self) {
        self.0.forget_modulus();
    }

    fn has_base_mul(&self, kind: crate::KeyKind) -> bool {
        self.0.has_base_mul(kind)
    }

    fn base_mul(&mut self, kind: crate::KeyKind, k: &[u8]) -> Option<Vec<u8>> {
        self.0.base_mul(kind, k)
    }

    fn point_mul(&mut self, kind: crate::KeyKind, point: &[u8], k: &[u8]) -> Option<Vec<u8>> {
        self.0.point_mul(kind, point, k)
    }

    fn curve_fault(&mut self, kind: crate::KeyKind) {
        self.0.curve_fault(kind)
    }

    fn has_aes_ctr(&self) -> bool {
        self.0.has_aes_ctr()
    }

    fn aes_ctr(
        &mut self,
        key: &[u8; 32],
        counter: &[u8; 16],
        data: &[u8],
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        self.0.aes_ctr(key, counter, data)
    }
}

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

    /// What the chip shows about its collateral keys, or `None` where there
    /// is no such thing, as in the emulator.
    fn collateral(&mut self) -> Option<crate::CollateralInfo> {
        None
    }

    /// Whether [`Platform::mod_exp`] can work at all. A platform without a
    /// public-key engine leaves both as they are, and RSA runs in software.
    fn has_mod_exp(&self) -> bool {
        false
    }

    /// `base^exponent mod modulus` in hardware, as
    /// [`ModExp::mod_exp`](crate::rsa_engine::ModExp::mod_exp) describes.
    fn mod_exp(
        &mut self,
        _modulus: &[u8],
        _base: &[u8],
        _exponent: &[u8],
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        None
    }

    /// Drops what the hardware keeps of the last modulus, which was secret.
    fn forget_modulus(&mut self) {}

    /// Whether `base_mul` can do points on the curve of `kind`.
    fn has_base_mul(&self, _kind: crate::KeyKind) -> bool {
        false
    }

    /// The base point times `k` in hardware, as
    /// [`ModExp::base_mul`](crate::rsa_engine::ModExp::base_mul) describes.
    fn base_mul(&mut self, _kind: crate::KeyKind, _k: &[u8]) -> Option<Vec<u8>> {
        None
    }

    /// [`ModExp::point_mul`](crate::rsa_engine::ModExp::point_mul) describes.
    fn point_mul(&mut self, _kind: crate::KeyKind, _point: &[u8], _k: &[u8]) -> Option<Vec<u8>> {
        None
    }

    /// [`ModExp::curve_fault`](crate::rsa_engine::ModExp::curve_fault) describes.
    fn curve_fault(&mut self, _kind: crate::KeyKind) {}

    /// Whether `aes_ctr` can work at all.
    fn has_aes_ctr(&self) -> bool {
        false
    }

    /// AES-256 in GCM's counter mode in hardware, as
    /// [`ModExp::aes_ctr`](crate::rsa_engine::ModExp::aes_ctr) describes.
    fn aes_ctr(
        &mut self,
        _key: &[u8; 32],
        _counter: &[u8; 16],
        _data: &[u8],
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        None
    }
}

/// Key wrapping, persistent slots and one-way counters.
///
/// Three implementations are planned: one for a workstation, the stock Xous
/// keystore on a developer board, and a collateral-derived keystore for
/// production.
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

/// A key store held in memory.
///
/// It keeps nothing secret: `wrap` adds a checksum and does not encrypt. The
/// checksum is there so that altered or misplaced blobs are rejected, as a
/// real key store would reject them.
#[cfg(any(test, feature = "emulation"))]
#[derive(Clone)]
pub struct MemoryKeyStore {
    slots: Vec<[u8; 32]>,
    counters: Vec<u32>,
}

#[cfg(any(test, feature = "emulation"))]
impl MemoryKeyStore {
    /// As many slots and counters as the chip offers an application.
    pub fn new() -> Self {
        Self {
            slots: alloc::vec![[0; 32]; 1536],
            counters: alloc::vec![0; 128],
        }
    }

    const TAG_LEN: usize = 8;

    fn tag(domain: &str, data: &[u8]) -> [u8; Self::TAG_LEN] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"baohsm.emulation.wrap");
        hasher.update((domain.len() as u32).to_le_bytes());
        hasher.update(domain.as_bytes());
        hasher.update(data);
        let digest: [u8; 32] = hasher.finalize().into();
        let mut tag = [0; Self::TAG_LEN];
        tag.copy_from_slice(&digest[..Self::TAG_LEN]);
        tag
    }
}

#[cfg(any(test, feature = "emulation"))]
impl Default for MemoryKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "emulation"))]
impl KeyStore for MemoryKeyStore {
    fn wrap(&mut self, domain: &str, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        let mut wrapped = Self::tag(domain, plaintext).to_vec();
        wrapped.extend_from_slice(plaintext);
        Ok(wrapped)
    }

    fn unwrap(&mut self, domain: &str, wrapped: &[u8]) -> Result<Vec<u8>, PlatformError> {
        if wrapped.len() < Self::TAG_LEN {
            return Err(PlatformError);
        }
        let (tag, data) = wrapped.split_at(Self::TAG_LEN);
        if tag != Self::tag(domain, data) {
            return Err(PlatformError);
        }
        Ok(data.to_vec())
    }

    fn read_slot(&mut self, index: usize) -> Result<[u8; 32], PlatformError> {
        self.slots.get(index).copied().ok_or(PlatformError)
    }

    fn write_slot(&mut self, index: usize, data: &[u8; 32]) -> Result<(), PlatformError> {
        *self.slots.get_mut(index).ok_or(PlatformError)? = *data;
        Ok(())
    }

    fn slot_count(&self) -> usize {
        self.slots.len()
    }

    fn counter(&mut self, index: usize) -> Result<u32, PlatformError> {
        self.counters.get(index).copied().ok_or(PlatformError)
    }

    fn increment_counter(&mut self, index: usize) -> Result<(), PlatformError> {
        let counter = self.counters.get_mut(index).ok_or(PlatformError)?;
        // The chip's counters wear out here.
        if *counter >= 10_000 {
            return Err(PlatformError);
        }
        *counter += 1;
        Ok(())
    }
}
