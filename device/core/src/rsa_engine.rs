//! RSA private operations whose modular exponentiations the platform does,
//! for a chip with a public-key engine.
//!
//! The `rsa` crate keeps its padding to itself, so the padding here is this
//! crate's own, after RFC 8017: EMSA-PKCS1-v1_5 without the `DigestInfo`,
//! EMSA-PSS and EME-OAEP, the last following `rsa`'s decoding. The private
//! operation is c^d mod n without the Chinese remainder theorem, with the
//! protections `rsa` applies to that form: the base is multiplied by r^e for
//! a random r, and the exponent has a random 128-bit multiple of the totient
//! added. The result is raised to e, by the engine again, and compared with
//! the input before anything is returned, so a fault in the engine is caught.
//!
//! Every function returns `None` when there is no engine or it failed or
//! answered wrongly; the caller then does the whole operation in software.

use alloc::vec::Vec;

use core::num::NonZeroU32;

use crypto_bigint::{
    BitOps, BoxedUint, Choice, ConcatenatingMul, CtAssign, CtEq, Limb, NonZero, RandomBits,
    RandomMod, Resize,
};
use crypto_primes::hazmat::SmallFactorsSieve;
use crypto_primes::{Flavor, is_prime};
use rsa::rand_core::TryCryptoRng;
use sha2::Digest;
use zeroize::Zeroizing;

/// No engine: everything is done in software. It has no randomness either:
/// every draw fails, which the ECDSA glue answers by signing in software.
pub struct NoEngine;

/// A draw from [`NoEngine`], which has no randomness.
#[derive(Debug)]
pub struct NoRandomness;

impl core::fmt::Display for NoRandomness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("no randomness")
    }
}

impl core::error::Error for NoRandomness {}

impl rsa::rand_core::TryRng for NoEngine {
    type Error = NoRandomness;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(NoRandomness)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(NoRandomness)
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        Err(NoRandomness)
    }
}

impl TryCryptoRng for NoEngine {}

impl ModExp for NoEngine {
    fn has_mod_exp(&self) -> bool {
        false
    }

    fn mod_exp(&mut self, _: &[u8], _: &[u8], _: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        None
    }
}

/// A modular exponentiation done outside this crate.
pub trait ModExp {
    /// Whether [`ModExp::mod_exp`] can work at all.
    fn has_mod_exp(&self) -> bool;

    /// `base^exponent mod modulus`. All are big-endian; the modulus is odd,
    /// 1536, 2048, 3072 or 4096 bits long with its top bit set, and the
    /// base is below it. The result is as long as the modulus. `None` if it
    /// could not be computed.
    fn mod_exp(
        &mut self,
        modulus: &[u8],
        base: &[u8],
        exponent: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>>;

    /// Drops what is kept of the last modulus, which was secret.
    fn forget_modulus(&mut self) {}

    /// Whether `base_mul` can do points on the curve of `kind`.
    fn has_base_mul(&self, _kind: crate::KeyKind) -> bool {
        false
    }

    /// The scalar `k`, big-endian, times the base point of the curve of
    /// `kind`: x then y, big-endian, each as long as the curve's field
    /// elements. `k` may be longer than the group order. `None` if it could
    /// not be computed.
    fn base_mul(&mut self, _kind: crate::KeyKind, _k: &[u8]) -> Option<Vec<u8>> {
        None
    }

    /// The scalar `k`, big-endian and less than the group order, times the
    /// point `point` (x then y, as `base_mul` gives them) on the curve of
    /// `kind`, in the form `base_mul` gives. `None` if it could not be
    /// computed. Used to check signatures, so `k` need not stay secret.
    fn point_mul(&mut self, _kind: crate::KeyKind, _point: &[u8], _k: &[u8]) -> Option<Vec<u8>> {
        None
    }

    /// The engine got a point multiplication on the curve of `kind` wrong.
    /// It should not be used for that curve again.
    fn curve_fault(&mut self, _kind: crate::KeyKind) {}

    /// Whether `aes_ctr` can work at all.
    fn has_aes_ctr(&self) -> bool {
        false
    }

    /// `data` XORed with the AES-256 keystream of `key` from the counter
    /// block `counter`, whose low 32 bits count up big-endian and wrap, as
    /// in GCM. `None` if it could not be computed.
    fn aes_ctr(
        &mut self,
        _key: &[u8; 32],
        _counter: &[u8; 16],
        _data: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        None
    }
}

/// The public exponent every key here has. It is prime.
const E: u32 = baohsm_proto::message::RSA_PUBLIC_EXPONENT;

/// What the private operation needs of a key, worked out from its primes
/// with nothing costlier than a multiplication.
pub struct Key {
    n: NonZero<BoxedUint>,
    /// The modulus, big-endian.
    modulus: Vec<u8>,
    totient: Zeroizing<BoxedUint>,
    d: Zeroizing<BoxedUint>,
}

impl Key {
    /// `None` if there is no engine to use the key with, or the primes do
    /// not make a key of `bits` bits with public exponent 65537.
    pub fn new<E: ModExp + ?Sized>(
        engine: &E,
        p: &BoxedUint,
        q: &BoxedUint,
        bits: usize,
    ) -> Option<Self> {
        if !engine.has_mod_exp() {
            return None;
        }
        let bits = u32::try_from(bits).ok()?;
        let n = p.concatenating_mul(q);
        if n.bit_width() != bits || n.bits_precision() != bits {
            return None;
        }
        let one = BoxedUint::one();
        let p_less_one = Zeroizing::new(p.wrapping_sub(&one).resize_unchecked(bits));
        let q_less_one = Zeroizing::new(q.wrapping_sub(&one).resize_unchecked(bits));
        let totient = Zeroizing::new(p_less_one.wrapping_mul(&*q_less_one));

        // d = (1 + k * phi) / e, for the k below e that makes it whole:
        // k = -1/phi mod e. This is 1/e mod phi without a long inversion.
        let e = NonZero::new(Limb::from(E)).into_option()?;
        // A limb is 32 bits on the chip and 64 on a workstation.
        #[allow(clippy::useless_conversion)]
        let residue = u64::from(totient.rem_limb(e).0);
        // 1/residue mod e is residue^(e-2), e being prime.
        let mut inverse = 1u64;
        for bit in (0..17).rev() {
            inverse = inverse * inverse % u64::from(E);
            let multiplied = inverse * residue % u64::from(E);
            inverse.ct_assign(&multiplied, Choice::from_u32_lsb((E - 2) >> bit));
        }
        if inverse * residue % u64::from(E) != 1 {
            return None;
        }
        let k = u64::from(E) - inverse;
        let wide = bits + 32;
        let mut numerator = Zeroizing::new(
            Resize::resize_unchecked(&*totient, wide)
                .wrapping_mul(BoxedUint::from(k).resize_unchecked(wide)),
        );
        numerator.wrapping_add_assign(&one);
        let (d, remainder) = numerator.div_rem_limb(e);
        let d = Zeroizing::new(d);
        if remainder.0 != 0 {
            return None;
        }
        Some(Self {
            modulus: n.to_be_bytes().into_vec(),
            n: NonZero::new(n).into_option()?,
            totient,
            d: Zeroizing::new(Resize::resize_unchecked(&*d, bits)),
        })
    }

    fn bits(&self) -> u32 {
        self.n.bits_precision()
    }

    /// The modulus's length in bytes.
    fn size(&self) -> usize {
        self.modulus.len()
    }
}

fn engine<E: ModExp + ?Sized>(
    engine: &mut E,
    key: &Key,
    base: &BoxedUint,
    exponent: &BoxedUint,
) -> Option<Zeroizing<BoxedUint>> {
    let base = Zeroizing::new(base.to_be_bytes());
    let exponent = Zeroizing::new(exponent.to_be_bytes());
    let result = engine.mod_exp(&key.modulus, &base, &exponent)?;
    BoxedUint::from_be_slice(&result, key.bits())
        .ok()
        .map(Zeroizing::new)
}

/// Candidates the engine may turn down in a row before it is taken to be
/// broken. About one in 54 survivors of the sieve is prime at 1536 bits and
/// one in 72 at 2048, so a working engine gets here once in e^27 searches.
const REJECTIONS: usize = 2000;

/// A prime of `bits` bits with its top two bits set, found as the rsa crate
/// finds one, but with the engine turning down most composites first: a
/// candidate goes to the software test only if 2^(c-1) = 1 mod c on the
/// engine. Every prime returned has passed the software test, so a wrong
/// engine can waste time but cannot pass a composite. `None` if the engine
/// failed or turned down too many.
fn prime<R: TryCryptoRng + ModExp + ?Sized>(
    rng: &mut R,
    bits: u32,
) -> Option<Zeroizing<BoxedUint>> {
    let length = NonZeroU32::new(bits)?;
    let two = BoxedUint::from(2u32).resize(bits).to_be_bytes();
    let mut rejected = 0;
    loop {
        let mut start = Zeroizing::new(BoxedUint::try_random_bits(rng, bits).ok()?);
        start.set_bit_vartime(0, true);
        start.set_bit_vartime(bits - 1, true);
        start.set_bit_vartime(bits - 2, true);
        let sieve = SmallFactorsSieve::new((*start).clone(), length, false).ok()?;
        for candidate in sieve {
            let candidate = Zeroizing::new(candidate);
            let modulus = Zeroizing::new(candidate.to_be_bytes());
            let exponent = Zeroizing::new(candidate.wrapping_sub(BoxedUint::one()).to_be_bytes());
            let power = rng.mod_exp(&modulus, &two, &exponent)?;
            let is_one = power
                .split_last()
                .is_some_and(|(&last, rest)| last == 1 && rest.iter().all(|&byte| byte == 0));
            if !is_one {
                rejected += 1;
                if rejected > REJECTIONS {
                    return None;
                }
                continue;
            }
            if is_prime(Flavor::Any, &*candidate) {
                return Some(candidate);
            }
        }
    }
}

/// The two primes of a new key of `bits` bits with public exponent 65537,
/// each of half the bits. `None` if there is no engine or it failed; the
/// caller then makes the key in software.
pub fn generate<R: TryCryptoRng + ModExp + ?Sized>(
    rng: &mut R,
    bits: usize,
) -> Option<(Zeroizing<BoxedUint>, Zeroizing<BoxedUint>)> {
    if !rng.has_mod_exp() {
        return None;
    }
    let half = u32::try_from(bits / 2).ok()?;
    let found = (|| {
        loop {
            let p = prime(rng, half)?;
            let q = prime(rng, half)?;
            // With the top two bits of each set the modulus has all its
            // bits. 65537 must have an inverse modulo (p-1)(q-1).
            let e = NonZero::new(Limb::from(E)).into_option()?;
            let one = BoxedUint::one();
            let fits = |prime: &BoxedUint| prime.wrapping_sub(&one).rem_limb(e).0 != 0;
            if *p != *q && fits(&p) && fits(&q) && p.concatenating_mul(&*q).bit_width() == 2 * half
            {
                return Some((p, q));
            }
        }
    })();
    rng.forget_modulus();
    found
}

/// How many operations one blinding pair serves before a fresh one is made,
/// as in OpenSSL.
const PAIR_USES: u8 = 32;

/// How many keys have a blinding pair kept for them.
const PAIRS_KEPT: usize = 4;

/// A blinding factor r^e and what divides it out again, 1/r.
struct Pair {
    /// The modulus of the key it is for, big-endian.
    modulus: Vec<u8>,
    factor: Zeroizing<BoxedUint>,
    unblind: Zeroizing<BoxedUint>,
    uses_left: u8,
}

/// Blinding pairs kept between operations. Making one takes an inversion,
/// which costs as much as the engine's whole exponentiation, so a pair is
/// squared after each use and serves [`PAIR_USES`] operations. The pairs
/// are as secret as the keys' results in transit: whoever holds this clears
/// it when the keys go out of reach.
#[derive(Default)]
pub struct Blinding(Vec<Pair>);

impl Blinding {
    /// Forgets every pair.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// The pair kept for `key`, taken out of the store, or a fresh one.
    fn take<R: TryCryptoRng + ModExp + ?Sized>(&mut self, key: &Key, rng: &mut R) -> Option<Pair> {
        if let Some(at) = self.0.iter().position(|pair| pair.modulus == key.modulus) {
            return Some(self.0.remove(at));
        }
        let n = &key.n;
        let (r, unblind) = loop {
            let r = Zeroizing::new(BoxedUint::try_random_mod_vartime(rng, n).ok()?);
            if let Some(inverse) = Option::<BoxedUint>::from(r.invert_mod(n)) {
                break (r, Zeroizing::new(inverse));
            }
        };
        Some(Pair {
            modulus: key.modulus.clone(),
            factor: engine(rng, key, &r, &BoxedUint::from(E))?,
            unblind,
            uses_left: PAIR_USES,
        })
    }

    /// Keeps a pair that has just served an operation whose result checked
    /// out, squared so that the next operation is blinded differently.
    fn keep(&mut self, mut pair: Pair, key: &Key) {
        pair.uses_left -= 1;
        if pair.uses_left == 0 {
            return;
        }
        pair.factor = Zeroizing::new(pair.factor.mul_mod(&pair.factor, &key.n));
        pair.unblind = Zeroizing::new(pair.unblind.mul_mod(&pair.unblind, &key.n));
        if self.0.len() == PAIRS_KEPT {
            // The one used longest ago.
            self.0.remove(0);
        }
        self.0.push(pair);
    }
}

/// c^d mod n for `c` below n, at the modulus's precision.
fn private_op<R: TryCryptoRng + ModExp + ?Sized>(
    key: &Key,
    c: &BoxedUint,
    rng: &mut R,
    blinding: &mut Blinding,
) -> Option<Zeroizing<BoxedUint>> {
    let n = &key.n;
    if c.bits_precision() != key.bits() || c >= n.as_ref() {
        return None;
    }

    // The base goes to the engine as c * r^e, and r is divided out after.
    // The pair is out of the store until the result has checked out, so
    // one that served a failed operation is not used again.
    let pair = blinding.take(key, rng)?;
    let blinded = Zeroizing::new(c.mul_mod(&pair.factor, n));

    // The exponent goes as d + b * phi(n) for a fresh 128-bit b.
    let mut b = Zeroizing::new([0u8; 16]);
    rng.try_fill_bytes(b.as_mut()).ok()?;
    let b = Zeroizing::new(BoxedUint::from_le_slice(b.as_ref(), 128).ok()?);
    let mut exponent = Zeroizing::new(key.totient.concatenating_mul(&*b));
    exponent.wrapping_add_assign(&*key.d);

    let answer = engine(rng, key, &blinded, &exponent)?;
    let m = Zeroizing::new(answer.mul_mod(&pair.unblind, n));

    // The engine checks its own work: a fault in the long exponentiation
    // does not survive being raised to e.
    let check = engine(rng, key, &m, &BoxedUint::from(E))?;
    if *check != *c {
        return None;
    }
    blinding.keep(pair, key);
    Some(m)
}

/// The private operation on an encoded message as long as the modulus.
fn private_op_bytes<R: TryCryptoRng + ModExp + ?Sized>(
    key: &Key,
    encoded: &[u8],
    rng: &mut R,
    blinding: &mut Blinding,
) -> Option<Zeroizing<Vec<u8>>> {
    let c = Zeroizing::new(BoxedUint::from_be_slice(encoded, key.bits()).ok()?);
    let m = private_op(key, &c, rng, blinding)?;
    Some(Zeroizing::new(m.to_be_bytes().into_vec()))
}

/// XORs MGF1 of `seed` (RFC 8017, B.2.1) into `out`.
fn mgf1_xor<D: Digest>(out: &mut [u8], seed: &[u8]) {
    for (counter, block) in out.chunks_mut(<D as Digest>::output_size()).enumerate() {
        let mut hash = D::new();
        hash.update(seed);
        hash.update((counter as u32).to_be_bytes());
        for (out, mask) in block.iter_mut().zip(hash.finalize()) {
            *out ^= mask;
        }
    }
}

/// RSASSA-PKCS1-v1_5 over `data`, which the caller has checked is at least
/// 11 bytes shorter than the modulus.
pub fn pkcs1_sign<R: TryCryptoRng + ModExp + ?Sized>(
    key: &Key,
    data: &[u8],
    rng: &mut R,
    blinding: &mut Blinding,
) -> Option<Vec<u8>> {
    let k = key.size();
    let padding = k.checked_sub(data.len() + 3).filter(|&len| len >= 8)?;
    let mut encoded = Zeroizing::new(alloc::vec![0xff; k]);
    encoded[0] = 0;
    encoded[1] = 1;
    encoded[2 + padding] = 0;
    encoded[3 + padding..].copy_from_slice(data);
    private_op_bytes(key, &encoded, rng, blinding).map(|s| s.to_vec())
}

/// RSASSA-PSS over a digest of `D`, with MGF1 on `D` and a fresh salt. The
/// caller has checked the digest's length and that the salt fits.
pub fn pss_sign<D: Digest, R: TryCryptoRng + ModExp + ?Sized>(
    key: &Key,
    salt_len: usize,
    digest: &[u8],
    rng: &mut R,
    blinding: &mut Blinding,
) -> Option<Vec<u8>> {
    let hash_len = <D as Digest>::output_size();
    let encoded_bits = key.bits() as usize - 1;
    let len = encoded_bits.div_ceil(8);
    if digest.len() != hash_len || len != key.size() {
        return None;
    }
    let db_len = len.checked_sub(hash_len + 1)?;
    let salt_at = db_len.checked_sub(salt_len)?;
    let one_at = salt_at.checked_sub(1)?;

    let mut encoded = Zeroizing::new(alloc::vec![0u8; len]);
    let (db, rest) = encoded.split_at_mut(db_len);
    db[one_at] = 1;
    rng.try_fill_bytes(&mut db[salt_at..]).ok()?;
    let mut hash = D::new();
    hash.update([0u8; 8]);
    hash.update(digest);
    hash.update(&db[salt_at..]);
    rest[..hash_len].copy_from_slice(&hash.finalize());
    rest[hash_len] = 0xbc;
    mgf1_xor::<D>(db, &rest[..hash_len]);
    db[0] &= 0xff >> (8 * len - encoded_bits);
    private_op_bytes(key, &encoded, rng, blinding).map(|s| s.to_vec())
}

/// The padding of a decrypted message was wrong.
#[derive(Debug, PartialEq, Eq)]
pub struct BadPadding;

/// Removes EME-OAEP from `encoded`, in time that does not depend on where
/// or whether the padding is wrong.
fn oaep_decode<D: Digest>(encoded: &mut [u8], label: &[u8]) -> Result<Vec<u8>, BadPadding> {
    let hash_len = <D as Digest>::output_size();
    if encoded.len() < 2 * hash_len + 2 {
        return Err(BadPadding);
    }
    let label_hash = D::digest(label);
    // The first byte, which RFC 8017 says must be zero, is not looked at:
    // the CFRG's RSA guidance (draft-irtf-cfrg-rsa-guidance, section 7)
    // asks for that, and the rsa crate's own decoding, which the software
    // path uses, does the same.
    let (_, rest) = encoded.split_at_mut(1);
    let (seed, db) = rest.split_at_mut(hash_len);
    mgf1_xor::<D>(seed, db);
    mgf1_xor::<D>(db, seed);

    // After the label's hash come zeros, a one and then the message.
    let (hash, padded) = db.split_at(hash_len);
    let mut looking = Choice::TRUE;
    let mut one_at = 0u32;
    let mut nonzero_before_one = Choice::FALSE;
    for (i, byte) in padded.iter().enumerate() {
        let is_one = byte.ct_eq(&1);
        one_at.ct_assign(&(i as u32), looking & is_one);
        looking &= !is_one;
        nonzero_before_one |= looking & !byte.ct_eq(&0);
    }
    let valid = hash.ct_eq(&label_hash[..]) & !nonzero_before_one & !looking;
    if !bool::from(valid) {
        return Err(BadPadding);
    }
    Ok(padded[one_at as usize + 1..].to_vec())
}

/// RSAES-OAEP decryption with `D` for the label and for MGF1. The caller has
/// checked that the ciphertext is as long as the modulus.
pub fn oaep_decrypt<D: Digest, R: TryCryptoRng + ModExp + ?Sized>(
    key: &Key,
    label: &[u8],
    ciphertext: &[u8],
    rng: &mut R,
    blinding: &mut Blinding,
) -> Option<Result<Vec<u8>, BadPadding>> {
    let mut encoded = private_op_bytes(key, ciphertext, rng, blinding)?;
    Some(oaep_decode::<D>(&mut encoded, label))
}

#[cfg(test)]
mod tests {
    use sha2::Sha256;

    use super::*;

    /// EME-OAEP of `message` with an all-zero seed, as RFC 8017 lays it out.
    fn oaep_encode(message: &[u8], label: &[u8], len: usize) -> Vec<u8> {
        let mut encoded = alloc::vec![0u8; len];
        let (seed, db) = encoded[1..].split_at_mut(32);
        db[..32].copy_from_slice(&Sha256::digest(label));
        let one_at = db.len() - message.len() - 1;
        db[one_at] = 1;
        db[one_at + 1..].copy_from_slice(message);
        mgf1_xor::<Sha256>(db, seed);
        mgf1_xor::<Sha256>(seed, db);
        encoded
    }

    #[test]
    fn oaep_decoding_accepts_only_whole_padding() {
        for message in [&b""[..], b"k", &[7; 384 - 66]] {
            let encoded = oaep_encode(message, b"label", 384);
            let decode =
                |mut encoded: Vec<u8>, label: &[u8]| oaep_decode::<Sha256>(&mut encoded, label);
            assert_eq!(decode(encoded.clone(), b"label").unwrap(), message);
            assert_eq!(decode(encoded.clone(), b"other"), Err(BadPadding));
            // Any one bit wrong anywhere after the first byte spoils it.
            for at in [1, 32, 33, 64, 65, 200, 383] {
                let mut altered = encoded.clone();
                altered[at] ^= 0x10;
                assert_eq!(decode(altered, b"label"), Err(BadPadding), "byte {at}");
            }
            // The first byte is not looked at, as in the rsa crate.
            let mut altered = encoded.clone();
            altered[0] = 1;
            assert_eq!(decode(altered, b"label").unwrap(), message);
        }
        assert_eq!(oaep_decode::<Sha256>(&mut [0; 65], b""), Err(BadPadding));
    }
}
