//! The cryptographic operations, on raw key bytes.

use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use baohsm_proto::message::{
    ErrorCode, GCM_NONCE_LEN, GCM_TAG_LEN, HashAlg, KeyKind, MAX_AAD_LEN, MAX_CRYPT_LEN,
    MAX_ML_DSA_CONTEXT_LEN, MAX_OAEP_LABEL_LEN, RSA_PUBLIC_EXPONENT,
};
use crypto_bigint::ConcatenatingMul;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BoxedUint, Oaep, Pkcs1v15Sign, PrivateKey, Pss};
use zeroize::Zeroizing;

use crate::ecdsa_engine;
use crate::rsa_engine::{self, Blinding, ModExp};

fn cipher(key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<Aes256Gcm, ErrorCode> {
    if nonce.len() != GCM_NONCE_LEN || aad.len() > MAX_AAD_LEN {
        return Err(ErrorCode::InvalidArgument);
    }
    Aes256Gcm::new_from_slice(key).map_err(|_| ErrorCode::Device)
}

/// GCM's tag: GHASH under `h` of the associated data and the ciphertext,
/// XORed with `mask`, the encrypted first counter block.
fn gcm_tag(h: &[u8; 16], aad: &[u8], ciphertext: &[u8], mask: &[u8]) -> [u8; 16] {
    use ghash::GHash;
    use ghash::universal_hash::UniversalHash;
    let mut ghash = GHash::new(&(*h).into());
    ghash.update_padded(aad);
    ghash.update_padded(ciphertext);
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64 * 8).to_be_bytes());
    lengths[8..].copy_from_slice(&(ciphertext.len() as u64 * 8).to_be_bytes());
    ghash.update(&[lengths.into()]);
    let mut tag: [u8; 16] = ghash.finalize().into();
    for (t, m) in tag.iter_mut().zip(mask) {
        *t ^= m;
    }
    tag
}

/// What GCM needs besides GHASH: the hash key, the tag's mask and the data
/// run through the counter mode.
struct GcmParts {
    /// The hash key H.
    h: Zeroizing<[u8; 16]>,
    /// The encrypted first counter block, which masks the tag.
    mask: Zeroizing<[u8; 16]>,
    /// The data XORed with the keystream that follows.
    data: Zeroizing<Vec<u8>>,
}

/// GCM with the bulk of its counter mode on `engine`: the keystream for the
/// data, from the second counter block on. H and the tag's mask are two
/// blocks, and are encrypted in software, so the tag, and its check when
/// decrypting, never rest on what the engine answered. An engine that gave
/// back its input, say, would otherwise make H and the mask zero, and with
/// them every tag.
fn gcm_on_engine<E: ModExp + ?Sized>(
    engine: &mut E,
    key: &[u8],
    nonce: &[u8],
    data: &[u8],
) -> Option<GcmParts> {
    use aes_gcm::aes::Aes256;
    use aes_gcm::aes::Block;
    use aes_gcm::aes::cipher::BlockCipherEncrypt;
    let key: &[u8; 32] = key.try_into().ok()?;
    let mut counter = [0u8; 16];
    counter[..GCM_NONCE_LEN].copy_from_slice(nonce);
    counter[15] = 1;

    let cipher = Aes256::new_from_slice(key).ok()?;
    let mut h = Block::default();
    cipher.encrypt_block(&mut h);
    let mut mask = Block::from(counter);
    cipher.encrypt_block(&mut mask);
    let h: Zeroizing<[u8; 16]> = Zeroizing::new(h.into());
    let mask: Zeroizing<[u8; 16]> = Zeroizing::new(mask.into());

    // The data's keystream starts at the block after the mask's.
    counter[15] = 2;
    let data = if data.is_empty() {
        Zeroizing::new(Vec::new())
    } else {
        let out = engine.aes_ctr(key, &counter, data)?;
        if out.len() != data.len() {
            return None;
        }
        // Check one block in each 256-byte engine transfer, including
        // short final chunks. Discard the entire result on a mismatch.
        let mut mismatch = 0u8;
        for (i, (input, output)) in data.chunks(256).zip(out.chunks(256)).enumerate() {
            counter[12..].copy_from_slice(&(2 + 16 * i as u32).to_be_bytes());
            let mut block = Block::from(counter);
            cipher.encrypt_block(&mut block);
            let stream: Zeroizing<[u8; 16]> = Zeroizing::new(block.into());
            for ((a, b), c) in input.iter().zip(output).zip(stream.iter()) {
                mismatch |= a ^ b ^ c;
            }
        }
        if mismatch != 0 {
            return None;
        }
        out
    };
    Some(GcmParts { h, mask, data })
}

/// Returns the ciphertext followed by the tag. The counter mode runs on the
/// platform's AES engine when it has one, and everything else in software;
/// without an engine, or if it fails, all of it is software. Either way the
/// result is AES-256-GCM's.
pub fn aes_gcm_encrypt<E: ModExp + ?Sized>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    engine: &mut E,
) -> Result<Vec<u8>, ErrorCode> {
    if plaintext.len() > MAX_CRYPT_LEN {
        return Err(ErrorCode::InvalidArgument);
    }
    let cipher = cipher(key, nonce, aad)?;
    let on_engine = if engine.has_aes_ctr() {
        gcm_on_engine(engine, key, nonce, plaintext)
    } else {
        None
    };
    if let Some(parts) = on_engine {
        let tag = gcm_tag(&parts.h, aad, &parts.data, &parts.mask[..]);
        let mut sealed = parts.data.to_vec();
        sealed.extend_from_slice(&tag);
        return Ok(sealed);
    }
    let nonce = Nonce::try_from(nonce).map_err(|_| ErrorCode::InvalidArgument)?;
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| ErrorCode::Device)
}

/// Takes the ciphertext followed by the tag. Nothing is returned unless the
/// tag verifies. The engine is used as for encryption; the tag is checked
/// in software before the plaintext it produced is returned.
pub fn aes_gcm_decrypt<E: ModExp + ?Sized>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    engine: &mut E,
) -> Result<Vec<u8>, ErrorCode> {
    use elliptic_curve::subtle::ConstantTimeEq;
    if ciphertext.len() < GCM_TAG_LEN || ciphertext.len() > MAX_CRYPT_LEN + GCM_TAG_LEN {
        return Err(ErrorCode::InvalidArgument);
    }
    let cipher = cipher(key, nonce, aad)?;
    let (body, tag) = ciphertext.split_at(ciphertext.len() - GCM_TAG_LEN);
    let on_engine = if engine.has_aes_ctr() {
        gcm_on_engine(engine, key, nonce, body)
    } else {
        None
    };
    if let Some(parts) = on_engine {
        let expected = gcm_tag(&parts.h, aad, body, &parts.mask[..]);
        if !bool::from(expected.ct_eq(tag)) {
            return Err(ErrorCode::DecryptFailed);
        }
        return Ok(parts.data.to_vec());
    }
    let nonce = Nonce::try_from(nonce).map_err(|_| ErrorCode::InvalidArgument)?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| ErrorCode::DecryptFailed)
}

/// Shortest and longest digest ECDSA will sign, in bytes: SHA-1 to SHA-512.
const MIN_DIGEST_LEN: usize = 20;
const MAX_DIGEST_LEN: usize = 64;

/// Signs a digest the host computed. Returns `r` followed by `s`, each the
/// width of the curve's field, which is the form PKCS#11 uses.
///
/// The per-signature secret is derived from the key and the digest
/// (RFC 6979), so signing does not depend on the random number generator.
///
/// The base point is multiplied on the platform's engine when it has one,
/// and in software otherwise or when that fails; the signature is the same.
/// A signature made on the engine is verified, on the engine too, against
/// `public`, the key's stored public key, before it is returned. If it does
/// not verify, the engine is not used for the curve again and the signature
/// is made in software.
pub fn ecdsa_sign<E: TryCryptoRng + ModExp + ?Sized>(
    kind: KeyKind,
    key: &[u8],
    public: &[u8],
    digest: &[u8],
    engine: &mut E,
) -> Result<Vec<u8>, ErrorCode> {
    if !(MIN_DIGEST_LEN..=MAX_DIGEST_LEN).contains(&digest.len()) {
        return Err(ErrorCode::InvalidArgument);
    }
    let use_engine = engine.has_base_mul(kind);
    match kind {
        KeyKind::EcP384 => {
            use p384::ecdsa::signature::hazmat::PrehashSigner;
            // A SecretKey, unlike a SigningKey, does not work out its
            // public key, a multiplication as slow as signing in software.
            let key = p384::SecretKey::from_slice(key).map_err(|_| ErrorCode::Device)?;
            // The random share the nonce is split by. Without one the
            // signature is made in software, which needs none.
            let mask = use_engine
                .then(|| ecdsa_engine::random_share::<p384::NistP384>(engine))
                .flatten();
            let signed = mask.map(|mask| {
                ecdsa_engine::sign::<p384::NistP384>(
                    &key.to_nonzero_scalar(),
                    digest,
                    public,
                    &mask,
                    |point, k| match point {
                        None => engine.base_mul(kind, k),
                        Some(point) => engine.point_mul(kind, point, k),
                    },
                    |point| p384::PublicKey::from_sec1_bytes(point).is_ok(),
                )
            });
            match signed {
                Some(Ok(signature)) => return Ok(signature.to_bytes().to_vec()),
                Some(Err(ecdsa_engine::Failure::Wrong)) => engine.curve_fault(kind),
                _ => {}
            }
            let signature: p384::ecdsa::Signature = p384::ecdsa::SigningKey::from(&key)
                .sign_prehash(digest)
                .map_err(|_| ErrorCode::InvalidArgument)?;
            Ok(signature.to_bytes().to_vec())
        }
        KeyKind::EcP521 => {
            use p521::ecdsa::signature::hazmat::PrehashSigner;
            // A SecretKey, unlike a SigningKey, does not work out its
            // public key, a multiplication as slow as signing in software.
            let key = p521::SecretKey::from_slice(key).map_err(|_| ErrorCode::Device)?;
            // The random share the nonce is split by. Without one the
            // signature is made in software, which needs none.
            let mask = use_engine
                .then(|| ecdsa_engine::random_share::<p521::NistP521>(engine))
                .flatten();
            let signed = mask.map(|mask| {
                ecdsa_engine::sign::<p521::NistP521>(
                    &key.to_nonzero_scalar(),
                    digest,
                    public,
                    &mask,
                    |point, k| match point {
                        None => engine.base_mul(kind, k),
                        Some(point) => engine.point_mul(kind, point, k),
                    },
                    |point| p521::PublicKey::from_sec1_bytes(point).is_ok(),
                )
            });
            match signed {
                Some(Ok(signature)) => return Ok(signature.to_bytes().to_vec()),
                Some(Err(ecdsa_engine::Failure::Wrong)) => engine.curve_fault(kind),
                _ => {}
            }
            let signature: p521::ecdsa::Signature = p521::ecdsa::SigningKey::from(&key)
                .sign_prehash(digest)
                .map_err(|_| ErrorCode::InvalidArgument)?;
            Ok(signature.to_bytes().to_vec())
        }
        _ => Err(ErrorCode::KeyTypeMismatch),
    }
}

/// Runs `$body` with `$D` standing for the hash function `$hash` names.
macro_rules! with_hash {
    ($hash:expr, $D:ident => $body:expr) => {
        match $hash {
            HashAlg::Sha1 => {
                type $D = sha1::Sha1;
                $body
            }
            HashAlg::Sha224 => {
                type $D = sha2::Sha224;
                $body
            }
            HashAlg::Sha256 => {
                type $D = sha2::Sha256;
                $body
            }
            HashAlg::Sha384 => {
                type $D = sha2::Sha384;
                $body
            }
            HashAlg::Sha512 => {
                type $D = sha2::Sha512;
                $body
            }
        }
    };
}

/// Length of each of an RSA key's two primes as stored, in bytes: half the
/// modulus.
fn rsa_prime_len(bits: usize) -> usize {
    bits / 16
}

/// Generates an RSA key with public exponent 65537. It is stored as its two
/// primes, `p` then `q`, each big-endian and half as long as the modulus;
/// everything else is worked out from them when the key is used.
pub fn rsa_generate<R: TryCryptoRng + ModExp + ?Sized>(
    kind: KeyKind,
    rng: &mut R,
) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
    let bits = kind.rsa_bits().ok_or(ErrorCode::KeyTypeMismatch)?;
    let half = rsa_prime_len(bits);
    // With the platform's modular exponentiation to turn down composites,
    // or all in software if there is none or it fails.
    let primes = match rsa_engine::generate(rng, bits) {
        Some((p, q)) => alloc::vec![p, q],
        None => {
            let key = PrivateKey::new(rng, bits).map_err(|_| ErrorCode::Device)?;
            if key.primes().len() != 2 || key.e() != &BoxedUint::from(RSA_PUBLIC_EXPONENT) {
                return Err(ErrorCode::Device);
            }
            let primes = key.primes().iter();
            primes
                .map(|prime| Zeroizing::new(prime.as_ref().clone()))
                .collect()
        }
    };
    let mut secret = Zeroizing::new(Vec::with_capacity(2 * half));
    for prime in &primes {
        let bytes = Zeroizing::new(prime.to_be_bytes());
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let significant = &bytes[start..];
        if significant.len() > half {
            return Err(ErrorCode::Device);
        }
        let padded = secret.len() + half - significant.len();
        secret.resize(padded, 0);
        secret.extend_from_slice(significant);
    }
    // What was made must be a key this crate will take back.
    rsa_key(kind, &secret)?;
    Ok(secret)
}

/// The two primes of a stored RSA key, each of exactly half the modulus's
/// bits, as a key of that size has.
fn rsa_primes(kind: KeyKind, secret: &[u8]) -> Option<(BoxedUint, BoxedUint)> {
    let bits = kind.rsa_bits()?;
    let half = rsa_prime_len(bits);
    if secret.len() != 2 * half {
        return None;
    }
    let (p, q) = secret.split_at(half);
    let odd = |prime: &[u8]| prime[half - 1] & 1 == 1;
    if !odd(p) || !odd(q) || p == q {
        return None;
    }
    let precision = u32::try_from(half * 8).ok()?;
    let p = BoxedUint::from_be_slice(p, precision).ok()?;
    let q = BoxedUint::from_be_slice(q, precision).ok()?;
    let full = |prime: &BoxedUint| prime.bit_width() as usize == bits / 2;
    (full(&p) && full(&q)).then_some((p, q))
}

/// The modulus of a stored RSA key, big-endian and as long as the key.
/// Cheap: it only multiplies the primes. `None` if the secret cannot be a
/// key of this kind.
pub fn rsa_public(kind: KeyKind, secret: &[u8]) -> Option<Vec<u8>> {
    let bits = kind.rsa_bits()?;
    let (p, q) = rsa_primes(kind, secret)?;
    let n = p.concatenating_mul(&q);
    if n.bit_width() as usize != bits {
        return None;
    }
    let bytes = n.to_be_bytes();
    let len = bits / 8;
    Some(bytes[bytes.len() - len..].to_vec())
}

/// Rebuilds the full private key from its primes.
fn rsa_key(kind: KeyKind, secret: &[u8]) -> Result<PrivateKey, ErrorCode> {
    let (p, q) = rsa_primes(kind, secret).ok_or(ErrorCode::KeyTypeMismatch)?;
    let key = PrivateKey::from_primes(alloc::vec![p, q], BoxedUint::from(RSA_PUBLIC_EXPONENT))
        .map_err(|_| ErrorCode::Device)?;
    if Some(key.n().as_ref().bit_width() as usize) != kind.rsa_bits() {
        return Err(ErrorCode::Device);
    }
    Ok(key)
}

/// Signs with RSASSA-PKCS1-v1_5. `data` is what the padding wraps, normally
/// a `DigestInfo`.
///
/// This and the next two functions use the platform's modular exponentiation
/// when `rng` offers one, and software otherwise or when that fails.
pub fn rsa_pkcs1_sign<R: TryCryptoRng + ModExp + ?Sized>(
    kind: KeyKind,
    secret: &[u8],
    data: &[u8],
    rng: &mut R,
    blinding: &mut Blinding,
) -> Result<Vec<u8>, ErrorCode> {
    let (bits, p, q) = rsa_parts(kind, secret)?;
    if data.len() + 11 > bits / 8 {
        return Err(ErrorCode::InvalidArgument);
    }
    if let Some(signature) = rsa_engine::Key::new(rng, &p, &q, bits)
        .and_then(|key| rsa_engine::pkcs1_sign(&key, data, rng, blinding))
    {
        return Ok(signature);
    }
    rsa_key(kind, secret)?
        .sign_with_rng(rng, Pkcs1v15Sign::new_unprefixed(), data)
        .map_err(|_| ErrorCode::Device)
}

/// A stored key's size in bits and its primes.
fn rsa_parts(kind: KeyKind, secret: &[u8]) -> Result<(usize, BoxedUint, BoxedUint), ErrorCode> {
    let bits = kind.rsa_bits().ok_or(ErrorCode::KeyTypeMismatch)?;
    let (p, q) = rsa_primes(kind, secret).ok_or(ErrorCode::KeyTypeMismatch)?;
    Ok((bits, p, q))
}

/// Signs a digest with RSASSA-PSS, MGF1 using the same hash. Any salt length
/// the key has room for is accepted.
pub fn rsa_pss_sign<R: TryCryptoRng + ModExp + ?Sized>(
    kind: KeyKind,
    secret: &[u8],
    hash: HashAlg,
    salt_len: usize,
    digest: &[u8],
    rng: &mut R,
    blinding: &mut Blinding,
) -> Result<Vec<u8>, ErrorCode> {
    if hash == HashAlg::Sha1 || digest.len() != hash.output_len() {
        return Err(ErrorCode::InvalidArgument);
    }
    let (bits, p, q) = rsa_parts(kind, secret)?;
    // The encoded message is one bit shorter than the modulus, which for
    // these sizes is still the whole length in bytes.
    if salt_len + hash.output_len() + 2 > bits / 8 {
        return Err(ErrorCode::InvalidArgument);
    }
    if let Some(signature) = rsa_engine::Key::new(rng, &p, &q, bits).and_then(
        |key| with_hash!(hash, D => rsa_engine::pss_sign::<D, R>(&key, salt_len, digest, rng, blinding)),
    ) {
        return Ok(signature);
    }
    let key = rsa_key(kind, secret)?;
    with_hash!(hash, D => key.sign_with_rng(rng, Pss::<D>::new_with_salt(salt_len), digest))
        .map_err(|_| ErrorCode::Device)
}

/// Decrypts with RSAES-OAEP, MGF1 using the same hash. Any failure, bad
/// padding included, is the same error.
pub fn rsa_oaep_decrypt<R: TryCryptoRng + ModExp + ?Sized>(
    kind: KeyKind,
    secret: &[u8],
    hash: HashAlg,
    label: &[u8],
    ciphertext: &[u8],
    rng: &mut R,
    blinding: &mut Blinding,
) -> Result<Vec<u8>, ErrorCode> {
    if label.len() > MAX_OAEP_LABEL_LEN {
        return Err(ErrorCode::InvalidArgument);
    }
    let (bits, p, q) = rsa_parts(kind, secret)?;
    if ciphertext.len() != bits / 8 {
        return Err(ErrorCode::InvalidArgument);
    }
    if let Some(result) = rsa_engine::Key::new(rng, &p, &q, bits).and_then(
        |key| with_hash!(hash, D => rsa_engine::oaep_decrypt::<D, R>(&key, label, ciphertext, rng, blinding)),
    ) {
        return result.map_err(|_| ErrorCode::DecryptFailed);
    }
    let key = rsa_key(kind, secret)?;
    with_hash!(hash, D => key.decrypt_blinded(
        rng,
        Oaep::<D>::new_with_label(label.to_vec()),
        ciphertext
    ))
    .map_err(|_| ErrorCode::DecryptFailed)
}

/// The public key of an Ed25519 key, which is stored as its 32-byte secret.
pub fn ed25519_public(secret: &[u8]) -> Option<Vec<u8>> {
    let secret: &[u8; 32] = secret.try_into().ok()?;
    let key = ed25519_dalek::SigningKey::from_bytes(secret);
    Some(key.verifying_key().to_bytes().to_vec())
}

/// Signs a whole message with Ed25519 (RFC 8032, the pure form).
pub fn ed25519_sign(secret: &[u8], message: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    use ed25519_dalek::Signer;
    if message.len() > MAX_CRYPT_LEN {
        return Err(ErrorCode::InvalidArgument);
    }
    let secret: &[u8; 32] = secret.try_into().map_err(|_| ErrorCode::Device)?;
    let key = ed25519_dalek::SigningKey::from_bytes(secret);
    Ok(key.sign(message).to_bytes().to_vec())
}

fn ml_dsa_public_for<P: MlDsaParams>(seed: &ml_dsa::Seed) -> Vec<u8> {
    ml_dsa::SigningKey::<P>::from_seed(seed)
        .expanded_key()
        .verifying_key()
        .encode()
        .to_vec()
}

/// The encoded public key that goes with an ML-DSA seed.
pub fn ml_dsa_public(kind: KeyKind, seed: &[u8]) -> Option<Vec<u8>> {
    let seed = ml_dsa::Seed::try_from(seed).ok()?;
    match kind {
        KeyKind::MlDsa44 => Some(ml_dsa_public_for::<MlDsa44>(&seed)),
        KeyKind::MlDsa65 => Some(ml_dsa_public_for::<MlDsa65>(&seed)),
        KeyKind::MlDsa87 => Some(ml_dsa_public_for::<MlDsa87>(&seed)),
        _ => None,
    }
}

/// A message on its way to being signed with ML-DSA. It can arrive in
/// parts. Only a running hash is kept, so its length is not limited.
#[derive(Clone)]
pub struct MlDsaMessage(Shake256);

impl MlDsaMessage {
    /// Starts a message for the key with this encoded public key.
    pub fn new(public: &[u8], context: &[u8]) -> Result<Self, ErrorCode> {
        if context.len() > MAX_ML_DSA_CONTEXT_LEN {
            return Err(ErrorCode::InvalidArgument);
        }
        // FIPS 204: what gets signed is a hash over a hash of the public
        // key, a zero byte (the pure, not pre-hashed, form), the context's
        // length, the context, and then the message.
        let mut key_hash = [0u8; 64];
        let mut hasher = Shake256::default();
        hasher.update(public);
        hasher.finalize_xof().read(&mut key_hash);

        let mut hasher = Shake256::default();
        hasher.update(&key_hash);
        hasher.update(&[0, context.len() as u8]);
        hasher.update(context);
        Ok(Self(hasher))
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// The value the signature is computed over, called mu in the standard.
    pub fn finish(self) -> [u8; 64] {
        let mut mu = [0u8; 64];
        self.0.finalize_xof().read(&mut mu);
        mu
    }
}

/// Hands the signing code the randomness the caller drew, and nothing more.
struct GivenRandomness<'a>(Option<&'a [u8; 32]>);

#[derive(Debug)]
struct RandomnessSpent;

impl core::fmt::Display for RandomnessSpent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the supplied randomness was already used")
    }
}

impl core::error::Error for RandomnessSpent {}

impl TryRng for GivenRandomness<'_> {
    type Error = RandomnessSpent;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(RandomnessSpent)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(RandomnessSpent)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        match self.0.take() {
            Some(bytes) if dst.len() == bytes.len() => {
                dst.copy_from_slice(bytes);
                Ok(())
            }
            _ => Err(RandomnessSpent),
        }
    }
}

impl TryCryptoRng for GivenRandomness<'_> {}

fn ml_dsa_sign_with<P: MlDsaParams>(
    key: &ml_dsa::ExpandedSigningKey<P>,
    mu: &[u8; 64],
    randomness: &[u8; 32],
) -> Result<Vec<u8>, ErrorCode> {
    key.sign_mu_randomized(&(*mu).into(), &mut GivenRandomness(Some(randomness)))
        .map(|signature| signature.encode().to_vec())
        .map_err(|_| ErrorCode::Device)
}

/// An ML-DSA key with its expanded form, as signing uses it.
enum ExpandedMlDsa {
    MlDsa44(ml_dsa::SigningKey<MlDsa44>),
    MlDsa65(ml_dsa::SigningKey<MlDsa65>),
    MlDsa87(ml_dsa::SigningKey<MlDsa87>),
}

impl ExpandedMlDsa {
    fn new(kind: KeyKind, seed: &ml_dsa::Seed) -> Result<Self, ErrorCode> {
        Ok(match kind {
            KeyKind::MlDsa44 => Self::MlDsa44(ml_dsa::SigningKey::<MlDsa44>::from_seed(seed)),
            KeyKind::MlDsa65 => Self::MlDsa65(ml_dsa::SigningKey::<MlDsa65>::from_seed(seed)),
            KeyKind::MlDsa87 => Self::MlDsa87(ml_dsa::SigningKey::<MlDsa87>::from_seed(seed)),
            _ => return Err(ErrorCode::KeyTypeMismatch),
        })
    }

    fn kind(&self) -> KeyKind {
        match self {
            Self::MlDsa44(_) => KeyKind::MlDsa44,
            Self::MlDsa65(_) => KeyKind::MlDsa65,
            Self::MlDsa87(_) => KeyKind::MlDsa87,
        }
    }

    /// Bytes of memory it takes, about. The key keeps its expanded form and
    /// its public key, which holds a second copy of the matrix A, on the
    /// heap; together they come to about twice the expanded form.
    fn size(&self) -> usize {
        match self {
            Self::MlDsa44(_) => 2 * size_of::<ml_dsa::ExpandedSigningKey<MlDsa44>>(),
            Self::MlDsa65(_) => 2 * size_of::<ml_dsa::ExpandedSigningKey<MlDsa65>>(),
            Self::MlDsa87(_) => 2 * size_of::<ml_dsa::ExpandedSigningKey<MlDsa87>>(),
        }
    }

    fn sign(&self, mu: &[u8; 64], randomness: &[u8; 32]) -> Result<Vec<u8>, ErrorCode> {
        match self {
            Self::MlDsa44(key) => ml_dsa_sign_with(key.expanded_key(), mu, randomness),
            Self::MlDsa65(key) => ml_dsa_sign_with(key.expanded_key(), mu, randomness),
            Self::MlDsa87(key) => ml_dsa_sign_with(key.expanded_key(), mu, randomness),
        }
    }
}

/// Memory for expanded ML-DSA keys, at about 48, 68 and 92 KiB a key: three
/// ML-DSA-44 keys, two ML-DSA-65 keys, or an ML-DSA-87 key and an ML-DSA-44.
const ML_DSA_KEPT_BYTES: usize = 160 * 1024;

/// The ML-DSA keys last signed with, expanded. Expanding a key from its
/// seed takes 39 to 107 ms on the chip, about as long as signing itself.
/// Each is kept with its handle and seed, and found only by both; the most
/// recently used is last. The ml-dsa crate zeroes a key when it is dropped.
#[derive(Default)]
pub struct MlDsaKeys(Vec<(u32, Zeroizing<[u8; 32]>, ExpandedMlDsa)>);

impl MlDsaKeys {
    /// Forgets every key, as at logout or when a key is destroyed.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Signs a finished [`MlDsaMessage`] with the key `handle` names, whose
    /// seed is `seed`. `randomness` must be fresh for every signature.
    pub fn sign(
        &mut self,
        handle: u32,
        kind: KeyKind,
        seed: &[u8],
        mu: &[u8; 64],
        randomness: &[u8; 32],
    ) -> Result<Vec<u8>, ErrorCode> {
        use elliptic_curve::subtle::ConstantTimeEq;
        let seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(seed.try_into().map_err(|_| ErrorCode::Device)?);
        let found = self.0.iter().position(|(kept, kept_seed, key)| {
            *kept == handle && key.kind() == kind && bool::from(kept_seed.ct_eq(&*seed))
        });
        let entry = match found {
            Some(at) => self.0.remove(at),
            None => {
                let expanded = ExpandedMlDsa::new(kind, &ml_dsa::Seed::from(*seed))?;
                (handle, seed, expanded)
            }
        };
        let signature = entry.2.sign(mu, randomness);
        self.0.push(entry);
        while self.0.iter().map(|(_, _, key)| key.size()).sum::<usize>() > ML_DSA_KEPT_BYTES
            && self.0.len() > 1
        {
            self.0.remove(0);
        }
        signature
    }

    #[cfg(test)]
    fn handles(&self) -> Vec<u32> {
        self.0.iter().map(|(handle, ..)| *handle).collect()
    }
}

#[cfg(test)]
#[path = "crypto_vectors.rs"]
mod vectors;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Test cases 13 and 14 from the GCM specification (McGrew and Viega).
    #[test]
    fn matches_the_published_vectors() {
        let (key, nonce) = ([0u8; 32], [0u8; 12]);
        assert_eq!(
            aes_gcm_encrypt(&key, &nonce, &[], &[], &mut rsa_engine::NoEngine).unwrap(),
            hex("530f8afbc74536b9a963b4f1c4cb738b")
        );
        let sealed =
            aes_gcm_encrypt(&key, &nonce, &[], &[0; 16], &mut rsa_engine::NoEngine).unwrap();
        assert_eq!(
            sealed,
            hex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
        );
        assert_eq!(
            aes_gcm_decrypt(&key, &nonce, &[], &sealed, &mut rsa_engine::NoEngine).unwrap(),
            [0; 16]
        );
    }

    #[test]
    fn rejects_anything_altered() {
        let (key, nonce) = ([7u8; 32], [1u8; 12]);
        let sealed = aes_gcm_encrypt(
            &key,
            &nonce,
            b"header",
            b"secret",
            &mut rsa_engine::NoEngine,
        )
        .unwrap();
        assert_eq!(sealed.len(), 6 + GCM_TAG_LEN);
        assert_eq!(
            aes_gcm_decrypt(&key, &nonce, b"header", &sealed, &mut rsa_engine::NoEngine).unwrap(),
            b"secret"
        );

        let failed = Err(ErrorCode::DecryptFailed);
        let mut altered = sealed.clone();
        altered[0] ^= 1;
        assert_eq!(
            aes_gcm_decrypt(&key, &nonce, b"header", &altered, &mut rsa_engine::NoEngine),
            failed
        );
        let mut altered = sealed.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert_eq!(
            aes_gcm_decrypt(&key, &nonce, b"header", &altered, &mut rsa_engine::NoEngine),
            failed
        );
        assert_eq!(
            aes_gcm_decrypt(&key, &nonce, b"other", &sealed, &mut rsa_engine::NoEngine),
            failed
        );
        assert_eq!(
            aes_gcm_decrypt(
                &key,
                &[2; 12],
                b"header",
                &sealed,
                &mut rsa_engine::NoEngine
            ),
            failed
        );
        assert_eq!(
            aes_gcm_decrypt(
                &[8; 32],
                &nonce,
                b"header",
                &sealed,
                &mut rsa_engine::NoEngine
            ),
            failed
        );
    }

    #[test]
    fn enforces_the_limits() {
        let key = [0u8; 32];
        let invalid = Err(ErrorCode::InvalidArgument);
        assert_eq!(
            aes_gcm_encrypt(&key, &[0; 11], &[], b"x", &mut rsa_engine::NoEngine),
            invalid
        );
        assert_eq!(
            aes_gcm_encrypt(&key, &[0; 16], &[], b"x", &mut rsa_engine::NoEngine),
            invalid
        );
        assert_eq!(
            aes_gcm_encrypt(
                &key,
                &[0; 12],
                &vec![0; MAX_AAD_LEN + 1],
                b"x",
                &mut rsa_engine::NoEngine
            ),
            invalid
        );
        assert_eq!(
            aes_gcm_encrypt(
                &key,
                &[0; 12],
                &[],
                &vec![0; MAX_CRYPT_LEN + 1],
                &mut rsa_engine::NoEngine
            ),
            invalid
        );
        assert!(
            aes_gcm_encrypt(
                &key,
                &[0; 12],
                &[],
                &vec![0; MAX_CRYPT_LEN],
                &mut rsa_engine::NoEngine
            )
            .is_ok()
        );
        assert_eq!(
            aes_gcm_decrypt(&key, &[0; 12], &[], &[0; 15], &mut rsa_engine::NoEngine),
            invalid
        );
    }

    /// Checks a signature with the public key, as a relying party would.
    pub(super) fn verifies(kind: KeyKind, public: &[u8], digest: &[u8], signature: &[u8]) -> bool {
        match kind {
            KeyKind::EcP384 => {
                use p384::ecdsa::signature::hazmat::PrehashVerifier;
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public).unwrap();
                let Ok(signature) = p384::ecdsa::Signature::from_slice(signature) else {
                    return false;
                };
                key.verify_prehash(digest, &signature).is_ok()
            }
            KeyKind::EcP521 => {
                use p521::ecdsa::signature::hazmat::PrehashVerifier;
                let key = p521::ecdsa::VerifyingKey::from_sec1_bytes(public).unwrap();
                let Ok(signature) = p521::ecdsa::Signature::from_slice(signature) else {
                    return false;
                };
                key.verify_prehash(digest, &signature).is_ok()
            }
            _ => false,
        }
    }

    #[test]
    fn signatures_verify_under_the_public_key() {
        for (kind, len) in [(KeyKind::EcP384, 48), (KeyKind::EcP521, 66)] {
            // A P-521 key is 521 bits in 66 bytes, so its first byte is 0 or 1.
            let secret_of = |fill: u8| {
                let mut secret = vec![fill; len];
                if kind == KeyKind::EcP521 {
                    secret[0] = 1;
                }
                secret
            };
            let secret = secret_of(0x42);
            let public = crate::objects::public_part(kind, &secret).unwrap();
            let digest = vec![0x17; len.min(MAX_DIGEST_LEN)];
            let signature =
                ecdsa_sign(kind, &secret, &[], &digest, &mut TestRng::new(b"ecdsa")).unwrap();
            assert_eq!(signature.len(), 2 * len);
            assert!(verifies(kind, &public, &digest, &signature));
            // Deterministic: the same input signs the same way.
            assert_eq!(
                ecdsa_sign(kind, &secret, &[], &digest, &mut TestRng::new(b"ecdsa")).unwrap(),
                signature
            );

            let mut other_digest = digest.clone();
            other_digest[0] ^= 1;
            assert!(!verifies(kind, &public, &other_digest, &signature));
            let mut altered = signature.clone();
            altered[5] ^= 1;
            assert!(!verifies(kind, &public, &digest, &altered));
            let other = crate::objects::public_part(kind, &secret_of(0x43)).unwrap();
            assert!(!verifies(kind, &other, &digest, &signature));
        }
    }

    /// AES-GCM with the counter mode on an engine is AES-GCM: the same
    /// ciphertext and tag as the aes-gcm crate, at lengths around the
    /// engine's blocks and chunks, and a failing engine falls back to it.
    #[test]
    fn aes_gcm_on_an_engine_matches_software() {
        let key = [0x6bu8; 32];
        let nonce = [0x2cu8; 12];
        for len in [0, 1, 15, 16, 17, 240, 255, 256, 257, 1000, MAX_CRYPT_LEN] {
            let plaintext: Vec<u8> = (0..len).map(|i| (i * 13 + 5) as u8).collect();
            for aad in [&b""[..], b"header", &[7u8; 33][..]] {
                let software =
                    aes_gcm_encrypt(&key, &nonce, aad, &plaintext, &mut rsa_engine::NoEngine)
                        .unwrap();
                for engine in [Engine::Working, Engine::Failing] {
                    let mut rng = TestRng::new(b"aes");
                    rng.1 = engine;
                    let sealed = aes_gcm_encrypt(&key, &nonce, aad, &plaintext, &mut rng).unwrap();
                    assert_eq!(sealed, software, "length {len}");
                    assert_eq!(
                        aes_gcm_decrypt(&key, &nonce, aad, &sealed, &mut rng).unwrap(),
                        plaintext
                    );
                    let mut altered = sealed.clone();
                    *altered.last_mut().unwrap() ^= 1;
                    assert_eq!(
                        aes_gcm_decrypt(&key, &nonce, aad, &altered, &mut rng),
                        Err(ErrorCode::DecryptFailed)
                    );
                    if len > 0 {
                        altered = sealed.clone();
                        altered[0] ^= 1;
                        assert_eq!(
                            aes_gcm_decrypt(&key, &nonce, aad, &altered, &mut rng),
                            Err(ErrorCode::DecryptFailed)
                        );
                    }
                    // Encrypting and three decryptions, one call each for
                    // the data's keystream. Without data there is nothing
                    // to ask the engine for.
                    let calls = if len > 0 { 4 } else { 0 };
                    assert_eq!(rng.2, calls);
                }
            }
        }
    }

    /// An engine that hands back plaintext triggers software fallback.
    /// It cannot make decryption accept a forged tag either.
    #[test]
    fn a_broken_aes_engine_cannot_forge_a_tag() {
        struct Echo;
        impl ModExp for Echo {
            fn has_mod_exp(&self) -> bool {
                false
            }
            fn mod_exp(&mut self, _: &[u8], _: &[u8], _: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
                None
            }
            fn has_aes_ctr(&self) -> bool {
                true
            }
            fn aes_ctr(
                &mut self,
                _: &[u8; 32],
                _: &[u8; 16],
                data: &[u8],
            ) -> Option<Zeroizing<Vec<u8>>> {
                Some(Zeroizing::new(data.to_vec()))
            }
        }
        let (key, nonce) = ([0x31u8; 32], [0x07u8; 12]);
        let sealed = aes_gcm_encrypt(&key, &nonce, b"aad", &[0x55; 40], &mut Echo).unwrap();
        let (body, tag) = sealed.split_at(40);
        assert_ne!(body, [0x55; 40]);
        // The tag software computes over that ciphertext.
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let payload = Payload {
            msg: &sealed,
            aad: b"aad",
        };
        assert_eq!(
            cipher.decrypt(&Nonce::from(nonce), payload).unwrap(),
            [0x55; 40]
        );
        assert_ne!(tag, [0; 16]);

        let mut forged = vec![0x66; 40];
        forged.extend_from_slice(&[0; 16]);
        assert_eq!(
            aes_gcm_decrypt(&key, &nonce, b"aad", &forged, &mut Echo),
            Err(ErrorCode::DecryptFailed)
        );
    }

    /// The engine path makes the very signature software makes, with k·G
    /// split into two shares, and verified on the engine with u1·G and u2·Q. A failing engine, or one that
    /// gives a point off the curve, falls back to software; one that gives
    /// the wrong point on the curve is caught by the verification, falls
    /// back and is not used again.
    #[test]
    fn ecdsa_on_an_engine_signs_as_software_does() {
        for (kind, len) in [(KeyKind::EcP384, 48), (KeyKind::EcP521, 66)] {
            let mut secret = vec![0x5a; len];
            if kind == KeyKind::EcP521 {
                secret[0] = 1;
            }
            let public = crate::objects::public_part(kind, &secret).unwrap();
            for digest_len in [20, 32, 48, 64] {
                let digest = vec![digest_len as u8; digest_len];
                let mut rng = TestRng::new(b"ecdsa");
                let software = ecdsa_sign(kind, &secret, &public, &digest, &mut rng).unwrap();
                assert_eq!(rng.2, 0);
                for engine in [
                    Engine::Working,
                    Engine::Wrong,
                    Engine::Failing,
                    Engine::Misplaced,
                ] {
                    rng.1 = engine;
                    rng.2 = 0;
                    let signed = ecdsa_sign(kind, &secret, &public, &digest, &mut rng).unwrap();
                    assert_eq!(signed, software);
                    assert!(verifies(kind, &public, &digest, &signed));
                    let calls = match engine {
                        Engine::Working | Engine::Misplaced => 4,
                        _ => 1,
                    };
                    assert_eq!(rng.2, calls);
                    assert_eq!(rng.1 == Engine::Absent, engine == Engine::Misplaced);
                }
            }
        }
    }

    /// An EC public key worked out on an engine is the one software works
    /// out, and a wrong or failing engine falls back to software.
    #[test]
    fn ec_public_keys_on_an_engine_match_software() {
        for (kind, len) in [(KeyKind::EcP384, 48), (KeyKind::EcP521, 66)] {
            for fill in [0x01, 0x5a, 0x7f] {
                let mut secret = vec![fill; len];
                if kind == KeyKind::EcP521 {
                    secret[0] = 1;
                }
                let software = crate::objects::public_part(kind, &secret).unwrap();
                let mut rng = TestRng::new(b"ec public");
                for engine in [Engine::Working, Engine::Wrong, Engine::Failing] {
                    rng.1 = engine;
                    rng.2 = 0;
                    let public = crate::objects::public_part_on(kind, &secret, &mut rng);
                    assert_eq!(public.as_deref(), Some(&software[..]));
                    // Two shares on a working engine; a failing or wrong
                    // one is given up after the first.
                    let expected = if engine == Engine::Working { 2 } else { 1 };
                    assert_eq!(rng.2, expected);
                }
            }
        }
    }

    /// RFC 6979 appendix A.2.6: P-384, SHA-384, message "sample".
    #[test]
    fn matches_the_rfc_6979_vector() {
        use sha2::{Digest, Sha384};
        let key = hex(concat!(
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8",
            "96d5724e4c70a825f872c9ea60d2edf5"
        ));
        let digest = Sha384::digest(b"sample");
        assert_eq!(
            ecdsa_sign(
                KeyKind::EcP384,
                &key,
                &[],
                &digest,
                &mut TestRng::new(b"ecdsa")
            )
            .unwrap(),
            hex(concat!(
                "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c",
                "81a648152e44acf96e36dd1e80fabe46",
                "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f",
                "a329c145786e679e7b82c71a38628ac8"
            ))
        );
    }

    #[test]
    fn signing_checks_its_input() {
        let secret = [0x42; 48];
        let invalid = Err(ErrorCode::InvalidArgument);
        assert_eq!(
            ecdsa_sign(
                KeyKind::EcP384,
                &secret,
                &[],
                &[0; 19],
                &mut TestRng::new(b"ecdsa")
            ),
            invalid
        );
        assert_eq!(
            ecdsa_sign(
                KeyKind::EcP384,
                &secret,
                &[],
                &[0; 65],
                &mut TestRng::new(b"ecdsa")
            ),
            invalid
        );
        for kind in [KeyKind::Aes256, KeyKind::RetiredEcP256, KeyKind::Ed25519] {
            assert_eq!(
                ecdsa_sign(
                    kind,
                    &[0x42; 32],
                    &[],
                    &[0; 32],
                    &mut TestRng::new(b"ecdsa")
                ),
                Err(ErrorCode::KeyTypeMismatch)
            );
        }
        // A longer digest than the curve is allowed, as PKCS#11 requires.
        assert!(
            ecdsa_sign(
                KeyKind::EcP384,
                &secret,
                &[],
                &[1; 64],
                &mut TestRng::new(b"ecdsa")
            )
            .is_ok()
        );
    }

    /// p521 before 0.14.1 could reuse a nonce for prehashes of 66 bytes or
    /// more (RUSTSEC-2026-0662). The digest bound keeps such input away from
    /// it whatever the library version.
    #[test]
    fn p521_refuses_digests_past_64_bytes() {
        let mut secret = [0x42; 66];
        secret[0] = 1;
        assert!(
            ecdsa_sign(
                KeyKind::EcP521,
                &secret,
                &[],
                &[1; 64],
                &mut TestRng::new(b"ecdsa")
            )
            .is_ok()
        );
        for len in [65, 66, 67, 132] {
            assert_eq!(
                ecdsa_sign(
                    KeyKind::EcP521,
                    &secret,
                    &[],
                    &vec![1; len],
                    &mut TestRng::new(b"ecdsa")
                ),
                Err(ErrorCode::InvalidArgument)
            );
        }
    }

    /// Signs with a fresh cache, so the key is expanded for this signature.
    fn ml_dsa_sign(
        kind: KeyKind,
        seed: &[u8],
        mu: &[u8; 64],
        randomness: &[u8; 32],
    ) -> Result<Vec<u8>, ErrorCode> {
        MlDsaKeys::default().sign(1, kind, seed, mu, randomness)
    }

    /// A kept key signs as a fresh one does, is found only by its handle and
    /// seed together, and the oldest go when memory runs short.
    #[test]
    fn ml_dsa_keys_are_kept_within_bounds() {
        let mu = [0x33; 64];
        let mut keys = MlDsaKeys::default();
        let seed = [0x24u8; 32];
        let fresh = ml_dsa_sign(KeyKind::MlDsa65, &seed, &mu, &[5; 32]).unwrap();
        assert_eq!(
            keys.sign(7, KeyKind::MlDsa65, &seed, &mu, &[5; 32])
                .unwrap(),
            fresh
        );
        assert_eq!(
            keys.sign(7, KeyKind::MlDsa65, &seed, &mu, &[5; 32])
                .unwrap(),
            fresh
        );
        assert_eq!(keys.handles(), [7]);

        // The same handle with another seed is another key.
        let other = [0x25u8; 32];
        let expected = ml_dsa_sign(KeyKind::MlDsa65, &other, &mu, &[5; 32]).unwrap();
        assert_eq!(
            keys.sign(7, KeyKind::MlDsa65, &other, &mu, &[5; 32])
                .unwrap(),
            expected
        );
        assert_eq!(keys.handles(), [7, 7]);

        // Two ML-DSA-65 keys fit; a third pushes out the least recently used.
        keys.sign(8, KeyKind::MlDsa65, &seed, &mu, &[5; 32])
            .unwrap();
        assert_eq!(keys.handles(), [7, 8]);
        keys.sign(7, KeyKind::MlDsa65, &other, &mu, &[5; 32])
            .unwrap();
        assert_eq!(keys.handles(), [8, 7]);
        // An ML-DSA-87 key leaves no room for an ML-DSA-65 key, but does
        // for an ML-DSA-44 key.
        keys.sign(9, KeyKind::MlDsa87, &seed, &mu, &[5; 32])
            .unwrap();
        assert_eq!(keys.handles(), [9]);
        keys.sign(1, KeyKind::MlDsa44, &seed, &mu, &[5; 32])
            .unwrap();
        assert_eq!(keys.handles(), [9, 1]);
        keys.sign(2, KeyKind::MlDsa44, &other, &mu, &[5; 32])
            .unwrap();
        keys.sign(3, KeyKind::MlDsa44, &[0x26; 32], &mu, &[5; 32])
            .unwrap();
        assert_eq!(keys.handles(), [1, 2, 3]);
        keys.clear();
        assert!(keys.handles().is_empty());
        let sizes = [
            size_of::<ml_dsa::ExpandedSigningKey<MlDsa44>>(),
            size_of::<ml_dsa::ExpandedSigningKey<MlDsa65>>(),
            size_of::<ml_dsa::ExpandedSigningKey<MlDsa87>>(),
        ];
        // The expanded forms alone, in KiB.
        assert_eq!(sizes.map(|size| size / 1024), [24, 34, 46]);
    }

    fn sign_whole(
        kind: KeyKind,
        seed: &[u8],
        context: &[u8],
        parts: &[&[u8]],
        randomness: &[u8; 32],
    ) -> Result<Vec<u8>, ErrorCode> {
        let public = ml_dsa_public(kind, seed).ok_or(ErrorCode::KeyTypeMismatch)?;
        let mut message = MlDsaMessage::new(&public, context)?;
        for part in parts {
            message.update(part);
        }
        ml_dsa_sign(kind, seed, &message.finish(), randomness)
    }

    /// Our construction of the signed message must be the standard one. With
    /// all-zero randomness it has to equal the library's own deterministic
    /// signing, however the message is split, and the library's verifier has
    /// to accept it.
    #[test]
    fn ml_dsa_matches_the_standard_construction() {
        fn check<P: MlDsaParams>(kind: KeyKind, public_len: usize, signature_len: usize) {
            let seed = [0x24u8; 32];
            let public = ml_dsa_public(kind, &seed).unwrap();
            assert_eq!(public.len(), public_len);
            let key = ml_dsa::SigningKey::<P>::from_seed(&ml_dsa::Seed::from(seed));
            let expanded = key.expanded_key();
            assert_eq!(public, expanded.verifying_key().encode().to_vec());

            let expected = expanded
                .sign_deterministic(b"message", b"context")
                .unwrap()
                .encode()
                .to_vec();
            assert_eq!(expected.len(), signature_len);
            for parts in [
                &[&b"message"[..]][..],
                &[b"mes", b"", b"sage"],
                &[b"m", b"essage"],
            ] {
                let signature = sign_whole(kind, &seed, b"context", parts, &[0; 32]).unwrap();
                assert_eq!(signature, expected);
            }

            let hedged = sign_whole(kind, &seed, b"context", &[b"message"], &[9; 32]).unwrap();
            assert_ne!(hedged, expected);
            let encoded = ml_dsa::EncodedSignature::<P>::try_from(hedged.as_slice()).unwrap();
            let parsed = ml_dsa::Signature::<P>::decode(&encoded).unwrap();
            let verifying = expanded.verifying_key();
            assert!(verifying.verify_with_context(b"message", b"context", &parsed));
            assert!(!verifying.verify_with_context(b"message", b"other", &parsed));
            assert!(!verifying.verify_with_context(b"massage", b"context", &parsed));
        }
        check::<MlDsa44>(KeyKind::MlDsa44, 1312, 2420);
        check::<MlDsa65>(KeyKind::MlDsa65, 1952, 3309);
        check::<MlDsa87>(KeyKind::MlDsa87, 2592, 4627);
    }

    #[test]
    fn ml_dsa_checks_its_input() {
        let seed = [1u8; 32];
        assert_eq!(
            sign_whole(KeyKind::MlDsa44, &seed, &[0; 256], &[b"m"], &[0; 32]),
            Err(ErrorCode::InvalidArgument)
        );
        assert_eq!(
            ml_dsa_sign(KeyKind::EcP384, &seed, &[0; 64], &[0; 32]),
            Err(ErrorCode::KeyTypeMismatch)
        );
        assert!(ml_dsa_sign(KeyKind::MlDsa44, &[0; 31], &[0; 64], &[0; 32]).is_err());
        assert!(ml_dsa_public(KeyKind::MlDsa44, &[0; 31]).is_none());
        assert!(ml_dsa_public(KeyKind::Aes256, &seed).is_none());
    }

    /// What stands for a public-key engine in a test.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(super) enum Engine {
        /// None: RSA runs in software.
        Absent,
        /// One that works, in software.
        Working,
        /// One that answers with the right number plus one.
        Wrong,
        /// One that fails every time.
        Failing,
        /// One whose first point multiplication gives a point on the curve
        /// that is not the right one.
        Misplaced,
    }

    /// A deterministic generator, so that a failing test can be rerun, and an
    /// engine that counts its calls.
    pub(super) struct TestRng(shake::Shake256Reader, Engine, usize);

    impl TestRng {
        fn new(seed: &[u8]) -> Self {
            Self::with_engine(seed, Engine::Absent)
        }

        pub(super) fn with_engine(seed: &[u8], engine: Engine) -> Self {
            let mut hasher = Shake256::default();
            hasher.update(seed);
            Self(hasher.finalize_xof(), engine, 0)
        }
    }

    impl ModExp for TestRng {
        fn has_mod_exp(&self) -> bool {
            self.1 != Engine::Absent
        }

        fn mod_exp(
            &mut self,
            modulus: &[u8],
            base: &[u8],
            exponent: &[u8],
        ) -> Option<Zeroizing<Vec<u8>>> {
            use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
            self.2 += 1;
            if self.1 == Engine::Failing {
                return None;
            }
            let bits = modulus.len() as u32 * 8;
            assert!([1536, 2048, 3072, 4096].contains(&bits));
            assert_eq!(base.len(), modulus.len());
            let n = BoxedUint::from_be_slice(modulus, bits).unwrap();
            let base = BoxedUint::from_be_slice(base, bits).unwrap();
            assert!(base < n);
            let exponent = BoxedUint::from_be_slice_vartime(exponent);
            let params = BoxedMontyParams::new(crypto_bigint::Odd::new(n).unwrap());
            let mut result = BoxedMontyForm::new(base, &params).pow(&exponent).retrieve();
            if self.1 == Engine::Wrong {
                result = result.wrapping_add(BoxedUint::one());
            }
            Some(Zeroizing::new(result.to_be_bytes().into_vec()))
        }

        fn has_aes_ctr(&self) -> bool {
            self.1 != Engine::Absent
        }

        fn aes_ctr(
            &mut self,
            key: &[u8; 32],
            counter: &[u8; 16],
            data: &[u8],
        ) -> Option<Zeroizing<Vec<u8>>> {
            use aes_gcm::aes::Aes256;
            use aes_gcm::aes::cipher::{BlockCipherEncrypt, KeyInit};
            self.2 += 1;
            if self.1 == Engine::Failing {
                return None;
            }
            let cipher = Aes256::new_from_slice(key).unwrap();
            let mut counter = *counter;
            let mut out = Zeroizing::new(data.to_vec());
            for chunk in out.chunks_mut(16) {
                let mut block = aes_gcm::aes::Block::from(counter);
                cipher.encrypt_block(&mut block);
                for (byte, key) in chunk.iter_mut().zip(block.iter()) {
                    *byte ^= key;
                }
                let low = u32::from_be_bytes(counter[12..].try_into().unwrap()).wrapping_add(1);
                counter[12..].copy_from_slice(&low.to_be_bytes());
            }
            Some(out)
        }

        fn has_base_mul(&self, _kind: KeyKind) -> bool {
            self.1 != Engine::Absent
        }

        fn base_mul(&mut self, kind: KeyKind, k: &[u8]) -> Option<Vec<u8>> {
            self.2 += 1;
            // The scalar is at most one bit longer than the group order.
            let order_bits = if kind == KeyKind::EcP384 { 384 } else { 521 };
            assert!(k.len() <= (order_bits + 1usize).div_ceil(8));
            match self.1 {
                Engine::Failing => None,
                Engine::Misplaced if self.2 == 1 => {
                    // k + 1 times the base point: on the curve, but wrong.
                    let mut k = k.to_vec();
                    let mut carry = true;
                    for byte in k.iter_mut().rev() {
                        (*byte, carry) = byte.overflowing_add(carry as u8);
                    }
                    Some(Self::base_point_times(kind, &k))
                }
                Engine::Wrong => {
                    // A point off the curve.
                    let mut point = Self::base_point_times(kind, k);
                    *point.last_mut().unwrap() ^= 1;
                    Some(point)
                }
                _ => Some(Self::base_point_times(kind, k)),
            }
        }

        fn point_mul(&mut self, kind: KeyKind, point: &[u8], k: &[u8]) -> Option<Vec<u8>> {
            use elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
            self.2 += 1;
            if self.1 == Engine::Failing {
                return None;
            }
            let mut sec1 = vec![4];
            sec1.extend_from_slice(point);
            let product = match kind {
                KeyKind::EcP384 => {
                    use elliptic_curve::ff::PrimeField;
                    let point = p384::AffinePoint::from_sec1_bytes(&sec1).unwrap();
                    let k =
                        p384::Scalar::from_repr(p384::FieldBytes::try_from(k).unwrap()).unwrap();
                    let product: p384::AffinePoint =
                        (p384::ProjectivePoint::from(point) * k).into();
                    product.to_sec1_point(false).as_bytes().to_vec()
                }
                KeyKind::EcP521 => {
                    use elliptic_curve::ff::PrimeField;
                    let point = p521::AffinePoint::from_sec1_bytes(&sec1).unwrap();
                    let k =
                        p521::Scalar::from_repr(p521::FieldBytes::try_from(k).unwrap()).unwrap();
                    let product: p521::AffinePoint =
                        (p521::ProjectivePoint::from(point) * k).into();
                    product.to_sec1_point(false).as_bytes().to_vec()
                }
                _ => unreachable!(),
            };
            Some(product[1..].to_vec())
        }

        fn curve_fault(&mut self, _kind: KeyKind) {
            self.1 = Engine::Absent;
        }
    }

    impl TestRng {
        /// k, reduced modulo the group order, times the base point.
        fn base_point_times(kind: KeyKind, k: &[u8]) -> Vec<u8> {
            use elliptic_curve::sec1::ToSec1Point;
            let reduce = |order: &[u8]| {
                let width = (k.len().max(order.len()) * 8) as u32;
                let k = BoxedUint::from_be_slice(k, width).unwrap();
                let n =
                    crypto_bigint::NonZero::new(BoxedUint::from_be_slice(order, width).unwrap())
                        .unwrap();
                let r = k.rem(&n).to_be_bytes();
                r[r.len() - order.len()..].to_vec()
            };
            let point = match kind {
                KeyKind::EcP384 => {
                    use elliptic_curve::Curve;
                    let order = p384::NistP384::ORDER.to_be_bytes();
                    let k = reduce(order.as_ref());
                    let secret = p384::SecretKey::from_slice(&k).unwrap();
                    secret.public_key().to_sec1_point(false).as_bytes().to_vec()
                }
                KeyKind::EcP521 => {
                    use elliptic_curve::Curve;
                    let order = p521::NistP521::ORDER.to_be_bytes();
                    let k = reduce(&order.as_ref()[order.as_ref().len() - 66..]);
                    let secret = p521::SecretKey::from_slice(&k).unwrap();
                    secret.public_key().to_sec1_point(false).as_bytes().to_vec()
                }
                _ => unreachable!(),
            };
            point[1..].to_vec()
        }
    }

    impl TryRng for TestRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut bytes = [0; 4];
            self.0.read(&mut bytes);
            Ok(u32::from_le_bytes(bytes))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut bytes = [0; 8];
            self.0.read(&mut bytes);
            Ok(u64::from_le_bytes(bytes))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.0.read(dst);
            Ok(())
        }
    }

    impl TryCryptoRng for TestRng {}

    fn rsa_public_key(kind: KeyKind, secret: &[u8]) -> rsa::PublicKey {
        let modulus = rsa_public(kind, secret).unwrap();
        let bits = kind.rsa_bits().unwrap() as u32;
        let n = BoxedUint::from_be_slice(&modulus, bits).unwrap();
        rsa::PublicKey::new(n, BoxedUint::from(RSA_PUBLIC_EXPONENT)).unwrap()
    }

    /// DER `DigestInfo` prefix for SHA-256 (RFC 8017, section 9.2).
    const SHA256_DIGEST_INFO: &str = "3031300d060960864801650304020105000420";

    #[test]
    fn rsa_keys_sign_and_decrypt() {
        use sha2::{Digest, Sha256};
        for kind in [KeyKind::Rsa3072, KeyKind::Rsa4096] {
            let bits = kind.rsa_bits().unwrap();
            let mut rng = TestRng::new(&[bits as u8]);
            let secret = rsa_generate(kind, &mut rng).unwrap();
            assert_eq!(secret.len(), bits / 8);
            let public = rsa_public_key(kind, &secret);
            assert_eq!(public.size(), bits / 8);
            assert_eq!(rsa_public(kind, &secret).unwrap().len(), bits / 8);

            // With no engine, with one, with one that answers wrongly and
            // with one that fails: the last two fall back to software.
            for engine in [
                Engine::Absent,
                Engine::Working,
                Engine::Wrong,
                Engine::Failing,
            ] {
                rng.1 = engine;
                rng.2 = 0;
                let mut blinding = Blinding::default();
                let digest = Sha256::digest(b"baohsm");
                let mut info = hex(SHA256_DIGEST_INFO);
                info.extend_from_slice(&digest);
                let signature =
                    rsa_pkcs1_sign(kind, &secret, &info, &mut rng, &mut blinding).unwrap();
                assert_eq!(signature.len(), bits / 8);
                assert!(
                    public
                        .verify(Pkcs1v15Sign::new_unprefixed(), &info, &signature)
                        .is_ok()
                );
                let mut other = info.clone();
                other[25] ^= 1;
                assert!(
                    public
                        .verify(Pkcs1v15Sign::new_unprefixed(), &other, &signature)
                        .is_err()
                );

                for salt_len in [0, 32, bits / 8 - 32 - 2] {
                    let signature = rsa_pss_sign(
                        kind,
                        &secret,
                        HashAlg::Sha256,
                        salt_len,
                        &digest,
                        &mut rng,
                        &mut blinding,
                    )
                    .unwrap();
                    assert_eq!(signature.len(), bits / 8);
                    let scheme = Pss::<sha2::Sha256>::new_with_salt(salt_len);
                    assert!(public.verify(scheme, &digest, &signature).is_ok());
                }

                for (hash, label) in [(HashAlg::Sha256, &b""[..]), (HashAlg::Sha1, b"label")] {
                    let ciphertext = with_hash!(hash, D => public.encrypt(
                        &mut rng,
                        Oaep::<D>::new_with_label(label.to_vec()),
                        b"a data encryption key"
                    ))
                    .unwrap();
                    assert_eq!(
                        rsa_oaep_decrypt(
                            kind,
                            &secret,
                            hash,
                            label,
                            &ciphertext,
                            &mut rng,
                            &mut blinding
                        )
                        .unwrap(),
                        b"a data encryption key"
                    );
                    let failed = Err(ErrorCode::DecryptFailed);
                    let mut altered = ciphertext.clone();
                    altered[40] ^= 1;
                    assert_eq!(
                        rsa_oaep_decrypt(
                            kind,
                            &secret,
                            hash,
                            label,
                            &altered,
                            &mut rng,
                            &mut blinding
                        ),
                        failed
                    );
                    assert_eq!(
                        rsa_oaep_decrypt(
                            kind,
                            &secret,
                            hash,
                            b"other",
                            &ciphertext,
                            &mut rng,
                            &mut blinding
                        ),
                        failed
                    );
                }
                match engine {
                    Engine::Absent => assert_eq!(rng.2, 0),
                    // Ten private operations. Each is two exponentiations
                    // and the first a third, for its blinding pair.
                    Engine::Working => assert_eq!(rng.2, 21),
                    // A wrong answer is found by the third exponentiation
                    // and the pair is not kept.
                    Engine::Wrong => assert_eq!(rng.2, 30),
                    Engine::Failing => assert_eq!(rng.2, 10),
                    Engine::Misplaced => unreachable!(),
                }
            }
        }
    }

    #[test]
    fn rsa_keys_are_made_with_or_without_an_engine() {
        let kind = KeyKind::Rsa3072;
        for engine in [Engine::Working, Engine::Wrong, Engine::Failing] {
            let mut rng = TestRng::new(b"generate");
            rng.1 = engine;
            let secret = rsa_generate(kind, &mut rng).unwrap();
            match engine {
                // A working engine sees every candidate the sieve passes.
                Engine::Working => assert!(rng.2 > 2),
                // A wrong one turns candidates down until it is given up on.
                Engine::Wrong => assert_eq!(rng.2, 2001),
                // A failing one is given up on at once.
                _ => assert_eq!(rng.2, 1),
            }
            // Whatever made them, the primes are prime and make a key.
            let (p, q) = rsa_primes(kind, &secret).unwrap();
            assert!(crypto_primes::is_prime(crypto_primes::Flavor::Any, &p));
            assert!(crypto_primes::is_prime(crypto_primes::Flavor::Any, &q));
            assert_ne!(p, q);
            let public = rsa_public_key(kind, &secret);
            rng.1 = Engine::Absent;
            let mut blinding = Blinding::default();
            let signature =
                rsa_pkcs1_sign(kind, &secret, b"data", &mut rng, &mut blinding).unwrap();
            let scheme = Pkcs1v15Sign::new_unprefixed();
            assert!(public.verify(scheme, b"data", &signature).is_ok());
        }
    }

    #[test]
    fn a_blinding_pair_serves_32_operations() {
        let kind = KeyKind::Rsa3072;
        let mut rng = TestRng::new(b"blinding");
        let secret = rsa_generate(kind, &mut rng).unwrap();
        let public = rsa_public_key(kind, &secret);
        rng.1 = Engine::Working;
        let mut blinding = Blinding::default();
        let sign = |rng: &mut TestRng, blinding: &mut Blinding| {
            let before = rng.2;
            let signature = rsa_pkcs1_sign(kind, &secret, b"data", rng, blinding).unwrap();
            let scheme = Pkcs1v15Sign::new_unprefixed();
            assert!(public.verify(scheme, b"data", &signature).is_ok());
            rng.2 - before
        };
        // Making a pair is one more exponentiation.
        assert_eq!(sign(&mut rng, &mut blinding), 3);
        for _ in 1..32 {
            assert_eq!(sign(&mut rng, &mut blinding), 2);
        }
        assert_eq!(sign(&mut rng, &mut blinding), 3);
        assert_eq!(sign(&mut rng, &mut blinding), 2);
        blinding.clear();
        assert_eq!(sign(&mut rng, &mut blinding), 3);
    }

    #[test]
    fn rsa_checks_its_input() {
        let kind = KeyKind::Rsa3072;
        let mut rng = TestRng::new(b"input");
        let mut blinding = Blinding::default();
        let secret = rsa_generate(kind, &mut rng).unwrap();
        let invalid = Err(ErrorCode::InvalidArgument);
        // PKCS#1 v1.5 needs 11 bytes of padding.
        assert!(rsa_pkcs1_sign(kind, &secret, &[1; 373], &mut rng, &mut blinding).is_ok());
        assert_eq!(
            rsa_pkcs1_sign(kind, &secret, &[1; 374], &mut rng, &mut blinding),
            invalid
        );
        // A PSS digest must be as long as its hash, SHA-1 is refused, and the
        // salt must fit.
        let pss = |hash, salt_len, digest: &[u8], rng: &mut TestRng| {
            rsa_pss_sign(
                kind,
                &secret,
                hash,
                salt_len,
                digest,
                rng,
                &mut Blinding::default(),
            )
        };
        assert_eq!(pss(HashAlg::Sha256, 32, &[0; 48], &mut rng), invalid);
        assert_eq!(pss(HashAlg::Sha1, 20, &[0; 20], &mut rng), invalid);
        assert!(pss(HashAlg::Sha512, 384 - 64 - 2, &[0; 64], &mut rng).is_ok());
        assert_eq!(
            pss(HashAlg::Sha512, 384 - 64 - 1, &[0; 64], &mut rng),
            invalid
        );
        // OAEP ciphertext is exactly as long as the modulus.
        assert_eq!(
            rsa_oaep_decrypt(
                kind,
                &secret,
                HashAlg::Sha256,
                b"",
                &[1; 383],
                &mut rng,
                &mut blinding
            ),
            invalid
        );
        assert_eq!(
            rsa_oaep_decrypt(
                kind,
                &secret,
                HashAlg::Sha256,
                &vec![0; MAX_OAEP_LABEL_LEN + 1],
                &[1; 384],
                &mut rng,
                &mut blinding,
            ),
            invalid
        );
        // A secret of the wrong size, or of a 4096-bit key, is not a 3072-bit
        // key.
        assert!(rsa_public(kind, &secret[1..]).is_none());
        assert!(rsa_public(KeyKind::Rsa4096, &secret).is_none());
        assert!(rsa_public(kind, &[0; 384]).is_none());
        assert_eq!(
            rsa_pkcs1_sign(KeyKind::EcP384, &secret, &[1; 32], &mut rng, &mut blinding),
            Err(ErrorCode::KeyTypeMismatch)
        );
    }

    /// RFC 8032 section 7.1, test 1: the empty message.
    #[test]
    fn ed25519_matches_rfc_8032() {
        let secret = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        assert_eq!(
            ed25519_public(&secret).unwrap(),
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        assert_eq!(
            ed25519_sign(&secret, b"").unwrap(),
            hex(concat!(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            ))
        );
        assert!(ed25519_public(&secret[1..]).is_none());
        assert_eq!(
            ed25519_sign(&secret, &vec![0; MAX_CRYPT_LEN + 1]),
            Err(ErrorCode::InvalidArgument)
        );
    }

    /// The board's engine check, against the software model of the engine
    /// interface: a faithful engine agrees everywhere, and one that fails
    /// or answers wrongly is caught in each place it is used.
    mod timing {
        use super::{Engine, TestRng};
        use crate::timing::{Clock, Rounds, run};
        use alloc::vec::Vec;

        /// A clock that moves one tick per reading, so that every run takes
        /// the same time and no class can differ.
        struct Ticks(u64);

        impl Clock for Ticks {
            fn now(&mut self) -> u64 {
                self.0 += 1;
                self.0
            }
        }

        #[test]
        fn every_measurement_runs_on_a_faithful_engine() {
            let mut rng = TestRng::new(b"timing");
            rng.1 = Engine::Working;
            let mut lines = 0;
            let found = run(
                &mut rng,
                &mut Ticks(0),
                Rounds {
                    pin: 8,
                    aes: 8,
                    ecdsa: 4,
                    nonce: 8,
                    rsa: 4,
                },
                &mut |_| lines += 1,
            );
            let names: Vec<_> = found.iter().map(|m| m.name.as_str()).collect();
            // Three PIN checks, then AES-GCM and two curves on each path, five
            // nonce tests for each curve on the engine, then RSA.
            assert_eq!(found.len(), 20, "{names:?}");
            assert_eq!(lines, 20);
            assert!(names[19].starts_with("RSA-3072"), "{names:?}");
            for m in &found {
                assert_eq!(
                    m.counts[0] + m.counts[1],
                    match &m.name {
                        n if n.starts_with("PIN")
                            || n.starts_with("AES")
                            || n.contains("nonce") =>
                            8,
                        _ => 4,
                    }
                );
                assert!(!m.leaks(), "{m:?}");
            }
        }

        #[test]
        fn without_engines_only_software_is_measured() {
            let mut rng = TestRng::new(b"timing");
            let found = run(
                &mut rng,
                &mut Ticks(0),
                Rounds {
                    pin: 4,
                    aes: 4,
                    ecdsa: 2,
                    nonce: 2,
                    rsa: 2,
                },
                &mut |_| {},
            );
            let names: Vec<_> = found.iter().map(|m| m.name.as_str()).collect();
            assert_eq!(found.len(), 6, "{names:?}");
            assert!(
                names.iter().all(|n| !n.contains("on the engine")),
                "{names:?}"
            );
        }
    }

    mod engine_check {
        use super::{Engine, TestRng};
        use crate::engine_check::{Report, Rounds, run_with_seed};

        const ROUNDS: Rounds = Rounds {
            mod_exp: 3,
            rsa: 1,
            curves: 3,
            aes: 1,
        };

        fn check(engine: Engine) -> Report {
            let mut rng = TestRng::new(b"engine check");
            rng.1 = engine;
            run_with_seed(&mut rng, [7; 32], ROUNDS, &mut |_| {})
        }

        fn disagreed(report: &Report, what: &str) -> bool {
            report
                .disagreements
                .iter()
                .any(|line| line.starts_with(what))
        }

        #[test]
        fn a_faithful_engine_agrees_with_software() {
            let report = check(Engine::Working);
            assert!(report.passed(), "{:?}", report.disagreements);
            assert!(report.skipped.is_empty());
            // 6 exponentiations, 6 RSA, 18 curve, and two passes of 92
            // lengths, GCM's with the empty message too.
            assert_eq!(report.compared, 6 + 6 + 18 + 91 + 92);
            assert!(report.limits.is_empty());
        }

        #[test]
        fn without_engines_nothing_is_compared() {
            let report = check(Engine::Absent);
            assert_eq!(report.compared, 0);
            assert_eq!(report.skipped.len(), 4);
        }

        #[test]
        fn an_engine_that_fails_is_caught_everywhere() {
            let report = check(Engine::Failing);
            for what in [
                "modular exponentiation, 3072",
                "modular exponentiation, 4096",
                "RSA PKCS#1 v1.5, 3072",
                "RSA-PSS, 4096",
                "RSA OAEP, 4096",
                "P-384 base point",
                "P-521 point",
                "P-521 ECDSA",
                "AES counter mode",
                "AES-GCM, 1 bytes",
            ] {
                assert!(
                    disagreed(&report, what),
                    "{what}: {:?}",
                    report.disagreements
                );
            }
            // The empty GCM message never reaches the engine.
            assert!(!disagreed(&report, "AES-GCM, 0 bytes"));
        }

        #[test]
        fn an_engine_that_answers_wrongly_is_caught() {
            let report = check(Engine::Wrong);
            for what in [
                "modular exponentiation, 3072",
                "RSA PKCS#1 v1.5, 4096",
                "RSA-PSS, 3072",
                "RSA OAEP, 3072",
                "P-384 base point",
                "P-521 ECDSA",
            ] {
                assert!(
                    disagreed(&report, what),
                    "{what}: {:?}",
                    report.disagreements
                );
            }
        }

        #[test]
        fn the_seed_decides_the_inputs() {
            let mut rng = TestRng::new(b"seed");
            rng.1 = Engine::Working;
            let mut lines = alloc::vec::Vec::new();
            let report = crate::engine_check::run(&mut rng, ROUNDS, &mut |line| {
                lines.push(alloc::format!("{line}"))
            });
            assert!(report.passed());
            let seed: alloc::string::String = report
                .seed
                .iter()
                .map(|byte| alloc::format!("{byte:02x}"))
                .collect();
            assert_eq!(lines[0], alloc::format!("seed {seed}"));
            // The same seed gives the same inputs, so the same answers.
            let again = run_with_seed(&mut rng, report.seed, ROUNDS, &mut |_| {});
            assert_eq!(again.compared, report.compared);
        }
    }
}
