//! The cryptographic operations, on raw key bytes.

use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};

use baohsm_proto::message::{
    ErrorCode, GCM_NONCE_LEN, GCM_TAG_LEN, KeyKind, MAX_AAD_LEN, MAX_CRYPT_LEN,
    MAX_ML_DSA_CONTEXT_LEN,
};

fn cipher(key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<Aes256Gcm, ErrorCode> {
    if nonce.len() != GCM_NONCE_LEN || aad.len() > MAX_AAD_LEN {
        return Err(ErrorCode::InvalidArgument);
    }
    Aes256Gcm::new_from_slice(key).map_err(|_| ErrorCode::Device)
}

/// Returns the ciphertext followed by the tag.
pub fn aes_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    if plaintext.len() > MAX_CRYPT_LEN {
        return Err(ErrorCode::InvalidArgument);
    }
    let cipher = cipher(key, nonce, aad)?;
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
/// tag verifies.
pub fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    if ciphertext.len() < GCM_TAG_LEN || ciphertext.len() > MAX_CRYPT_LEN + GCM_TAG_LEN {
        return Err(ErrorCode::InvalidArgument);
    }
    let cipher = cipher(key, nonce, aad)?;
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
pub fn ecdsa_sign(kind: KeyKind, key: &[u8], digest: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    if !(MIN_DIGEST_LEN..=MAX_DIGEST_LEN).contains(&digest.len()) {
        return Err(ErrorCode::InvalidArgument);
    }
    match kind {
        KeyKind::Aes256 | KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 => {
            Err(ErrorCode::KeyTypeMismatch)
        }
        KeyKind::EcP256 => {
            use p256::ecdsa::signature::hazmat::PrehashSigner;
            let key = p256::ecdsa::SigningKey::from_slice(key).map_err(|_| ErrorCode::Device)?;
            let signature: p256::ecdsa::Signature = key
                .sign_prehash(digest)
                .map_err(|_| ErrorCode::InvalidArgument)?;
            Ok(signature.to_bytes().to_vec())
        }
        KeyKind::EcP384 => {
            use p384::ecdsa::signature::hazmat::PrehashSigner;
            let key = p384::ecdsa::SigningKey::from_slice(key).map_err(|_| ErrorCode::Device)?;
            let signature: p384::ecdsa::Signature = key
                .sign_prehash(digest)
                .map_err(|_| ErrorCode::InvalidArgument)?;
            Ok(signature.to_bytes().to_vec())
        }
    }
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

fn ml_dsa_sign_for<P: MlDsaParams>(
    seed: &ml_dsa::Seed,
    context: &[u8],
    message: &[u8],
    randomness: &ml_dsa::B32,
) -> Vec<u8> {
    // FIPS 204 algorithm 2: the message that is signed is a zero byte (the
    // pure, not pre-hashed, form), the context's length, the context, then
    // the message itself.
    let prefix = [0u8, context.len() as u8];
    ml_dsa::SigningKey::<P>::from_seed(seed)
        .expanded_key()
        .sign_internal(&[&prefix, context, message], randomness)
        .encode()
        .to_vec()
}

/// Signs a message with ML-DSA in its pure form. `randomness` must be fresh
/// for every signature.
pub fn ml_dsa_sign(
    kind: KeyKind,
    seed: &[u8],
    context: &[u8],
    message: &[u8],
    randomness: &[u8; 32],
) -> Result<Vec<u8>, ErrorCode> {
    if context.len() > MAX_ML_DSA_CONTEXT_LEN || message.len() > MAX_CRYPT_LEN {
        return Err(ErrorCode::InvalidArgument);
    }
    let seed = ml_dsa::Seed::try_from(seed).map_err(|_| ErrorCode::Device)?;
    let randomness = ml_dsa::B32::from(*randomness);
    match kind {
        KeyKind::MlDsa44 => Ok(ml_dsa_sign_for::<MlDsa44>(
            &seed,
            context,
            message,
            &randomness,
        )),
        KeyKind::MlDsa65 => Ok(ml_dsa_sign_for::<MlDsa65>(
            &seed,
            context,
            message,
            &randomness,
        )),
        KeyKind::MlDsa87 => Ok(ml_dsa_sign_for::<MlDsa87>(
            &seed,
            context,
            message,
            &randomness,
        )),
        _ => Err(ErrorCode::KeyTypeMismatch),
    }
}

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
            aes_gcm_encrypt(&key, &nonce, &[], &[]).unwrap(),
            hex("530f8afbc74536b9a963b4f1c4cb738b")
        );
        let sealed = aes_gcm_encrypt(&key, &nonce, &[], &[0; 16]).unwrap();
        assert_eq!(
            sealed,
            hex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
        );
        assert_eq!(
            aes_gcm_decrypt(&key, &nonce, &[], &sealed).unwrap(),
            [0; 16]
        );
    }

    #[test]
    fn rejects_anything_altered() {
        let (key, nonce) = ([7u8; 32], [1u8; 12]);
        let sealed = aes_gcm_encrypt(&key, &nonce, b"header", b"secret").unwrap();
        assert_eq!(sealed.len(), 6 + GCM_TAG_LEN);
        assert_eq!(
            aes_gcm_decrypt(&key, &nonce, b"header", &sealed).unwrap(),
            b"secret"
        );

        let failed = Err(ErrorCode::DecryptFailed);
        let mut altered = sealed.clone();
        altered[0] ^= 1;
        assert_eq!(aes_gcm_decrypt(&key, &nonce, b"header", &altered), failed);
        let mut altered = sealed.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert_eq!(aes_gcm_decrypt(&key, &nonce, b"header", &altered), failed);
        assert_eq!(aes_gcm_decrypt(&key, &nonce, b"other", &sealed), failed);
        assert_eq!(aes_gcm_decrypt(&key, &[2; 12], b"header", &sealed), failed);
        assert_eq!(
            aes_gcm_decrypt(&[8; 32], &nonce, b"header", &sealed),
            failed
        );
    }

    #[test]
    fn enforces_the_limits() {
        let key = [0u8; 32];
        let invalid = Err(ErrorCode::InvalidArgument);
        assert_eq!(aes_gcm_encrypt(&key, &[0; 11], &[], b"x"), invalid);
        assert_eq!(aes_gcm_encrypt(&key, &[0; 16], &[], b"x"), invalid);
        assert_eq!(
            aes_gcm_encrypt(&key, &[0; 12], &vec![0; MAX_AAD_LEN + 1], b"x"),
            invalid
        );
        assert_eq!(
            aes_gcm_encrypt(&key, &[0; 12], &[], &vec![0; MAX_CRYPT_LEN + 1]),
            invalid
        );
        assert!(aes_gcm_encrypt(&key, &[0; 12], &[], &vec![0; MAX_CRYPT_LEN]).is_ok());
        assert_eq!(aes_gcm_decrypt(&key, &[0; 12], &[], &[0; 15]), invalid);
    }

    /// Checks a signature with the public key, as a relying party would.
    fn verifies(kind: KeyKind, public: &[u8], digest: &[u8], signature: &[u8]) -> bool {
        match kind {
            KeyKind::EcP256 => {
                use p256::ecdsa::signature::hazmat::PrehashVerifier;
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public).unwrap();
                let Ok(signature) = p256::ecdsa::Signature::from_slice(signature) else {
                    return false;
                };
                key.verify_prehash(digest, &signature).is_ok()
            }
            KeyKind::EcP384 => {
                use p384::ecdsa::signature::hazmat::PrehashVerifier;
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public).unwrap();
                let Ok(signature) = p384::ecdsa::Signature::from_slice(signature) else {
                    return false;
                };
                key.verify_prehash(digest, &signature).is_ok()
            }
            _ => false,
        }
    }

    #[test]
    fn signatures_verify_under_the_public_key() {
        for (kind, len) in [(KeyKind::EcP256, 32), (KeyKind::EcP384, 48)] {
            let secret = vec![0x42; len];
            let public = crate::objects::public_part(kind, &secret).unwrap();
            let digest = vec![0x17; len];
            let signature = ecdsa_sign(kind, &secret, &digest).unwrap();
            assert_eq!(signature.len(), 2 * len);
            assert!(verifies(kind, &public, &digest, &signature));
            // Deterministic: the same input signs the same way.
            assert_eq!(ecdsa_sign(kind, &secret, &digest).unwrap(), signature);

            let mut other_digest = digest.clone();
            other_digest[0] ^= 1;
            assert!(!verifies(kind, &public, &other_digest, &signature));
            let mut altered = signature.clone();
            altered[5] ^= 1;
            assert!(!verifies(kind, &public, &digest, &altered));
            let other = crate::objects::public_part(kind, &vec![0x43; len]).unwrap();
            assert!(!verifies(kind, &other, &digest, &signature));
        }
    }

    /// RFC 6979 appendix A.2.5: P-256, SHA-256, message "sample".
    #[test]
    fn matches_the_rfc_6979_vector() {
        use sha2::{Digest, Sha256};
        let key = hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let digest = Sha256::digest(b"sample");
        assert_eq!(
            ecdsa_sign(KeyKind::EcP256, &key, &digest).unwrap(),
            hex(concat!(
                "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
                "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
            ))
        );
    }

    #[test]
    fn signing_checks_its_input() {
        let secret = [0x42; 32];
        let invalid = Err(ErrorCode::InvalidArgument);
        assert_eq!(ecdsa_sign(KeyKind::EcP256, &secret, &[0; 19]), invalid);
        assert_eq!(ecdsa_sign(KeyKind::EcP256, &secret, &[0; 65]), invalid);
        assert_eq!(
            ecdsa_sign(KeyKind::Aes256, &secret, &[0; 32]),
            Err(ErrorCode::KeyTypeMismatch)
        );
        // A longer digest than the curve is allowed, as PKCS#11 requires.
        assert!(ecdsa_sign(KeyKind::EcP256, &secret, &[1; 48]).is_ok());
    }

    /// Our construction of the signed message must be the standard one. With
    /// all-zero randomness it has to equal the library's own deterministic
    /// signing, and the library's verifier has to accept it.
    #[test]
    fn ml_dsa_matches_the_standard_construction() {
        fn check<P: MlDsaParams>(kind: KeyKind, public_len: usize, signature_len: usize) {
            let seed = [0x24u8; 32];
            let public = ml_dsa_public(kind, &seed).unwrap();
            assert_eq!(public.len(), public_len);
            let key = ml_dsa::SigningKey::<P>::from_seed(&ml_dsa::Seed::from(seed));
            let expanded = key.expanded_key();
            assert_eq!(public, expanded.verifying_key().encode().to_vec());

            let signature = ml_dsa_sign(kind, &seed, b"context", b"message", &[0; 32]).unwrap();
            assert_eq!(signature.len(), signature_len);
            let expected = expanded.sign_deterministic(b"message", b"context").unwrap();
            assert_eq!(signature, expected.encode().to_vec());

            let hedged = ml_dsa_sign(kind, &seed, b"context", b"message", &[9; 32]).unwrap();
            assert_ne!(hedged, signature);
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
        let invalid = Err(ErrorCode::InvalidArgument);
        assert_eq!(
            ml_dsa_sign(KeyKind::MlDsa44, &seed, &[0; 256], b"m", &[0; 32]),
            invalid
        );
        let long = vec![0; MAX_CRYPT_LEN + 1];
        assert_eq!(
            ml_dsa_sign(KeyKind::MlDsa44, &seed, &[], &long, &[0; 32]),
            invalid
        );
        assert_eq!(
            ml_dsa_sign(KeyKind::EcP256, &seed, &[], b"m", &[0; 32]),
            Err(ErrorCode::KeyTypeMismatch)
        );
        assert!(ml_dsa_public(KeyKind::MlDsa44, &[0; 31]).is_none());
        assert!(ml_dsa_public(KeyKind::Aes256, &seed).is_none());
    }
}
