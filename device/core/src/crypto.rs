//! The cryptographic operations, on raw key bytes.

use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use baohsm_proto::message::{ErrorCode, GCM_NONCE_LEN, GCM_TAG_LEN, MAX_AAD_LEN, MAX_CRYPT_LEN};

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
}
