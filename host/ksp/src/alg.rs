//! The algorithms the provider offers, what CNG calls them, and how a
//! CNG request becomes one for the device.

use std::ffi::c_void;
use std::ptr;

use baohsm_proto::message::{
    HashAlg, KeyFamily, KeyKind, MAX_OAEP_LABEL_LEN, ObjectInfo, RSA_PUBLIC_EXPONENT, Request,
    Usage,
};
use windows_sys::Win32::Foundation::{
    NTE_BAD_FLAGS, NTE_BAD_KEY_STATE, NTE_BAD_TYPE, NTE_INTERNAL_ERROR, NTE_INVALID_PARAMETER,
    NTE_NOT_SUPPORTED,
};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::core::PCWSTR;

use crate::ffi::{self, Result};

pub const RSA: &str = "RSA";
pub const ECDSA: &str = "ECDSA";
pub const ECDSA_P384: &str = "ECDSA_P384";
pub const ECDSA_P521: &str = "ECDSA_P521";
pub const NIST_P384: &str = "nistP384";
pub const NIST_P521: &str = "nistP521";

/// The RSA key sizes the device makes, in bits.
const RSA_BITS: [u32; 2] = [3072, 4096];
/// The size of a new RSA key when the program does not say.
const DEFAULT_RSA_BITS: u32 = 3072;

/// What CNG calls the algorithm of a key of this kind. `None` for a kind
/// the provider does not offer.
pub fn algorithm(kind: KeyKind) -> Option<&'static str> {
    match kind {
        KeyKind::Rsa3072 | KeyKind::Rsa4096 => Some(RSA),
        KeyKind::EcP384 => Some(ECDSA_P384),
        KeyKind::EcP521 => Some(ECDSA_P521),
        _ => None,
    }
}

/// The algorithm group, which CNG reports beside the algorithm.
fn group(family: KeyFamily) -> &'static str {
    match family {
        KeyFamily::Rsa => RSA,
        _ => ECDSA,
    }
}

/// The key's size in bits, as CNG counts it: the modulus for RSA, the
/// curve's field for ECDSA.
fn bits(kind: KeyKind) -> u32 {
    match kind {
        KeyKind::Rsa3072 => 3072,
        KeyKind::Rsa4096 => 4096,
        KeyKind::EcP384 => 384,
        _ => 521,
    }
}

/// Bytes in one coordinate of a point on the key's curve.
fn field_len(kind: KeyKind) -> usize {
    if kind == KeyKind::EcP384 { 48 } else { 66 }
}

/// Length of the signatures a key makes, in bytes. ECDSA's is `r` then
/// `s`, each as wide as the field, which is also CNG's form.
pub fn signature_len(info: &ObjectInfo) -> usize {
    match info.kind.family() {
        KeyFamily::Rsa => info.public.len(),
        _ => 2 * field_len(info.kind),
    }
}

/// The algorithms the provider offers, as `EnumAlgorithms` reports them.
pub fn algorithms(operations: u32) -> Vec<ffi::Algorithm> {
    let all = [
        ffi::Algorithm {
            name: RSA,
            class: NCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE,
            operations: NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION | NCRYPT_SIGNATURE_OPERATION,
        },
        ffi::Algorithm {
            name: ECDSA_P384,
            class: NCRYPT_SIGNATURE_INTERFACE,
            operations: NCRYPT_SIGNATURE_OPERATION,
        },
        ffi::Algorithm {
            name: ECDSA_P521,
            class: NCRYPT_SIGNATURE_INTERFACE,
            operations: NCRYPT_SIGNATURE_OPERATION,
        },
    ];
    all.into_iter()
        .filter(|alg| operations == 0 || alg.operations & operations != 0)
        .collect()
}

/// A key being made: what the program has said about it so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spec {
    Rsa {
        bits: u32,
    },
    /// `ECDSA` names no curve; the curve property must then say which.
    Ec {
        curve: Option<KeyKind>,
    },
}

impl Spec {
    /// The spec an algorithm name starts. Other algorithms are refused.
    pub fn new(algorithm: &str) -> Result<Self> {
        match algorithm {
            RSA => Ok(Self::Rsa {
                bits: DEFAULT_RSA_BITS,
            }),
            ECDSA_P384 => Ok(Self::Ec {
                curve: Some(KeyKind::EcP384),
            }),
            ECDSA_P521 => Ok(Self::Ec {
                curve: Some(KeyKind::EcP521),
            }),
            ECDSA => Ok(Self::Ec { curve: None }),
            _ => Err(NTE_NOT_SUPPORTED),
        }
    }

    /// The kind of key to ask the device for.
    pub fn kind(self) -> Result<KeyKind> {
        match self {
            Self::Rsa { bits: 4096 } => Ok(KeyKind::Rsa4096),
            Self::Rsa { .. } => Ok(KeyKind::Rsa3072),
            Self::Ec { curve: Some(kind) } => Ok(kind),
            Self::Ec { curve: None } => Err(NTE_BAD_KEY_STATE),
        }
    }

    pub fn algorithm(self) -> &'static str {
        match self {
            Self::Rsa { .. } => RSA,
            Self::Ec { curve: None } => ECDSA,
            Self::Ec { curve: Some(kind) } => algorithm(kind).unwrap_or(ECDSA),
        }
    }

    fn family(self) -> KeyFamily {
        match self {
            Self::Rsa { .. } => KeyFamily::Rsa,
            Self::Ec { .. } => KeyFamily::Ec,
        }
    }

    /// Sets the size. For ECDSA a size names a curve.
    pub fn set_bits(&mut self, wanted: u32) -> Result<()> {
        match self {
            Self::Rsa { bits } if RSA_BITS.contains(&wanted) => *bits = wanted,
            Self::Ec { curve } => {
                let kind = match wanted {
                    384 => KeyKind::EcP384,
                    521 => KeyKind::EcP521,
                    _ => return Err(NTE_NOT_SUPPORTED),
                };
                choose_curve(curve, kind)?;
            }
            Self::Rsa { .. } => return Err(NTE_NOT_SUPPORTED),
        }
        Ok(())
    }

    /// Sets the curve, by CNG's name for it.
    pub fn set_curve(&mut self, name: &str) -> Result<()> {
        let Self::Ec { curve } = self else {
            return Err(NTE_NOT_SUPPORTED);
        };
        let kind = match name {
            NIST_P384 => KeyKind::EcP384,
            NIST_P521 => KeyKind::EcP521,
            _ => return Err(NTE_NOT_SUPPORTED),
        };
        choose_curve(curve, kind)
    }
}

/// A curve chosen once may be named again, but not changed.
fn choose_curve(curve: &mut Option<KeyKind>, kind: KeyKind) -> Result<()> {
    match curve {
        Some(chosen) if *chosen != kind => Err(NTE_INVALID_PARAMETER),
        _ => {
            *curve = Some(kind);
            Ok(())
        }
    }
}

/// CNG's usage flags for a key's usage.
fn usage_flags(usage: &Usage) -> u32 {
    let mut flags = 0;
    if usage.decrypt {
        flags |= NCRYPT_ALLOW_DECRYPT_FLAG;
    }
    if usage.sign {
        flags |= NCRYPT_ALLOW_SIGNING_FLAG;
    }
    flags
}

/// The usage to make a key with, from the flags the program set. Without
/// any, an RSA key signs and decrypts and an ECDSA key signs.
pub fn usage(kind: KeyKind, flags: Option<u32>) -> Result<Usage> {
    let flags = flags.unwrap_or(NCRYPT_ALLOW_ALL_USAGES);
    if flags & !NCRYPT_ALLOW_ALL_USAGES != 0 {
        return Err(NTE_INVALID_PARAMETER);
    }
    let all = flags == NCRYPT_ALLOW_ALL_USAGES;
    let sign = all || flags & NCRYPT_ALLOW_SIGNING_FLAG != 0;
    let decrypt = flags & NCRYPT_ALLOW_DECRYPT_FLAG != 0;
    match kind.family() {
        KeyFamily::Rsa if sign || decrypt => Ok(Usage {
            sign,
            verify: sign,
            decrypt,
            encrypt: decrypt,
            ..Usage::default()
        }),
        // ECDSA keys only sign. Key agreement would need ECDH.
        KeyFamily::Ec if sign && (all || flags & !NCRYPT_ALLOW_SIGNING_FLAG == 0) => Ok(Usage {
            sign: true,
            verify: true,
            ..Usage::default()
        }),
        KeyFamily::Ec if sign => Err(NTE_NOT_SUPPORTED),
        _ => Err(NTE_INVALID_PARAMETER),
    }
}

/// The sizes `Lengths` reports: minimum, maximum, increment, default.
fn lengths(family: KeyFamily, bits: u32) -> Vec<u8> {
    let values = match family {
        KeyFamily::Rsa => [RSA_BITS[0], RSA_BITS[1], 1024, DEFAULT_RSA_BITS],
        _ => [bits, bits, 0, bits],
    };
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

/// What the program may ask about a key, made or being made.
pub enum Described<'a> {
    Stored(&'a ObjectInfo),
    Pending { spec: Spec, usage: Option<u32> },
}

/// A property of a key that depends on its algorithm. `NCRYPT_*_PROPERTY`
/// names. Properties that every key has are answered by the caller.
pub fn key_property(key: Described, property: &str) -> Result<Vec<u8>> {
    let (family, kind, name, flags) = match key {
        Described::Stored(info) => (
            info.kind.family(),
            Some(info.kind),
            algorithm(info.kind).ok_or(NTE_INTERNAL_ERROR)?,
            usage_flags(&info.usage),
        ),
        Described::Pending { spec, usage } => {
            let kind = spec.kind().ok();
            let flags = match kind {
                Some(kind) => usage_flags(&self::usage(kind, usage)?),
                None => usage.unwrap_or(NCRYPT_ALLOW_SIGNING_FLAG),
            };
            (spec.family(), kind, spec.algorithm(), flags)
        }
    };
    let known = || kind.ok_or(NTE_BAD_KEY_STATE);
    Ok(match property {
        "Algorithm Name" => ffi::wide_bytes(name),
        "Algorithm Group" => ffi::wide_bytes(group(family)),
        "Length" => ffi::dword_bytes(bits(known()?)),
        "Lengths" => lengths(family, kind.map_or(0, bits)),
        "Key Usage" => ffi::dword_bytes(flags),
        "ECCCurveName" if family == KeyFamily::Ec => ffi::wide_bytes(match known()? {
            KeyKind::EcP384 => NIST_P384,
            _ => NIST_P521,
        }),
        "SignatureLength" if family == KeyFamily::Ec => {
            ffi::dword_bytes(2 * field_len(known()?) as u32)
        }
        _ => return Err(NTE_NOT_SUPPORTED),
    })
}

/// A key's public half as a CNG blob: `RSAPUBLICBLOB`, `ECCPUBLICBLOB`, or
/// `PUBLICBLOB`, which is whichever of those suits the key.
pub fn public_blob(info: &ObjectInfo, blob_type: &str) -> Result<Vec<u8>> {
    let header = |values: &[u32]| -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect()
    };
    match (info.kind.family(), blob_type) {
        (KeyFamily::Rsa, "RSAPUBLICBLOB" | "PUBLICBLOB") => {
            let exponent = &RSA_PUBLIC_EXPONENT.to_be_bytes()[1..];
            let modulus = &info.public;
            let len = |bytes: &[u8]| u32::try_from(bytes.len()).map_err(|_| NTE_INTERNAL_ERROR);
            let mut blob = header(&[
                BCRYPT_RSAPUBLIC_MAGIC,
                bits(info.kind),
                len(exponent)?,
                len(modulus)?,
                0,
                0,
            ]);
            blob.extend_from_slice(exponent);
            blob.extend_from_slice(modulus);
            Ok(blob)
        }
        (KeyFamily::Ec, "ECCPUBLICBLOB" | "PUBLICBLOB") => {
            let field = field_len(info.kind);
            // The device gives the point uncompressed: 4, x, y.
            let point = match info.public.split_first() {
                Some((4, point)) if point.len() == 2 * field => point,
                _ => return Err(NTE_INTERNAL_ERROR),
            };
            let magic = match info.kind {
                KeyKind::EcP384 => BCRYPT_ECDSA_PUBLIC_P384_MAGIC,
                _ => BCRYPT_ECDSA_PUBLIC_P521_MAGIC,
            };
            let mut blob = header(&[magic, field as u32]);
            blob.extend_from_slice(point);
            Ok(blob)
        }
        _ => Err(NTE_BAD_TYPE),
    }
}

/// The hash a CNG algorithm name gives, for a padding. `None` for a null
/// name.
pub unsafe fn hash(name: PCWSTR) -> Result<Option<HashAlg>> {
    // SAFETY: the caller's padding names its hash with a string.
    let Some(name) = (unsafe { ffi::string(name) })? else {
        return Ok(None);
    };
    match name.as_str() {
        "SHA1" => Ok(Some(HashAlg::Sha1)),
        "SHA256" => Ok(Some(HashAlg::Sha256)),
        "SHA384" => Ok(Some(HashAlg::Sha384)),
        "SHA512" => Ok(Some(HashAlg::Sha512)),
        _ => Err(NTE_NOT_SUPPORTED),
    }
}

/// How the program asks for a signature to be padded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// No padding: ECDSA.
    Plain,
    /// PKCS#1 v1.5. Without a hash the program has built the `DigestInfo`.
    Pkcs1(Option<HashAlg>),
    Pss {
        hash: HashAlg,
        salt_len: u32,
    },
}

/// Reads the padding of a signature.
pub unsafe fn scheme(flags: u32, padding: *const c_void) -> Result<Scheme> {
    match flags & (BCRYPT_PAD_NONE | BCRYPT_PAD_PKCS1 | BCRYPT_PAD_OAEP | BCRYPT_PAD_PSS) {
        0 => Ok(Scheme::Plain),
        BCRYPT_PAD_PKCS1 => {
            // SAFETY: with this flag, the padding is this structure.
            let info = unsafe { padding.cast::<BCRYPT_PKCS1_PADDING_INFO>().as_ref() }
                .ok_or(NTE_INVALID_PARAMETER)?;
            // SAFETY: its algorithm is a string or null.
            Ok(Scheme::Pkcs1(unsafe { hash(info.pszAlgId) }?))
        }
        BCRYPT_PAD_PSS => {
            // SAFETY: as above.
            let info = unsafe { padding.cast::<BCRYPT_PSS_PADDING_INFO>().as_ref() }
                .ok_or(NTE_INVALID_PARAMETER)?;
            // SAFETY: as above.
            let hash = unsafe { hash(info.pszAlgId) }?.ok_or(NTE_INVALID_PARAMETER)?;
            Ok(Scheme::Pss {
                hash,
                salt_len: info.cbSalt,
            })
        }
        _ => Err(NTE_BAD_FLAGS),
    }
}

/// The DER `DigestInfo` before a digest of this hash in a PKCS#1 v1.5
/// signature (RFC 8017, section 9.2).
fn digest_info(hash: HashAlg) -> Result<&'static [u8]> {
    Ok(match hash {
        HashAlg::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        HashAlg::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        HashAlg::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
        // SHA-1 is not sound for signatures, so the device is not asked
        // to make one over it.
        _ => return Err(NTE_NOT_SUPPORTED),
    })
}

/// The request that signs `digest` with this key.
pub fn sign_request(info: &ObjectInfo, scheme: Scheme, digest: &[u8]) -> Result<Request> {
    let handle = info.handle;
    let fits = |hash: HashAlg| {
        digest_info(hash)?;
        if digest.len() == hash.output_len() {
            Ok(())
        } else {
            Err(NTE_INVALID_PARAMETER)
        }
    };
    match (info.kind.family(), scheme) {
        (KeyFamily::Ec, Scheme::Plain) if (20..=64).contains(&digest.len()) => {
            Ok(Request::EcdsaSign {
                handle,
                digest: digest.to_vec(),
            })
        }
        (KeyFamily::Ec, Scheme::Plain) => Err(NTE_INVALID_PARAMETER),
        (KeyFamily::Rsa, Scheme::Pkcs1(hash)) => {
            let data = match hash {
                Some(hash) => {
                    fits(hash)?;
                    [digest_info(hash)?, digest].concat()
                }
                None => digest.to_vec(),
            };
            if data.len() + 11 > info.public.len() {
                return Err(NTE_INVALID_PARAMETER);
            }
            Ok(Request::RsaPkcs1Sign { handle, data })
        }
        (KeyFamily::Rsa, Scheme::Pss { hash, salt_len }) => {
            fits(hash)?;
            Ok(Request::RsaPssSign {
                handle,
                hash,
                salt_len: u16::try_from(salt_len).map_err(|_| NTE_INVALID_PARAMETER)?,
                digest: digest.to_vec(),
            })
        }
        _ => Err(NTE_BAD_FLAGS),
    }
}

/// OAEP's parameters, read from the padding of a decryption.
pub struct Oaep {
    pub hash: HashAlg,
    pub label: Vec<u8>,
}

/// Reads the padding of a decryption. Only OAEP is offered: PKCS#1 v1.5
/// decryption leaks through timing (the Marvin attack), and the device
/// does not do it.
pub unsafe fn oaep(flags: u32, padding: *const c_void) -> Result<Oaep> {
    if flags & (BCRYPT_PAD_NONE | BCRYPT_PAD_PKCS1 | BCRYPT_PAD_OAEP | BCRYPT_PAD_PSS)
        != BCRYPT_PAD_OAEP
    {
        return Err(NTE_NOT_SUPPORTED);
    }
    // SAFETY: with this flag, the padding is this structure.
    let info = unsafe { padding.cast::<BCRYPT_OAEP_PADDING_INFO>().as_ref() }
        .ok_or(NTE_INVALID_PARAMETER)?;
    // SAFETY: its algorithm is a string or null, and its label `cbLabel`
    // bytes.
    let hash = unsafe { hash(info.pszAlgId) }?.ok_or(NTE_INVALID_PARAMETER)?;
    let label = unsafe { ffi::input(info.pbLabel, info.cbLabel) }?;
    if label.len() > MAX_OAEP_LABEL_LEN {
        return Err(NTE_INVALID_PARAMETER);
    }
    Ok(Oaep {
        hash,
        label: label.to_vec(),
    })
}

/// The most plaintext an OAEP ciphertext for this key can hold.
pub fn oaep_capacity(info: &ObjectInfo, hash: HashAlg) -> usize {
    info.public.len().saturating_sub(2 * hash.output_len() + 2)
}

/// The request that decrypts `ciphertext` with this key.
pub fn decrypt_request(info: &ObjectInfo, oaep: Oaep, ciphertext: &[u8]) -> Result<Request> {
    if info.kind.family() != KeyFamily::Rsa {
        return Err(NTE_NOT_SUPPORTED);
    }
    if ciphertext.len() != info.public.len() {
        return Err(NTE_INVALID_PARAMETER);
    }
    Ok(Request::RsaOaepDecrypt {
        handle: info.handle,
        hash: oaep.hash,
        label: oaep.label,
        ciphertext: ciphertext.to_vec(),
    })
}

/// Runs `body` with the key's public half loaded into Windows' own
/// primitives, which do what needs no secret.
fn with_public_key<T>(
    info: &ObjectInfo,
    body: impl FnOnce(BCRYPT_KEY_HANDLE) -> Result<T>,
) -> Result<T> {
    let (algorithm, blob_type) = match info.kind {
        KeyKind::Rsa3072 | KeyKind::Rsa4096 => (BCRYPT_RSA_ALGORITHM, BCRYPT_RSAPUBLIC_BLOB),
        KeyKind::EcP384 => (BCRYPT_ECDSA_P384_ALGORITHM, BCRYPT_ECCPUBLIC_BLOB),
        KeyKind::EcP521 => (BCRYPT_ECDSA_P521_ALGORITHM, BCRYPT_ECCPUBLIC_BLOB),
        _ => return Err(NTE_NOT_SUPPORTED),
    };
    let blob = public_blob(info, "PUBLICBLOB")?;
    let mut provider = ptr::null_mut();
    // SAFETY: plain calls into bcrypt with valid arguments; each handle
    // made is closed below.
    unsafe {
        ffi::nt(BCryptOpenAlgorithmProvider(
            &mut provider,
            algorithm,
            ptr::null(),
            0,
        ))?;
        let mut key = ptr::null_mut();
        let imported = ffi::nt(BCryptImportKeyPair(
            provider,
            ptr::null_mut(),
            blob_type,
            &mut key,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        ));
        let result = imported.and_then(|()| body(key));
        if !key.is_null() {
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(provider, 0);
        result
    }
}

/// Flags that mean something to a provider and nothing to a primitive.
const PROVIDER_FLAGS: u32 = NCRYPT_SILENT_FLAG;

/// Encrypts with the key's public half, as Windows' RSA does.
#[allow(clippy::too_many_arguments)]
pub unsafe fn encrypt(
    info: &ObjectInfo,
    input: &[u8],
    padding: *const c_void,
    output: *mut u8,
    capacity: u32,
    written: *mut u32,
    flags: u32,
) -> Result<()> {
    if info.kind.family() != KeyFamily::Rsa {
        return Err(NTE_NOT_SUPPORTED);
    }
    with_public_key(info, |key| {
        // SAFETY: the caller's padding, buffer and length go through
        // unchanged, as a primitive takes them.
        ffi::nt(unsafe {
            BCryptEncrypt(
                key,
                input.as_ptr(),
                input.len() as u32,
                padding,
                ptr::null_mut(),
                0,
                output,
                capacity,
                written,
                flags & !PROVIDER_FLAGS,
            )
        })
    })
}

/// Checks a signature with the key's public half.
pub unsafe fn verify(
    info: &ObjectInfo,
    padding: *const c_void,
    digest: &[u8],
    signature: &[u8],
    flags: u32,
) -> Result<()> {
    with_public_key(info, |key| {
        // SAFETY: as for `encrypt`.
        ffi::nt(unsafe {
            BCryptVerifySignature(
                key,
                padding,
                digest.as_ptr(),
                digest.len() as u32,
                signature.as_ptr(),
                signature.len() as u32,
                flags & !PROVIDER_FLAGS,
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(kind: KeyKind, public: Vec<u8>) -> ObjectInfo {
        ObjectInfo {
            handle: 3,
            kind,
            label: "key".into(),
            key_id: vec![],
            usage: Usage {
                sign: true,
                verify: true,
                ..Usage::default()
            },
            public,
        }
    }

    #[test]
    fn a_spec_takes_only_sizes_and_curves_the_device_makes() {
        let mut rsa = Spec::new("RSA").unwrap();
        assert_eq!(rsa.kind(), Ok(KeyKind::Rsa3072));
        assert_eq!(rsa.set_bits(2048), Err(NTE_NOT_SUPPORTED));
        rsa.set_bits(4096).unwrap();
        assert_eq!(rsa.kind(), Ok(KeyKind::Rsa4096));
        assert_eq!(rsa.set_curve(NIST_P384), Err(NTE_NOT_SUPPORTED));

        let mut ec = Spec::new("ECDSA").unwrap();
        assert_eq!(ec.kind(), Err(NTE_BAD_KEY_STATE));
        assert_eq!(ec.set_curve("nistP256"), Err(NTE_NOT_SUPPORTED));
        ec.set_curve(NIST_P521).unwrap();
        assert_eq!(
            (ec.kind(), ec.algorithm()),
            (Ok(KeyKind::EcP521), ECDSA_P521)
        );
        assert_eq!(ec.set_bits(521), Ok(()));
        assert_eq!(ec.set_bits(384), Err(NTE_INVALID_PARAMETER));

        assert_eq!(Spec::new("ECDSA_P256"), Err(NTE_NOT_SUPPORTED));
        assert_eq!(Spec::new("AES"), Err(NTE_NOT_SUPPORTED));
    }

    #[test]
    fn usage_follows_the_flags_and_what_the_key_can_do() {
        let rsa = usage(KeyKind::Rsa3072, None).unwrap();
        assert!(rsa.sign && rsa.decrypt);
        let sign_only = usage(KeyKind::Rsa3072, Some(NCRYPT_ALLOW_SIGNING_FLAG)).unwrap();
        assert!(sign_only.sign && !sign_only.decrypt);
        let ec = usage(KeyKind::EcP384, None).unwrap();
        assert!(ec.sign && !ec.decrypt);
        assert_eq!(
            usage(
                KeyKind::EcP384,
                Some(NCRYPT_ALLOW_KEY_AGREEMENT_FLAG | NCRYPT_ALLOW_SIGNING_FLAG)
            ),
            Err(NTE_NOT_SUPPORTED)
        );
        assert_eq!(
            usage(KeyKind::EcP384, Some(NCRYPT_ALLOW_DECRYPT_FLAG)),
            Err(NTE_INVALID_PARAMETER)
        );
        assert_eq!(usage(KeyKind::Rsa3072, Some(0)), Err(NTE_INVALID_PARAMETER));
    }

    #[test]
    fn public_blobs_have_cngs_layout() {
        let modulus = vec![0xc5; 384];
        let rsa = public_blob(&object(KeyKind::Rsa3072, modulus.clone()), "PUBLICBLOB").unwrap();
        let word =
            |blob: &[u8], at: usize| u32::from_le_bytes(blob[at..at + 4].try_into().unwrap());
        assert_eq!(word(&rsa, 0), BCRYPT_RSAPUBLIC_MAGIC);
        assert_eq!(
            (word(&rsa, 4), word(&rsa, 8), word(&rsa, 12)),
            (3072, 3, 384)
        );
        assert_eq!(&rsa[24..27], &[1, 0, 1]);
        assert_eq!(&rsa[27..], &modulus[..]);

        let mut point = vec![4];
        point.extend((0..96).map(|byte| byte as u8));
        let ec = public_blob(&object(KeyKind::EcP384, point.clone()), "ECCPUBLICBLOB").unwrap();
        assert_eq!(
            (word(&ec, 0), word(&ec, 4)),
            (BCRYPT_ECDSA_PUBLIC_P384_MAGIC, 48)
        );
        assert_eq!(&ec[8..], &point[1..]);
        assert_eq!(
            public_blob(&object(KeyKind::EcP384, point), "RSAPUBLICBLOB"),
            Err(NTE_BAD_TYPE)
        );
        // A point that is not as the device gives it is a fault, not a key.
        assert_eq!(
            public_blob(&object(KeyKind::EcP384, vec![2; 49]), "PUBLICBLOB"),
            Err(NTE_INTERNAL_ERROR)
        );
    }

    #[test]
    fn a_signature_request_matches_the_padding() {
        let ec = object(KeyKind::EcP384, vec![]);
        assert!(matches!(
            sign_request(&ec, Scheme::Plain, &[1; 48]),
            Ok(Request::EcdsaSign { handle: 3, .. })
        ));
        assert_eq!(
            sign_request(&ec, Scheme::Plain, &[1; 16]),
            Err(NTE_INVALID_PARAMETER)
        );
        assert_eq!(
            sign_request(&ec, Scheme::Pkcs1(Some(HashAlg::Sha256)), &[1; 32]),
            Err(NTE_BAD_FLAGS)
        );

        let rsa = object(KeyKind::Rsa3072, vec![0xc5; 384]);
        let Ok(Request::RsaPkcs1Sign { data, .. }) =
            sign_request(&rsa, Scheme::Pkcs1(Some(HashAlg::Sha256)), &[9; 32])
        else {
            panic!("not a PKCS#1 signature");
        };
        assert_eq!(data.len(), 19 + 32);
        assert_eq!(&data[19..], &[9; 32]);
        assert_eq!(
            sign_request(&rsa, Scheme::Pkcs1(Some(HashAlg::Sha256)), &[9; 48]),
            Err(NTE_INVALID_PARAMETER)
        );
        assert_eq!(
            sign_request(&rsa, Scheme::Pkcs1(Some(HashAlg::Sha1)), &[9; 20]),
            Err(NTE_NOT_SUPPORTED)
        );
        assert_eq!(
            sign_request(&rsa, Scheme::Pkcs1(None), &[9; 374]),
            Err(NTE_INVALID_PARAMETER)
        );
        assert!(matches!(
            sign_request(
                &rsa,
                Scheme::Pss {
                    hash: HashAlg::Sha384,
                    salt_len: 48
                },
                &[9; 48]
            ),
            Ok(Request::RsaPssSign { salt_len: 48, .. })
        ));
        assert_eq!(
            sign_request(
                &rsa,
                Scheme::Pss {
                    hash: HashAlg::Sha384,
                    salt_len: 1 << 16
                },
                &[9; 48]
            ),
            Err(NTE_INVALID_PARAMETER)
        );
        assert_eq!(
            sign_request(&rsa, Scheme::Plain, &[9; 32]),
            Err(NTE_BAD_FLAGS)
        );
    }
}
