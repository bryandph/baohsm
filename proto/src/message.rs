//! Messages exchanged between the host module and the device.

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// Most random bytes one [`Request::GetRandom`] may ask for.
pub const MAX_RANDOM: u16 = 1024;
/// Shortest PIN the device accepts, in bytes.
pub const MIN_PIN_LEN: usize = 6;
/// Longest PIN the device accepts, in bytes.
pub const MAX_PIN_LEN: usize = 64;
/// Longest token label, in bytes. PKCS#11 fixes this at 32.
pub const MAX_LABEL_LEN: usize = 32;
/// Longest object label, in bytes.
pub const MAX_OBJECT_LABEL_LEN: usize = 64;
/// Longest object identifier (`CKA_ID`), in bytes.
pub const MAX_KEY_ID_LEN: usize = 32;
/// Most plaintext one encryption request may carry, in bytes.
pub const MAX_CRYPT_LEN: usize = 12 * 1024;
/// Most additional authenticated data one request may carry, in bytes.
pub const MAX_AAD_LEN: usize = 1024;
/// Length of an AES-GCM nonce, in bytes. No other length is accepted.
pub const GCM_NONCE_LEN: usize = 12;
/// Length of an AES-GCM tag, in bytes. The tag is never truncated.
pub const GCM_TAG_LEN: usize = 16;
/// Longest ML-DSA context string, in bytes. FIPS 204 fixes this.
pub const MAX_ML_DSA_CONTEXT_LEN: usize = 255;
/// Length of the value ML-DSA signs, mu in FIPS 204, in bytes.
pub const ML_DSA_MU_LEN: usize = 64;
/// The public exponent of every RSA key the device makes.
pub const RSA_PUBLIC_EXPONENT: u32 = 65_537;
/// Longest OAEP label, in bytes.
pub const MAX_OAEP_LABEL_LEN: usize = 1024;
/// Shortest backup passphrase the device accepts, in bytes.
pub const MIN_PASSPHRASE_LEN: usize = 16;
/// Longest backup passphrase the device accepts, in bytes.
pub const MAX_PASSPHRASE_LEN: usize = 256;
/// Most bytes of a backup one [`Request::BackupRead`] returns or one
/// [`Request::RestoreWrite`] carries.
pub const BACKUP_CHUNK_LEN: usize = 12 * 1024;
/// Longest backup the device will take back, in bytes.
pub const MAX_BACKUP_LEN: usize = 64 * 1024;

/// Who is authenticating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    /// The normal user, who may use keys.
    User,
    /// The security officer, who sets up the token and the user PIN.
    SecurityOfficer,
}

/// A request from the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// Identify the device and agree on a protocol version.
    Hello,
    /// Report token state.
    Status,
    /// Return `len` bytes from the device's random number generator.
    GetRandom {
        len: u16,
    },
    /// Set up the token. On a fresh token this sets the security officer PIN.
    /// On an initialised one the PIN must match, and the token is then wiped:
    /// every object is destroyed and the user PIN is removed.
    InitToken {
        so_pin: Vec<u8>,
        label: String,
    },
    /// Set the user PIN. Needs the security officer logged in. Also clears a
    /// locked user PIN.
    InitPin {
        pin: Vec<u8>,
    },
    /// Change the PIN of the logged-in role, or the user PIN when nobody is
    /// logged in.
    SetPin {
        old: Vec<u8>,
        new: Vec<u8>,
    },
    /// Authenticate. The login lasts until `Logout` or until the link to the
    /// host closes.
    Login {
        role: Role,
        pin: Vec<u8>,
    },
    Logout,
    /// Generate a key on the device. Needs the user logged in. The key never
    /// leaves the device.
    GenerateKey {
        kind: KeyKind,
        label: String,
        /// The application's identifier for the key (PKCS#11 `CKA_ID`).
        key_id: Vec<u8>,
        usage: Usage,
    },
    /// List the handles of every object. Needs the user logged in.
    ListObjects,
    /// Describe one object. Needs the user logged in.
    GetObject {
        handle: u32,
    },
    /// Destroy one object. Needs the user logged in.
    DestroyObject {
        handle: u32,
    },
    /// Encrypt with AES-256-GCM. The answer is the ciphertext followed by
    /// the tag. The caller chooses the nonce and must never use one twice
    /// with the same key.
    AesGcmEncrypt {
        handle: u32,
        nonce: Vec<u8>,
        aad: Vec<u8>,
        plaintext: Vec<u8>,
    },
    /// Decrypt with AES-256-GCM. `ciphertext` ends with the tag.
    AesGcmDecrypt {
        handle: u32,
        nonce: Vec<u8>,
        aad: Vec<u8>,
        ciphertext: Vec<u8>,
    },
    /// Sign a digest with ECDSA. The host does the hashing. The answer is
    /// `r` followed by `s`, each as wide as the curve's field.
    EcdsaSign {
        handle: u32,
        digest: Vec<u8>,
    },
    /// Sign a message with ML-DSA (FIPS 204, the pure form). The device
    /// mixes in fresh randomness. `context` is the standard's context
    /// string, usually empty.
    MlDsaSign {
        handle: u32,
        context: Vec<u8>,
        message: Vec<u8>,
    },
    /// Start signing a message too long for one request. The device keeps
    /// one such operation at a time; starting another drops the first.
    MlDsaSignInit {
        handle: u32,
        context: Vec<u8>,
    },
    /// The next part of the message, at most [`MAX_CRYPT_LEN`] bytes.
    MlDsaSignUpdate {
        data: Vec<u8>,
    },
    /// Sign what was sent. The answer is the signature.
    MlDsaSignFinal,
    /// Start afresh: end any login and any operation in progress, as
    /// closing the link would. A serial port does not tell the device when
    /// the host closes it, so the host says so, when it opens the port and
    /// when it is done. Needs no login.
    Reset,
    /// Set the passphrase backups are sealed under. Needs the security
    /// officer logged in. `old` must be the current passphrase, and is
    /// ignored while none is set.
    SetBackupPassphrase {
        old: Vec<u8>,
        new: Vec<u8>,
    },
    /// Read the backup of every key, from `offset` on. Offset 0 seals a new
    /// backup; later offsets read the same one. An answer shorter than
    /// [`BACKUP_CHUNK_LEN`] is the last. Needs the security officer.
    BackupRead {
        offset: u32,
    },
    /// Send part of a backup to restore. `offset` must be where the last
    /// part ended; offset 0 starts afresh. Needs the security officer.
    RestoreWrite {
        offset: u32,
        data: Vec<u8>,
    },
    /// Open the backup sent with `RestoreWrite` and store its keys. The token
    /// must have had no key made since it was initialised.
    RestoreFinish {
        passphrase: Vec<u8>,
    },
    /// Sign with ML-DSA, given mu: the hash FIPS 204 makes of the public
    /// key, the context and the message, which the host computed. The
    /// signature is the one `MlDsaSign` would make over that message.
    MlDsaSignMu {
        handle: u32,
        mu: Vec<u8>,
    },
    /// Sign with RSASSA-PKCS1-v1_5. `data` is what the padding wraps: for a
    /// signature over a hash, the DER `DigestInfo` holding it, which the
    /// host builds. At most the modulus length less 11 bytes.
    RsaPkcs1Sign {
        handle: u32,
        data: Vec<u8>,
    },
    /// Sign a digest with RSASSA-PSS, using MGF1 with the same hash. The
    /// device draws the salt.
    RsaPssSign {
        handle: u32,
        hash: HashAlg,
        salt_len: u16,
        digest: Vec<u8>,
    },
    /// Decrypt with RSAES-OAEP, using MGF1 with the same hash. The answer is
    /// the plaintext.
    RsaOaepDecrypt {
        handle: u32,
        hash: HashAlg,
        label: Vec<u8>,
        ciphertext: Vec<u8>,
    },
    /// Sign a message with Ed25519 in its pure form (RFC 8032), at most
    /// [`MAX_CRYPT_LEN`] bytes. The answer is the 64-byte signature.
    Ed25519Sign {
        handle: u32,
        message: Vec<u8>,
    },
    /// Report what the chip shows about its collateral keys, which Baochip
    /// asks to see before it signs a third-party boot1. Needs no login:
    /// nothing in the answer is secret.
    Collateral,
}

/// A hash function an RSA padding uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashAlg {
    /// Accepted for OAEP only, where it is still sound and is many tools'
    /// default. Signatures need one of the others.
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    /// Length of the hash, in bytes.
    pub fn output_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// What kind of key an object is.
///
/// The position of each kind is how it is written on the wire and in the
/// device's storage, so new kinds go at the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyKind {
    Aes256,
    /// P-256, no longer supported. It keeps its place so that the kinds
    /// after it keep theirs. The device makes no such key, and a stored one
    /// is treated as unreadable.
    RetiredEcP256,
    EcP384,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    EcP521,
    Rsa3072,
    Rsa4096,
    Ed25519,
}

/// The algorithm family a kind of key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFamily {
    Aes,
    /// Elliptic-curve keys, which sign with ECDSA.
    Ec,
    MlDsa,
    /// RSA keys, which sign with PKCS#1 v1.5 or PSS and decrypt with OAEP.
    Rsa,
    Ed25519,
    /// A kind the device no longer supports.
    Retired,
}

impl KeyKind {
    pub fn family(self) -> KeyFamily {
        match self {
            Self::Aes256 => KeyFamily::Aes,
            Self::EcP384 | Self::EcP521 => KeyFamily::Ec,
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => KeyFamily::MlDsa,
            Self::Rsa3072 | Self::Rsa4096 => KeyFamily::Rsa,
            Self::Ed25519 => KeyFamily::Ed25519,
            Self::RetiredEcP256 => KeyFamily::Retired,
        }
    }

    /// The modulus length of an RSA key, in bits.
    pub fn rsa_bits(self) -> Option<usize> {
        match self {
            Self::Rsa3072 => Some(3072),
            Self::Rsa4096 => Some(4096),
            _ => None,
        }
    }
}

/// What a key may be used for. Fixed when the key is generated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub encrypt: bool,
    pub decrypt: bool,
    pub sign: bool,
    pub verify: bool,
    pub wrap: bool,
    pub unwrap: bool,
}

/// An object on the device, without its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectInfo {
    /// The device's name for the object. Never reused within one token
    /// initialisation.
    pub handle: u32,
    pub kind: KeyKind,
    pub label: String,
    pub key_id: Vec<u8>,
    pub usage: Usage,
    /// For an elliptic-curve key, the public point in uncompressed SEC1
    /// form. For an ML-DSA key, the encoded public key. For an RSA key, the
    /// modulus, big-endian and as long as the key; the public exponent is
    /// always [`RSA_PUBLIC_EXPONENT`]. For an Ed25519 key, the 32-byte public
    /// key. Empty for a symmetric key.
    pub public: Vec<u8>,
}

/// The device's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Hello(HelloInfo),
    Status(StatusInfo),
    Random(Vec<u8>),
    Error(ErrorCode),
    /// The request succeeded and has nothing to return.
    Ok,
    Object(ObjectInfo),
    ObjectHandles(Vec<u32>),
    /// The output of a cryptographic operation.
    Data(Vec<u8>),
    Collateral(CollateralInfo),
}

/// What the chip shows about its collateral keys.
///
/// The collateral is four 32-byte slots that boot0 erases whenever the boot1
/// that follows is not one the third party counter-signed. The keystore mixes
/// the first three into the key everything on the token is sealed under; the
/// fourth exists to be disclosed, so that an outsider can see the collateral
/// was written and, by its value changing, that it was erased and written
/// again. Erasure runs from the first slot to the last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollateralInfo {
    /// The chip's OEM_MODE one-way counter. A third-party boot1 sets it, and
    /// it never goes back to zero.
    pub oem_mode: u32,
    /// The state of the three secret slots, which are never read out.
    pub secret: CollateralState,
    /// The fourth slot, which is public.
    pub public: [u8; 32],
}

/// The state of the secret collateral slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CollateralState {
    /// Each slot holds something other than all zeros or all erase value.
    Keyed,
    /// Every slot reads as the erase value.
    Erased,
    /// Anything else: a slot never written, or an erase cut short.
    Mixed,
}

/// A three-part version number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
    pub patch: u8,
}

/// Device identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloInfo {
    /// Protocol version the device speaks.
    pub protocol: u8,
    pub firmware: Version,
    /// Hardware model, such as `Dabao`, or `emulator`.
    pub model: String,
    pub serial: String,
    /// True for the emulator, developer mode, incomplete OEM collateral or
    /// failure to read the chip's security state.
    pub developer: bool,
}

/// Token state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusInfo {
    /// The token has been initialised: a security officer PIN is set.
    pub initialized: bool,
    /// Label given at initialisation. Empty before that.
    pub label: String,
    pub user_pin_set: bool,
    /// Who is logged in on this link, if anyone.
    pub login: Option<Role>,
    /// Attempts left before the user PIN locks. Zero means locked.
    pub user_tries_left: u8,
    /// Attempts left before the security officer PIN locks.
    pub so_tries_left: u8,
    pub objects: u16,
}

/// Why a request failed. The host module maps these onto `CKR_*` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    /// The request could not be decoded.
    Malformed,
    /// A field was out of range.
    InvalidArgument,
    /// The device hit an internal failure.
    Device,
    /// The PIN was wrong. The failed attempt has been counted.
    PinIncorrect,
    /// Too many wrong attempts. The PIN no longer works.
    PinLocked,
    /// The PIN is shorter or longer than the device accepts.
    PinLength,
    /// The request needs a login, or a different role.
    NotLoggedIn,
    /// This role is already logged in.
    AlreadyLoggedIn,
    /// The other role is logged in.
    AnotherRoleLoggedIn,
    /// The token has not been initialised.
    TokenNotInitialized,
    /// No user PIN has been set.
    UserPinNotSet,
    /// The device's storage holds data it cannot read.
    StorageCorrupt,
    /// No object has that handle.
    ObjectNotFound,
    /// There is no room for another object.
    StorageFull,
    /// The key is not of the kind the operation needs.
    KeyTypeMismatch,
    /// The key's usage flags do not allow the operation.
    KeyNotPermitted,
    /// The ciphertext or its tag is not what the key produced.
    DecryptFailed,
    /// There is no operation in progress to continue or finish.
    NoOperation,
    /// No backup passphrase has been set.
    NoBackupPassphrase,
    /// The passphrase is wrong, or the backup is damaged or not a backup.
    PassphraseIncorrect,
    /// The token holds keys made since it was initialised, so a backup
    /// cannot be restored onto it.
    TokenNotEmpty,
    /// The device cannot answer this request, as the emulator cannot report
    /// collateral.
    Unsupported,
}

/// A message could not be serialised or parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecError;

impl core::fmt::Display for CodecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("message could not be encoded or decoded")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CodecError {}

/// Serialises a message.
pub fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>, CodecError> {
    postcard::to_allocvec(message).map_err(|_| CodecError)
}

/// Serialises a message that may hold a secret, such as a PIN, into at most
/// `limit` bytes. The buffer is zeroed when it is dropped, and is never
/// moved while it is filled, so no copy of the secret is left behind.
pub fn encode_secret<T: Serialize>(
    message: &T,
    limit: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CodecError> {
    let mut buffer = zeroize::Zeroizing::new(alloc::vec![0u8; limit]);
    let used = postcard::to_slice(message, &mut buffer)
        .map_err(|_| CodecError)?
        .len();
    buffer.truncate(used);
    Ok(buffer)
}

/// Parses a message.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CodecError> {
    postcard::from_bytes(bytes).map_err(|_| CodecError)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn round_trips() {
        let requests = [
            Request::Hello,
            Request::Status,
            Request::GetRandom { len: 32 },
            Request::InitToken {
                so_pin: b"so-pin".to_vec(),
                label: "label".into(),
            },
            Request::InitPin {
                pin: b"123456".to_vec(),
            },
            Request::SetPin {
                old: b"123456".to_vec(),
                new: b"654321".to_vec(),
            },
            Request::Login {
                role: Role::SecurityOfficer,
                pin: b"so-pin".to_vec(),
            },
            Request::Logout,
            Request::GenerateKey {
                kind: KeyKind::EcP384,
                label: "ca".into(),
                key_id: vec![1],
                usage: Usage {
                    sign: true,
                    verify: true,
                    ..Usage::default()
                },
            },
            Request::ListObjects,
            Request::GetObject { handle: 7 },
            Request::DestroyObject { handle: 7 },
            Request::AesGcmEncrypt {
                handle: 7,
                nonce: vec![0; GCM_NONCE_LEN],
                aad: vec![1],
                plaintext: vec![2; 40],
            },
            Request::EcdsaSign {
                handle: 7,
                digest: vec![5; 48],
            },
            Request::MlDsaSign {
                handle: 7,
                context: vec![],
                message: vec![6; 100],
            },
            Request::MlDsaSignInit {
                handle: 7,
                context: vec![1],
            },
            Request::MlDsaSignUpdate { data: vec![6; 100] },
            Request::MlDsaSignFinal,
            Request::Reset,
            Request::AesGcmDecrypt {
                handle: 7,
                nonce: vec![0; GCM_NONCE_LEN],
                aad: vec![],
                ciphertext: vec![3; 56],
            },
            Request::SetBackupPassphrase {
                old: vec![],
                new: vec![b'p'; MIN_PASSPHRASE_LEN],
            },
            Request::BackupRead { offset: 12_288 },
            Request::RestoreWrite {
                offset: 0,
                data: vec![1; 30],
            },
            Request::RestoreFinish {
                passphrase: vec![b'p'; MIN_PASSPHRASE_LEN],
            },
            Request::MlDsaSignMu {
                handle: 7,
                mu: vec![4; ML_DSA_MU_LEN],
            },
            Request::RsaPkcs1Sign {
                handle: 7,
                data: vec![1; 51],
            },
            Request::RsaPssSign {
                handle: 7,
                hash: HashAlg::Sha384,
                salt_len: 48,
                digest: vec![2; 48],
            },
            Request::RsaOaepDecrypt {
                handle: 7,
                hash: HashAlg::Sha1,
                label: vec![],
                ciphertext: vec![3; 512],
            },
            Request::Collateral,
            Request::Ed25519Sign {
                handle: 7,
                message: vec![4; 100],
            },
        ];
        for request in requests {
            let encoded = encode(&request).unwrap();
            // The zeroed form is the same bytes, and has a hard limit.
            assert_eq!(*encode_secret(&request, encoded.len()).unwrap(), encoded);
            if !encoded.is_empty() {
                assert!(encode_secret(&request, encoded.len() - 1).is_err());
            }
            assert_eq!(decode::<Request>(&encoded), Ok(request));
        }
        let responses = [
            Response::Hello(HelloInfo {
                protocol: 1,
                firmware: Version {
                    major: 0,
                    minor: 1,
                    patch: 0,
                },
                model: "emulator".into(),
                serial: "EMU00001".into(),
                developer: true,
            }),
            Response::Status(StatusInfo {
                initialized: true,
                label: "label".into(),
                user_pin_set: true,
                login: Some(Role::User),
                user_tries_left: 3,
                so_tries_left: 10,
                objects: 0,
            }),
            Response::Ok,
            Response::ObjectHandles(vec![1, 2, 300]),
            Response::Data(vec![9; 20]),
            Response::Object(ObjectInfo {
                handle: 300,
                kind: KeyKind::Aes256,
                label: "seal".into(),
                key_id: vec![],
                usage: Usage {
                    encrypt: true,
                    decrypt: true,
                    ..Usage::default()
                },
                public: vec![],
            }),
            Response::Random(vec![1, 2, 3]),
            Response::Error(ErrorCode::InvalidArgument),
            Response::Error(ErrorCode::Unsupported),
            Response::Collateral(CollateralInfo {
                oem_mode: 1,
                secret: CollateralState::Keyed,
                public: [0xa5; 32],
            }),
        ];
        for response in responses {
            assert_eq!(
                decode::<Response>(&encode(&response).unwrap()),
                Ok(response)
            );
        }
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(decode::<Request>(&[0xFF, 0xFF, 0xFF]), Err(CodecError));
        assert_eq!(decode::<Request>(&[]), Err(CodecError));
    }
}
