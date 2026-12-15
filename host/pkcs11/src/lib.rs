//! PKCS#11 module for a baohsm device.
//!
//! The functions here are the ones implemented so far. Every other entry
//! point is a generated stub in [`generated`] that returns
//! `CKR_FUNCTION_NOT_SUPPORTED`.
//!
//! The device keeps the PINs and decides who is logged in. This module keeps
//! the session table, which PKCS#11 defines per application, and holds the
//! link to the device open while any session exists, because the device ends
//! a login when its link closes.

#![allow(non_snake_case)]
// The entry points have the safety contract PKCS#11 defines for them.
#![allow(clippy::missing_safety_doc)]

pub mod generated;
mod objects;

use baohsm_link as transport;
use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::sync::{Mutex, MutexGuard, PoisonError};

use baohsm_proto::message::{
    ErrorCode, GCM_NONCE_LEN, GCM_TAG_LEN, HashAlg, HelloInfo, KeyFamily, KeyKind, MAX_AAD_LEN,
    MAX_CRYPT_LEN, MAX_KEY_ID_LEN, MAX_LABEL_LEN, MAX_ML_DSA_CONTEXT_LEN, MAX_OAEP_LABEL_LEN,
    MAX_OBJECT_LABEL_LEN, MAX_PIN_LEN, MAX_RANDOM, MIN_PIN_LEN, ML_DSA_MU_LEN, ObjectInfo, Request,
    Response, Role, StatusInfo, Usage,
};
use cryptoki_sys::*;
use zeroize::Zeroizing;

/// The one slot this module exposes.
pub const SLOT_ID: CK_SLOT_ID = 0;

const MANUFACTURER: &str = "baohsm";
/// PKCS#11's "unavailable information" marker for `CK_ULONG` fields.
const UNAVAILABLE: CK_ULONG = CK_ULONG::MAX;

struct Session {
    read_write: bool,
    /// Handles a search found and has not handed out yet.
    found: Option<Vec<CK_OBJECT_HANDLE>>,
    /// An encryption or decryption that has been set up and not yet run.
    crypt: Option<Crypt>,
    /// A signature that has been set up and not yet made.
    sign: Option<Sign>,
}

struct Sign {
    /// The device's handle for the key.
    key: u32,
    /// Length of the signature this key makes, in bytes.
    signature_len: usize,
    scheme: Scheme,
    /// What `C_SignUpdate` has taken in so far.
    parts: Parts,
}

/// The data of a signature made in several calls.
enum Parts {
    /// Nothing yet.
    None,
    /// A mechanism that hashes first: the hash of the parts so far.
    Hash(Hasher),
    /// The data as given: a digest the application made, a `DigestInfo`
    /// for plain PKCS#1 v1.5, or the whole message for Ed25519.
    Message(Vec<u8>),
    /// ML-DSA: the running hash that becomes mu.
    Mu(MlDsaMu),
}

/// The value ML-DSA signs, mu in FIPS 204, worked out here as the message
/// arrives. The device signs mu without seeing the message, so each session
/// keeps only this hash however long its message is, and sessions can sign
/// at the same time.
struct MlDsaMu(shake::Shake256);

impl MlDsaMu {
    /// Starts the hash for the key with this encoded public key. `context`
    /// is at most 255 bytes.
    fn new(public: &[u8], context: &[u8]) -> Self {
        use shake::{ExtendableOutput, Update, XofReader};
        // A hash of the public key, a zero byte (the pure, not pre-hashed,
        // form), the context's length and the context; the message follows.
        let mut key_hash = [0u8; 64];
        let mut hasher = shake::Shake256::default();
        hasher.update(public);
        hasher.finalize_xof().read(&mut key_hash);

        let mut hasher = shake::Shake256::default();
        hasher.update(&key_hash);
        hasher.update(&[0, context.len() as u8]);
        hasher.update(context);
        Self(hasher)
    }

    fn update(&mut self, data: &[u8]) {
        shake::Update::update(&mut self.0, data);
    }

    fn finish(self) -> Vec<u8> {
        use shake::{ExtendableOutput, XofReader};
        let mut mu = vec![0u8; ML_DSA_MU_LEN];
        self.0.finalize_xof().read(&mut mu);
        mu
    }
}

enum Hasher {
    Sha224(sha2::Sha224),
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
}

impl Hasher {
    fn new(hash: Hash) -> Self {
        use sha2::Digest;
        match hash {
            Hash::Sha224 => Self::Sha224(sha2::Sha224::new()),
            Hash::Sha256 => Self::Sha256(sha2::Sha256::new()),
            Hash::Sha384 => Self::Sha384(sha2::Sha384::new()),
            Hash::Sha512 => Self::Sha512(sha2::Sha512::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        match self {
            Self::Sha224(hasher) => hasher.update(data),
            Self::Sha256(hasher) => hasher.update(data),
            Self::Sha384(hasher) => hasher.update(data),
            Self::Sha512(hasher) => hasher.update(data),
        }
    }

    fn finish(self) -> Vec<u8> {
        use sha2::Digest;
        match self {
            Self::Sha224(hasher) => hasher.finalize().to_vec(),
            Self::Sha256(hasher) => hasher.finalize().to_vec(),
            Self::Sha384(hasher) => hasher.finalize().to_vec(),
            Self::Sha512(hasher) => hasher.finalize().to_vec(),
        }
    }
}

impl Sign {
    /// Takes in the next part of the data to sign.
    fn absorb(&mut self, data: &[u8]) -> Result<(), CK_RV> {
        if let Some(hash) = self.scheme.hash_first() {
            match &mut self.parts {
                Parts::Hash(hasher) => hasher.update(data),
                _ => {
                    let mut hasher = Hasher::new(hash);
                    hasher.update(data);
                    self.parts = Parts::Hash(hasher);
                }
            }
            return Ok(());
        }
        match (&self.scheme, &mut self.parts) {
            (Scheme::MlDsa, Parts::Mu(mu)) => mu.update(data),
            // The hash is started when the operation is.
            (Scheme::MlDsa, _) => return Err(CKR_GENERAL_ERROR),
            // Ed25519 reads the message twice, so the parts are kept, up to
            // what the device takes in one request.
            (Scheme::Ed25519, Parts::Message(message)) => {
                if message.len() + data.len() > MAX_CRYPT_LEN {
                    return Err(CKR_DATA_LEN_RANGE);
                }
                message.extend_from_slice(data);
            }
            (Scheme::Ed25519, _) => {
                if data.len() > MAX_CRYPT_LEN {
                    return Err(CKR_DATA_LEN_RANGE);
                }
                self.parts = Parts::Message(data.to_vec());
            }
            // The rest take a digest or a DigestInfo the application made,
            // which comes in one piece.
            _ => return Err(CKR_FUNCTION_NOT_SUPPORTED),
        }
        Ok(())
    }
}

enum Scheme {
    /// ECDSA, with the hash the mechanism applies to the data first, if any.
    Ecdsa(Option<Hash>),
    /// ML-DSA in its pure form. The context string goes into the hash at
    /// the start.
    MlDsa,
    /// RSASSA-PKCS1-v1_5. With a hash, the module hashes the data and wraps
    /// the result in a `DigestInfo`; without, the data is what gets padded.
    RsaPkcs1(Option<Hash>),
    /// RSASSA-PSS with MGF1 on the same hash. `prehashed` means the data is
    /// the digest, as with `CKM_RSA_PKCS_PSS`.
    RsaPss {
        hash: Hash,
        salt_len: u16,
        prehashed: bool,
    },
    /// Ed25519, the pure form.
    Ed25519,
}

impl Scheme {
    /// The hash this mechanism applies to the data before signing, if it
    /// applies one.
    fn hash_first(&self) -> Option<Hash> {
        match *self {
            Self::Ecdsa(hash) | Self::RsaPkcs1(hash) => hash,
            Self::RsaPss {
                hash,
                prehashed: false,
                ..
            } => Some(hash),
            _ => None,
        }
    }

    /// Whether the mechanism takes its data in one piece, unhashed.
    fn whole(&self) -> bool {
        matches!(
            self,
            Self::Ecdsa(None)
                | Self::RsaPkcs1(None)
                | Self::RsaPss {
                    prehashed: true,
                    ..
                }
        )
    }

    /// The family of key that signs with this mechanism.
    fn family(&self) -> KeyFamily {
        match self {
            Self::Ecdsa(_) => KeyFamily::Ec,
            Self::MlDsa => KeyFamily::MlDsa,
            Self::RsaPkcs1(_) | Self::RsaPss { .. } => KeyFamily::Rsa,
            Self::Ed25519 => KeyFamily::Ed25519,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn alg(self) -> HashAlg {
        match self {
            Self::Sha224 => HashAlg::Sha224,
            Self::Sha256 => HashAlg::Sha256,
            Self::Sha384 => HashAlg::Sha384,
            Self::Sha512 => HashAlg::Sha512,
        }
    }

    /// The DER `DigestInfo` that comes before a digest of this hash in a
    /// PKCS#1 v1.5 signature (RFC 8017, section 9.2).
    fn digest_info(self) -> &'static [u8] {
        match self {
            Self::Sha224 => &[
                0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x04, 0x05, 0x00, 0x04, 0x1c,
            ],
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

/// The hash a `CKM_SHA*` value names, as a mechanism parameter gives it, and
/// the MGF1 that goes with it. SHA-1 is only for OAEP.
fn hash_param(mechanism: CK_MECHANISM_TYPE) -> Option<(HashAlg, CK_RSA_PKCS_MGF_TYPE)> {
    match mechanism {
        CKM_SHA_1 => Some((HashAlg::Sha1, CKG_MGF1_SHA1)),
        CKM_SHA224 => Some((HashAlg::Sha224, CKG_MGF1_SHA224)),
        CKM_SHA256 => Some((HashAlg::Sha256, CKG_MGF1_SHA256)),
        CKM_SHA384 => Some((HashAlg::Sha384, CKG_MGF1_SHA384)),
        CKM_SHA512 => Some((HashAlg::Sha512, CKG_MGF1_SHA512)),
        _ => None,
    }
}

fn hash_of(alg: HashAlg) -> Option<Hash> {
    match alg {
        HashAlg::Sha1 => None,
        HashAlg::Sha224 => Some(Hash::Sha224),
        HashAlg::Sha256 => Some(Hash::Sha256),
        HashAlg::Sha384 => Some(Hash::Sha384),
        HashAlg::Sha512 => Some(Hash::Sha512),
    }
}

/// What an encryption or decryption needs besides the key and the data.
enum CryptParams {
    Gcm {
        nonce: Vec<u8>,
        aad: Vec<u8>,
    },
    /// RSAES-OAEP decryption, with a key of `key_len` bytes.
    Oaep {
        hash: HashAlg,
        label: Vec<u8>,
        key_len: usize,
    },
}

struct Crypt {
    decrypt: bool,
    /// The device's handle for the key.
    key: u32,
    params: CryptParams,
    /// What `C_EncryptUpdate` or `C_DecryptUpdate` has taken in. The device
    /// works on a whole message, so the parts wait here for the last call.
    /// They can be data to encrypt, so they are zeroed when dropped, and
    /// given their full room at the first part so that they never move.
    parts: Zeroizing<Vec<u8>>,
    pending_query: bool,
}

struct Module {
    /// The process that initialised the module. A child made by `fork`
    /// inherits the module's memory and its open link, but must not use
    /// either: it would mix its frames with its parent's and share the
    /// parent's login.
    pid: u32,
    /// Where the device is reached, and which device it must be. `None` if
    /// the environment names no device, in which case no token is present.
    device: Option<transport::Device>,
    /// Open while any session exists.
    link: Option<transport::Link>,
    sessions: BTreeMap<CK_SESSION_HANDLE, Session>,
    next_handle: CK_SESSION_HANDLE,
    /// Who the device has logged in on our link. PKCS#11 logins belong to
    /// the token, not to one session.
    login: Option<Role>,
}

static MODULE: Mutex<Option<Module>> = Mutex::new(None);

#[cfg(unix)]
std::thread_local! {
    /// The module's lock, held by the thread that is forking from just before
    /// the fork until just after it, in the parent and in the child.
    static FORKING: std::cell::RefCell<Option<MutexGuard<'static, Option<Module>>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run by `fork` before it copies the process: waits for any other thread to
/// leave the module and holds the lock across the fork. Without this, a child
/// forked while another thread was inside the module would inherit the lock
/// held by a thread it does not have, and wait for it for ever.
#[cfg(unix)]
extern "C" fn before_fork() {
    let guard = MODULE.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = FORKING.try_with(|forking| forking.replace(Some(guard)));
}

/// Run by `fork` after it, in the parent and in the child: lets the lock go.
/// The child's `module()` then drops what it inherited.
#[cfg(unix)]
extern "C" fn after_fork() {
    let _ = FORKING.try_with(|forking| drop(forking.take()));
}

/// Drop only the inherited descriptor immediately, even if the child never
/// calls Cryptoki. Leave all other cleanup to its first module call.
#[cfg(unix)]
extern "C" fn child_after_fork() {
    let _ = FORKING.try_with(|forking| {
        if let Some(mut guard) = forking.take() {
            if let Some(link) = guard.as_mut().and_then(|module| module.link.take()) {
                link.abandon();
            }
        }
    });
}

/// Registers the fork handlers, once in the life of the process. Windows has
/// no `fork`, and nothing to register.
#[cfg(not(unix))]
fn handle_forks() {}

/// Registers the fork handlers, once in the life of the process.
#[cfg(unix)]
fn handle_forks() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: the handlers are plain functions that do not panic. They
        // must outlive the registration: glibc drops a library's handlers
        // when `dlclose` unloads it, and macOS never unloads a library with
        // thread-local storage, which this one has.
        unsafe {
            libc::pthread_atfork(Some(before_fork), Some(after_fork), Some(child_after_fork))
        };
    });
}

fn module() -> MutexGuard<'static, Option<Module>> {
    // Every path that changes the state leaves it consistent before it can
    // fail, so a panic elsewhere cannot leave it broken.
    let mut guard = MODULE.lock().unwrap_or_else(PoisonError::into_inner);
    // In a child made by `fork` the module is not initialised, as PKCS#11
    // has it. What was inherited is let go without a word to the device,
    // so the parent's login and whatever it is in the middle of are left
    // alone.
    if guard
        .as_ref()
        .is_some_and(|module| module.pid != std::process::id())
    {
        if let Some(inherited) = guard.take() {
            inherited.abandon();
        }
    }
    guard
}

/// Runs an entry point, turning a panic into `CKR_GENERAL_ERROR`. A panic is
/// a bug in the module; it must not unwind into the application, and must not
/// take the application down with it. Every entry point goes through here.
///
/// The panic may have come in the middle of an exchange with the device, so
/// the link and the sessions on it are dropped as if the link had failed;
/// the next session opens the link again and resets the device.
fn catch_panics(body: impl FnOnce() -> CK_RV) -> CK_RV {
    match panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(rv) => rv,
        Err(_) => {
            // Dropping the link sends `Reset`, which could fail in turn.
            let _ = panic::catch_unwind(|| {
                if let Some(module) = module().as_mut() {
                    module.link_lost();
                }
            });
            CKR_GENERAL_ERROR
        }
    }
}

/// Runs an entry point's body against the initialised module.
fn run(body: impl FnOnce(&mut Module) -> Result<(), CK_RV>) -> CK_RV {
    match module().as_mut() {
        None => CKR_CRYPTOKI_NOT_INITIALIZED,
        Some(module) => body(module).err().unwrap_or(CKR_OK),
    }
}

fn device_error(code: ErrorCode) -> CK_RV {
    match code {
        ErrorCode::InvalidArgument => CKR_ARGUMENTS_BAD,
        ErrorCode::PinIncorrect => CKR_PIN_INCORRECT,
        ErrorCode::PinLocked => CKR_PIN_LOCKED,
        ErrorCode::PinLength => CKR_PIN_LEN_RANGE,
        ErrorCode::NotLoggedIn => CKR_USER_NOT_LOGGED_IN,
        ErrorCode::AlreadyLoggedIn => CKR_USER_ALREADY_LOGGED_IN,
        ErrorCode::AnotherRoleLoggedIn => CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
        ErrorCode::TokenNotInitialized | ErrorCode::UserPinNotSet => CKR_USER_PIN_NOT_INITIALIZED,
        ErrorCode::Malformed | ErrorCode::Device | ErrorCode::StorageCorrupt => CKR_DEVICE_ERROR,
        ErrorCode::ObjectNotFound => CKR_OBJECT_HANDLE_INVALID,
        ErrorCode::StorageFull => CKR_DEVICE_MEMORY,
        ErrorCode::KeyTypeMismatch => CKR_KEY_TYPE_INCONSISTENT,
        ErrorCode::KeyNotPermitted => CKR_KEY_FUNCTION_NOT_PERMITTED,
        ErrorCode::DecryptFailed => CKR_ENCRYPTED_DATA_INVALID,
        // The module only continues operations it started in the same call,
        // so the device losing one means something went wrong there.
        ErrorCode::NoOperation => CKR_DEVICE_ERROR,
        // Backups go through the `baohsm` tool, not this module.
        ErrorCode::PassphraseIncorrect => CKR_PIN_INCORRECT,
        ErrorCode::NoBackupPassphrase | ErrorCode::TokenNotEmpty => CKR_FUNCTION_FAILED,
        ErrorCode::Unsupported => CKR_FUNCTION_NOT_SUPPORTED,
    }
}

/// A PIN of a length the device could never have accepted is simply wrong.
/// The functions that check a PIN do not list `CKR_PIN_LEN_RANGE`.
fn wrong_length_is_incorrect(code: CK_RV) -> CK_RV {
    if code == CKR_PIN_LEN_RANGE {
        CKR_PIN_INCORRECT
    } else {
        code
    }
}

impl Module {
    /// Lets go of everything without telling the device.
    fn abandon(mut self) {
        if let Some(link) = self.link.take() {
            link.abandon();
        }
    }

    /// The login is over. It is the token's, so every session's operations
    /// end with it, along with anything they were holding.
    fn logged_out(&mut self) {
        self.login = None;
        for state in self.sessions.values_mut() {
            state.found = None;
            state.crypt = None;
            state.sign = None;
        }
    }

    /// The link failed. The device has dropped any login with it, so the
    /// sessions that depended on it are gone too.
    fn link_lost(&mut self) -> CK_RV {
        self.link = None;
        self.login = None;
        if self.sessions.is_empty() {
            CKR_TOKEN_NOT_PRESENT
        } else {
            self.sessions.clear();
            CKR_DEVICE_REMOVED
        }
    }

    /// Sends one request. A device-level refusal comes back as its PKCS#11
    /// code.
    fn call(&mut self, request: &Request) -> Result<Response, CK_RV> {
        match self.exchange(request)? {
            Response::Error(code) => Err(device_error(code)),
            response => Ok(response),
        }
    }

    /// Sends one request and returns the device's answer as it came, a
    /// refusal included.
    fn exchange(&mut self, request: &Request) -> Result<Response, CK_RV> {
        // A request too large to send is the caller's mistake, not a fault
        // on the link, so it must not cost the sessions and the login.
        let body = transport::encode(request).ok_or(CKR_DATA_LEN_RANGE)?;
        let link = match self.link.take() {
            Some(link) => link,
            // No device was named, or none is there, or it is not the one
            // the operator named.
            None => match self.device.as_ref().map(transport::Device::connect) {
                Some(Ok(link)) => link,
                _ => return Err(self.link_lost()),
            },
        };
        let response = match transport::call(&link, &body) {
            Ok(response) => response,
            Err(_) => return Err(self.link_lost()),
        };
        // The module only asks for what the role it believes is logged in
        // may do, so this means the device has lost the login: it restarted,
        // or something else on the port ended it. Believing otherwise would
        // leave the application unable to log in again.
        if response == Response::Error(ErrorCode::NotLoggedIn) {
            self.logged_out();
        }
        // Without sessions there is no login to preserve, and letting go of
        // the link lets other applications reach the device.
        if !self.sessions.is_empty() {
            self.link = Some(link);
        }
        Ok(response)
    }

    fn expect_ok(&mut self, request: &Request) -> Result<(), CK_RV> {
        match self.call(request)? {
            Response::Ok => Ok(()),
            _ => Err(CKR_DEVICE_ERROR),
        }
    }

    fn hello(&mut self) -> Result<HelloInfo, CK_RV> {
        match self.call(&Request::Hello)? {
            Response::Hello(info) => Ok(info),
            _ => Err(CKR_DEVICE_ERROR),
        }
    }

    fn session(&self, handle: CK_SESSION_HANDLE) -> Result<&Session, CK_RV> {
        self.sessions.get(&handle).ok_or(CKR_SESSION_HANDLE_INVALID)
    }

    /// The last session closed. PKCS#11 logs the application out at that
    /// point; closing the link makes the device do the same. An error means
    /// the device was not heard to do so, and may still be logged in.
    fn sessions_ended(&mut self) -> Result<(), CK_RV> {
        self.login = None;
        match self.link.take() {
            Some(link) => link.close().map_err(|_| CKR_DEVICE_ERROR),
            None => Ok(()),
        }
    }
}

fn check_slot(slot_id: CK_SLOT_ID) -> Result<(), CK_RV> {
    if slot_id == SLOT_ID {
        Ok(())
    } else {
        Err(CKR_SLOT_ID_INVALID)
    }
}

/// Copies `text` into a fixed-width field padded with spaces, as PKCS#11
/// requires. Text that does not fit is cut at a character boundary.
fn padded<const N: usize>(text: &str) -> [u8; N] {
    let mut end = text.len().min(N);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut field = [b' '; N];
    field[..end].copy_from_slice(&text.as_bytes()[..end]);
    field
}

// A `CK_ULONG` converts to a `usize` without loss: the module is built for
// 64-bit targets, where a `CK_ULONG`, a C `unsigned long`, is 64 bits on
// Unix and 32 on Windows. The conversions below rest on this. Object
// handles are as wide as a `CK_ULONG`; see `objects::MAX_DEVICE_HANDLE`.
const _: () = assert!(std::mem::size_of::<usize>() == 8);
const _: () = assert!(std::mem::size_of::<CK_ULONG>() <= std::mem::size_of::<usize>());

/// `count` items of `T` from a caller, as a Rust length: `None` if so many
/// would be longer than any allocation can be, which `slice::from_raw_parts`
/// must never be asked for.
pub(crate) fn caller_len<T>(count: CK_ULONG) -> Option<usize> {
    let count = usize::try_from(count).ok()?;
    let bytes = count.checked_mul(std::mem::size_of::<T>())?;
    (bytes <= isize::MAX as usize).then_some(count)
}

/// Kani proof that no length `caller_len` accepts makes a slice longer than
/// an allocation can be, for items of the sizes the module borrows.
#[cfg(kani)]
mod proofs {
    use super::*;

    fn never_too_long<T>() {
        let count: CK_ULONG = kani::any();
        if let Some(len) = caller_len::<T>(count) {
            assert!(len as CK_ULONG == count);
            assert!(
                len.checked_mul(std::mem::size_of::<T>())
                    .is_some_and(|b| b <= isize::MAX as usize)
            );
        } else {
            assert!(
                count
                    .checked_mul(std::mem::size_of::<T>() as CK_ULONG)
                    .is_none_or(|b| b > isize::MAX as CK_ULONG)
            );
        }
    }

    #[kani::proof]
    fn byte_lengths_fit() {
        never_too_long::<u8>();
    }

    #[kani::proof]
    fn attribute_counts_fit() {
        never_too_long::<CK_ATTRIBUTE>();
    }

    #[kani::proof]
    fn handle_counts_fit() {
        never_too_long::<CK_OBJECT_HANDLE>();
    }
}

/// Borrows `count` items the caller passed. A null pointer will do for none
/// at all, as PKCS#11 callers often pass for an empty argument; otherwise it
/// is `CKR_ARGUMENTS_BAD`, as is a count no allocation could hold.
///
/// # Safety
///
/// When `pointer` is not null it must point to `count` readable items that
/// stay alive and unchanged for `'a`.
pub(crate) unsafe fn caller_items<'a, T>(
    pointer: *const T,
    count: CK_ULONG,
) -> Result<&'a [T], CK_RV> {
    let len = caller_len::<T>(count).ok_or(CKR_ARGUMENTS_BAD)?;
    if len == 0 {
        return Ok(&[]);
    }
    if pointer.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: not null, `len` items the caller vouches for, and no longer
    // than an allocation can be.
    Ok(unsafe { slice::from_raw_parts(pointer, len) })
}

/// As [`caller_items`], for items the module is to write.
///
/// # Safety
///
/// When `pointer` is not null it must point to `count` writable items that
/// nothing else uses for `'a`.
pub(crate) unsafe fn caller_items_mut<'a, T>(
    pointer: *mut T,
    count: CK_ULONG,
) -> Result<&'a mut [T], CK_RV> {
    let len = caller_len::<T>(count).ok_or(CKR_ARGUMENTS_BAD)?;
    if len == 0 {
        return Ok(&mut []);
    }
    if pointer.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: as for `caller_items`, and the caller lends them for writing.
    Ok(unsafe { slice::from_raw_parts_mut(pointer, len) })
}

/// Borrows a byte string the caller passed, as [`caller_items`] does.
unsafe fn bytes<'a>(pointer: *const u8, len: CK_ULONG) -> Result<&'a [u8], CK_RV> {
    // SAFETY: forwarded from the caller.
    unsafe { caller_items(pointer, len) }
}

/// Borrows a PIN the caller passed. A null pointer would mean a PIN pad on
/// the device, which it does not have. A PIN longer than any the device
/// takes is refused before a byte of it is read.
unsafe fn pin_bytes<'a>(pointer: *const u8, len: CK_ULONG) -> Result<&'a [u8], CK_RV> {
    if pointer.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    if len > MAX_PIN_LEN as CK_ULONG {
        return Err(CKR_PIN_LEN_RANGE);
    }
    // SAFETY: forwarded from the caller.
    unsafe { bytes(pointer, len) }
}

/// Writes a list through the two-call convention PKCS#11 uses: a null buffer
/// asks for the count, a short buffer gets `CKR_BUFFER_TOO_SMALL`.
unsafe fn write_list<T: Copy>(
    items: &[T],
    buffer: *mut T,
    count: *mut CK_ULONG,
) -> Result<(), CK_RV> {
    if count.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    let needed = items.len() as CK_ULONG;
    // SAFETY: the caller passes a valid count pointer, and a buffer with room
    // for `*count` items when it is not null.
    unsafe {
        if buffer.is_null() {
            *count = needed;
            return Ok(());
        }
        let available = *count;
        *count = needed;
        if available < needed {
            return Err(CKR_BUFFER_TOO_SMALL);
        }
        ptr::copy_nonoverlapping(items.as_ptr(), buffer, items.len());
    }
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn C_GetFunctionList(list: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    catch_panics(|| {
        if list.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // SAFETY: the caller passes a valid pointer. The list is immutable; the
        // mutable pointer type is what the C interface declares.
        unsafe { *list = ptr::addr_of!(generated::FUNCTION_LIST).cast_mut() };
        CKR_OK
    })
}

/// The name every interface the module offers goes by.
const INTERFACE_NAME: &[u8] = b"PKCS 11\0";

/// The interfaces `C_GetInterfaceList` offers, newest first: the first is the
/// one `C_GetInterface` gives when asked for no name or version. Each list
/// begins with its version, as PKCS#11 requires.
struct Interfaces([CK_INTERFACE; 3]);

// SAFETY: the interfaces point only at the name and the function lists, which
// are immutable statics.
unsafe impl Sync for Interfaces {}

const fn interface(list: *const std::os::raw::c_void) -> CK_INTERFACE {
    CK_INTERFACE {
        pInterfaceName: INTERFACE_NAME.as_ptr().cast_mut(),
        pFunctionList: list.cast_mut(),
        flags: 0,
    }
}

static INTERFACES: Interfaces = Interfaces([
    interface(ptr::addr_of!(generated::FUNCTION_LIST_3_2).cast()),
    interface(ptr::addr_of!(generated::FUNCTION_LIST_3_0).cast()),
    interface(ptr::addr_of!(generated::FUNCTION_LIST).cast()),
]);

/// The version at the start of an interface's function list.
fn interface_version(interface: &CK_INTERFACE) -> CK_VERSION {
    // SAFETY: every list in INTERFACES starts with its CK_VERSION.
    unsafe { *interface.pFunctionList.cast::<CK_VERSION>() }
}

#[no_mangle]
pub unsafe extern "C" fn C_GetInterfaceList(
    list: *mut CK_INTERFACE,
    count: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        // SAFETY: forwarded from the caller.
        match unsafe { write_list(&INTERFACES.0, list, count) } {
            Ok(()) => CKR_OK,
            Err(rv) => rv,
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetInterface(
    name: *mut CK_UTF8CHAR,
    version: *mut CK_VERSION,
    interface: *mut *mut CK_INTERFACE,
    flags: CK_FLAGS,
) -> CK_RV {
    catch_panics(|| {
        if interface.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // SAFETY: a name, when there is one, is a NUL-terminated string, and a
        // version, when there is one, points to a CK_VERSION.
        let name = (!name.is_null()).then(|| unsafe { std::ffi::CStr::from_ptr(name.cast()) });
        let version = (!version.is_null()).then(|| unsafe { *version });
        let found = INTERFACES.0.iter().find(|offered| {
            let have = interface_version(offered);
            name.is_none_or(|name| name.to_bytes_with_nul() == INTERFACE_NAME)
                && version.is_none_or(|want| (want.major, want.minor) == (have.major, have.minor))
                && offered.flags & flags == flags
        });
        let Some(found) = found else {
            return CKR_ARGUMENTS_BAD;
        };
        // SAFETY: the caller passes a valid pointer. The interface is
        // immutable; the mutable pointer type is what the C interface declares.
        unsafe { *interface = ptr::from_ref(found).cast_mut() };
        CKR_OK
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Initialize(init_args: *mut std::os::raw::c_void) -> CK_RV {
    catch_panics(|| {
        if !init_args.is_null() {
            // SAFETY: a non-null argument points to a CK_C_INITIALIZE_ARGS.
            let args = unsafe { &*init_args.cast::<CK_C_INITIALIZE_ARGS>() };
            if !args.pReserved.is_null() {
                return CKR_ARGUMENTS_BAD;
            }
            // Each field is copied out before it is looked at: on Windows
            // the structure is packed, and a field may not be aligned.
            let callbacks = [
                { args.CreateMutex }.is_some(),
                { args.DestroyMutex }.is_some(),
                { args.LockMutex }.is_some(),
                { args.UnlockMutex }.is_some(),
            ];
            let any = callbacks.contains(&true);
            if any && callbacks.contains(&false) {
                return CKR_ARGUMENTS_BAD;
            }
            // This module locks with the operating system's primitives and
            // cannot use mutex callbacks supplied by the application.
            if any && args.flags & CKF_OS_LOCKING_OK == 0 {
                return CKR_CANT_LOCK;
            }
        }
        handle_forks();
        let mut guard = module();
        if guard.is_some() {
            return CKR_CRYPTOKI_ALREADY_INITIALIZED;
        }
        *guard = Some(Module {
            pid: std::process::id(),
            device: transport::Device::from_env().ok(),
            link: None,
            sessions: BTreeMap::new(),
            next_handle: 1,
            login: None,
        });
        CKR_OK
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Finalize(reserved: *mut std::os::raw::c_void) -> CK_RV {
    catch_panics(|| {
        if !reserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        // Closing the link logs out on the device. The module is finalised
        // either way; an error says the device was not heard to log out.
        let Some(mut module) = module().take() else {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        };
        module.sessions.clear();
        module.sessions_ended().err().unwrap_or(CKR_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetInfo(info: *mut CK_INFO) -> CK_RV {
    catch_panics(|| {
        run(|_| {
            if info.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let value = CK_INFO {
                cryptokiVersion: generated::FUNCTION_LIST.version,
                manufacturerID: padded(MANUFACTURER),
                flags: 0,
                libraryDescription: padded("baohsm PKCS#11 module"),
                libraryVersion: CK_VERSION {
                    major: env!("CARGO_PKG_VERSION_MAJOR").parse().unwrap_or(0),
                    minor: env!("CARGO_PKG_VERSION_MINOR").parse().unwrap_or(0),
                },
            };
            // SAFETY: the caller passes a valid pointer.
            unsafe { info.write(value) };
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotList(
    token_present: CK_BBOOL,
    slot_list: *mut CK_SLOT_ID,
    count: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            let present = module.hello().is_ok();
            let slots: &[CK_SLOT_ID] = if present || token_present == CK_FALSE {
                &[SLOT_ID]
            } else {
                &[]
            };
            // SAFETY: forwarded from the caller.
            unsafe { write_list(slots, slot_list, count) }
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotInfo(slot_id: CK_SLOT_ID, info: *mut CK_SLOT_INFO) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            check_slot(slot_id)?;
            if info.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let mut flags = CKF_HW_SLOT | CKF_REMOVABLE_DEVICE;
            if module.hello().is_ok() {
                flags |= CKF_TOKEN_PRESENT;
            }
            let value = CK_SLOT_INFO {
                slotDescription: padded("baohsm device"),
                manufacturerID: padded(MANUFACTURER),
                flags,
                hardwareVersion: CK_VERSION { major: 0, minor: 0 },
                firmwareVersion: CK_VERSION { major: 0, minor: 0 },
            };
            // SAFETY: the caller passes a valid pointer.
            unsafe { info.write(value) };
            Ok(())
        })
    })
}

/// The PIN flags for one role, given the flag values for that role.
fn pin_flags(set: bool, tries_left: u8, final_try: CK_FLAGS, locked: CK_FLAGS) -> CK_FLAGS {
    match (set, tries_left) {
        (false, _) => 0,
        (true, 0) => locked,
        (true, 1) => final_try,
        (true, _) => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn C_GetTokenInfo(slot_id: CK_SLOT_ID, info: *mut CK_TOKEN_INFO) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            check_slot(slot_id)?;
            if info.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let device = module.hello()?;
            // A token whose storage cannot be read can do nothing until it is
            // initialised again, which is what an uninitialised token looks
            // like. Reporting an error here would stop tools from getting as
            // far as initialising it.
            let status = match module.exchange(&Request::Status)? {
                Response::Status(info) => info,
                Response::Error(ErrorCode::StorageCorrupt) => StatusInfo {
                    initialized: false,
                    label: String::new(),
                    user_pin_set: false,
                    login: None,
                    user_tries_left: 0,
                    so_tries_left: 0,
                    objects: 0,
                },
                Response::Error(code) => return Err(device_error(code)),
                _ => return Err(CKR_DEVICE_ERROR),
            };

            // A device that cannot keep a secret says so, so that it is never
            // mistaken for a production token. The marker goes in the model and
            // not the label, because applications find their token by label.
            let model = if device.developer {
                format!(
                    "{} (dev)",
                    &device.model[..device.model.floor_char_boundary(10)]
                )
            } else {
                device.model.clone()
            };
            let mut flags = CKF_RNG | CKF_LOGIN_REQUIRED;
            if status.initialized {
                flags |= CKF_TOKEN_INITIALIZED;
            }
            if status.user_pin_set {
                flags |= CKF_USER_PIN_INITIALIZED;
            }
            flags |= pin_flags(
                status.user_pin_set,
                status.user_tries_left,
                CKF_USER_PIN_FINAL_TRY,
                CKF_USER_PIN_LOCKED,
            );
            flags |= pin_flags(
                status.initialized,
                status.so_tries_left,
                CKF_SO_PIN_FINAL_TRY,
                CKF_SO_PIN_LOCKED,
            );
            let read_write = module
                .sessions
                .values()
                .filter(|session| session.read_write)
                .count();
            let value = CK_TOKEN_INFO {
                label: padded(&status.label),
                manufacturerID: padded(MANUFACTURER),
                model: padded(&model),
                serialNumber: padded(&device.serial),
                flags,
                ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
                ulSessionCount: module.sessions.len() as CK_ULONG,
                ulMaxRwSessionCount: CK_EFFECTIVELY_INFINITE,
                ulRwSessionCount: read_write as CK_ULONG,
                ulMaxPinLen: MAX_PIN_LEN as CK_ULONG,
                ulMinPinLen: MIN_PIN_LEN as CK_ULONG,
                ulTotalPublicMemory: UNAVAILABLE,
                ulFreePublicMemory: UNAVAILABLE,
                ulTotalPrivateMemory: UNAVAILABLE,
                ulFreePrivateMemory: UNAVAILABLE,
                hardwareVersion: CK_VERSION { major: 0, minor: 0 },
                firmwareVersion: CK_VERSION {
                    major: device.firmware.major,
                    minor: device.firmware.minor,
                },
                utcTime: padded(""),
            };
            // SAFETY: the caller passes a valid pointer.
            unsafe { info.write(value) };
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetMechanismList(
    slot_id: CK_SLOT_ID,
    mechanism_list: *mut CK_MECHANISM_TYPE,
    count: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|_| {
            check_slot(slot_id)?;
            // SAFETY: forwarded from the caller.
            unsafe { write_list(MECHANISMS, mechanism_list, count) }
        })
    })
}

const MECHANISMS: &[CK_MECHANISM_TYPE] = &[
    CKM_AES_KEY_GEN,
    CKM_AES_GCM,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDSA,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_ML_DSA,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_RSA_PKCS,
    CKM_SHA224_RSA_PKCS,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA384_RSA_PKCS,
    CKM_SHA512_RSA_PKCS,
    CKM_RSA_PKCS_PSS,
    CKM_SHA224_RSA_PKCS_PSS,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384_RSA_PKCS_PSS,
    CKM_SHA512_RSA_PKCS_PSS,
    CKM_RSA_PKCS_OAEP,
    CKM_EC_EDWARDS_KEY_PAIR_GEN,
    CKM_EDDSA,
];

/// The hash a PKCS#1 v1.5 mechanism applies before signing. The outer
/// `None` means the mechanism is not one of those.
fn rsa_pkcs1_hash(mechanism: CK_MECHANISM_TYPE) -> Option<Option<Hash>> {
    match mechanism {
        CKM_RSA_PKCS => Some(None),
        CKM_SHA224_RSA_PKCS => Some(Some(Hash::Sha224)),
        CKM_SHA256_RSA_PKCS => Some(Some(Hash::Sha256)),
        CKM_SHA384_RSA_PKCS => Some(Some(Hash::Sha384)),
        CKM_SHA512_RSA_PKCS => Some(Some(Hash::Sha512)),
        _ => None,
    }
}

/// The hash a PSS mechanism applies before signing. The outer `None` means
/// the mechanism is not one of those.
fn rsa_pss_hash(mechanism: CK_MECHANISM_TYPE) -> Option<Option<Hash>> {
    match mechanism {
        CKM_RSA_PKCS_PSS => Some(None),
        CKM_SHA224_RSA_PKCS_PSS => Some(Some(Hash::Sha224)),
        CKM_SHA256_RSA_PKCS_PSS => Some(Some(Hash::Sha256)),
        CKM_SHA384_RSA_PKCS_PSS => Some(Some(Hash::Sha384)),
        CKM_SHA512_RSA_PKCS_PSS => Some(Some(Hash::Sha512)),
        _ => None,
    }
}

/// RSA modulus lengths the token makes, in bits.
const RSA_MIN_BITS: CK_ULONG = 3072;
const RSA_MAX_BITS: CK_ULONG = 4096;

/// The hash an ECDSA mechanism applies before signing. The outer `None`
/// means the mechanism is not an ECDSA one this module has.
fn ecdsa_hash(mechanism: CK_MECHANISM_TYPE) -> Option<Option<Hash>> {
    match mechanism {
        CKM_ECDSA => Some(None),
        CKM_ECDSA_SHA256 => Some(Some(Hash::Sha256)),
        CKM_ECDSA_SHA384 => Some(Some(Hash::Sha384)),
        CKM_ECDSA_SHA512 => Some(Some(Hash::Sha512)),
        _ => None,
    }
}

#[no_mangle]
pub unsafe extern "C" fn C_GetMechanismInfo(
    slot_id: CK_SLOT_ID,
    mechanism: CK_MECHANISM_TYPE,
    info: *mut CK_MECHANISM_INFO,
) -> CK_RV {
    catch_panics(|| {
        run(|_| {
            check_slot(slot_id)?;
            if info.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let value = match mechanism {
                // Key sizes are in bytes for AES and in bits for the others.
                CKM_AES_KEY_GEN => CK_MECHANISM_INFO {
                    ulMinKeySize: objects::AES_KEY_LEN,
                    ulMaxKeySize: objects::AES_KEY_LEN,
                    flags: CKF_HW | CKF_GENERATE,
                },
                CKM_AES_GCM => CK_MECHANISM_INFO {
                    ulMinKeySize: objects::AES_KEY_LEN,
                    ulMaxKeySize: objects::AES_KEY_LEN,
                    flags: CKF_HW | CKF_ENCRYPT | CKF_DECRYPT,
                },
                // PKCS#11 does not use the key size fields for ML-DSA.
                CKM_ML_DSA_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                    ulMinKeySize: 0,
                    ulMaxKeySize: 0,
                    flags: CKF_HW | CKF_GENERATE_KEY_PAIR,
                },
                CKM_ML_DSA => CK_MECHANISM_INFO {
                    ulMinKeySize: 0,
                    ulMaxKeySize: 0,
                    flags: CKF_HW | CKF_SIGN,
                },
                mechanism if ecdsa_hash(mechanism).is_some() => CK_MECHANISM_INFO {
                    ulMinKeySize: 384,
                    ulMaxKeySize: 521,
                    flags: CKF_HW | CKF_SIGN | CKF_EC_F_P | CKF_EC_NAMEDCURVE | CKF_EC_UNCOMPRESS,
                },
                CKM_RSA_PKCS_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                    ulMinKeySize: RSA_MIN_BITS,
                    ulMaxKeySize: RSA_MAX_BITS,
                    flags: CKF_HW | CKF_GENERATE_KEY_PAIR,
                },
                // PKCS#1 v1.5 is for signatures only: its encryption padding
                // cannot be decrypted safely.
                mechanism
                    if rsa_pkcs1_hash(mechanism).is_some() || rsa_pss_hash(mechanism).is_some() =>
                {
                    CK_MECHANISM_INFO {
                        ulMinKeySize: RSA_MIN_BITS,
                        ulMaxKeySize: RSA_MAX_BITS,
                        flags: CKF_HW | CKF_SIGN,
                    }
                }
                // Encryption is a public-key operation, left to the application.
                CKM_RSA_PKCS_OAEP => CK_MECHANISM_INFO {
                    ulMinKeySize: RSA_MIN_BITS,
                    ulMaxKeySize: RSA_MAX_BITS,
                    flags: CKF_HW | CKF_DECRYPT,
                },
                CKM_EC_EDWARDS_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                    ulMinKeySize: 255,
                    ulMaxKeySize: 255,
                    flags: CKF_HW | CKF_GENERATE_KEY_PAIR,
                },
                CKM_EDDSA => CK_MECHANISM_INFO {
                    ulMinKeySize: 255,
                    ulMaxKeySize: 255,
                    flags: CKF_HW | CKF_SIGN,
                },
                CKM_EC_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                    ulMinKeySize: 384,
                    ulMaxKeySize: 521,
                    flags: CKF_HW
                        | CKF_GENERATE_KEY_PAIR
                        | CKF_EC_F_P
                        | CKF_EC_NAMEDCURVE
                        | CKF_EC_UNCOMPRESS,
                },
                _ => return Err(CKR_MECHANISM_INVALID),
            };
            // SAFETY: the caller passes a valid pointer.
            unsafe { info.write(value) };
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_InitToken(
    slot_id: CK_SLOT_ID,
    pin: *mut CK_UTF8CHAR,
    pin_len: CK_ULONG,
    label: *mut CK_UTF8CHAR,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            check_slot(slot_id)?;
            if !module.sessions.is_empty() {
                return Err(CKR_SESSION_EXISTS);
            }
            // SAFETY: the caller passes the PIN, and a label of exactly 32 bytes
            // padded with spaces.
            let (so_pin, label) = unsafe {
                (
                    pin_bytes(pin, pin_len)?,
                    bytes(label, MAX_LABEL_LEN as CK_ULONG)?,
                )
            };
            let label = std::str::from_utf8(label)
                .map_err(|_| CKR_ARGUMENTS_BAD)?
                .trim_end_matches(' ');
            module.expect_ok(&transport::Wiped(Request::InitToken {
                so_pin: so_pin.to_vec(),
                label: label.into(),
            }))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_InitPIN(
    session: CK_SESSION_HANDLE,
    pin: *mut CK_UTF8CHAR,
    pin_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            module.session(session)?;
            if module.login != Some(Role::SecurityOfficer) {
                return Err(CKR_USER_NOT_LOGGED_IN);
            }
            // SAFETY: the caller passes the PIN.
            let pin = unsafe { pin_bytes(pin, pin_len)? };
            module.expect_ok(&transport::Wiped(Request::InitPin { pin: pin.to_vec() }))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_SetPIN(
    session: CK_SESSION_HANDLE,
    old_pin: *mut CK_UTF8CHAR,
    old_len: CK_ULONG,
    new_pin: *mut CK_UTF8CHAR,
    new_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            if !module.session(session)?.read_write {
                return Err(CKR_SESSION_READ_ONLY);
            }
            if old_pin.is_null() || new_pin.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            // SAFETY: the caller passes both PINs. An old PIN too long to be
            // one is simply wrong.
            let (old, new) = unsafe {
                (
                    pin_bytes(old_pin, old_len).map_err(wrong_length_is_incorrect)?,
                    pin_bytes(new_pin, new_len)?,
                )
            };
            if !(MIN_PIN_LEN..=MAX_PIN_LEN).contains(&new.len()) {
                return Err(CKR_PIN_LEN_RANGE);
            }
            // The new PIN's length is fine, so a length complaint from the device
            // is about the old one.
            module
                .expect_ok(&transport::Wiped(Request::SetPin {
                    old: old.to_vec(),
                    new: new.to_vec(),
                }))
                .map_err(wrong_length_is_incorrect)
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_OpenSession(
    slot_id: CK_SLOT_ID,
    flags: CK_FLAGS,
    _application: *mut std::os::raw::c_void,
    _notify: CK_NOTIFY,
    session: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            check_slot(slot_id)?;
            if session.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            if flags & CKF_SERIAL_SESSION == 0 {
                return Err(CKR_SESSION_PARALLEL_NOT_SUPPORTED);
            }
            let read_write = flags & CKF_RW_SESSION != 0;
            if !read_write && module.login == Some(Role::SecurityOfficer) {
                return Err(CKR_SESSION_READ_WRITE_SO_EXISTS);
            }
            // Confirms a token is there before promising a session on it.
            module.hello()?;
            let handle = module.next_handle;
            module.next_handle += 1;
            module.sessions.insert(
                handle,
                Session {
                    read_write,
                    found: None,
                    crypt: None,
                    sign: None,
                },
            );
            // SAFETY: the caller passes a valid pointer.
            unsafe { session.write(handle) };
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_CloseSession(session: CK_SESSION_HANDLE) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            module
                .sessions
                .remove(&session)
                .ok_or(CKR_SESSION_HANDLE_INVALID)?;
            // The session is closed either way; an error says the device
            // was not heard to log out.
            if module.sessions.is_empty() {
                module.sessions_ended()?;
            }
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_CloseAllSessions(slot_id: CK_SLOT_ID) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            check_slot(slot_id)?;
            module.sessions.clear();
            module.sessions_ended()
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSessionInfo(
    session: CK_SESSION_HANDLE,
    info: *mut CK_SESSION_INFO,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            let read_write = module.session(session)?.read_write;
            if info.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let state = match (module.login, read_write) {
                (None, false) => CKS_RO_PUBLIC_SESSION,
                (None, true) => CKS_RW_PUBLIC_SESSION,
                (Some(Role::User), false) => CKS_RO_USER_FUNCTIONS,
                (Some(Role::User), true) => CKS_RW_USER_FUNCTIONS,
                // No read-only session can exist while the officer is logged in.
                (Some(Role::SecurityOfficer), _) => CKS_RW_SO_FUNCTIONS,
            };
            let value = CK_SESSION_INFO {
                slotID: SLOT_ID,
                state,
                flags: CKF_SERIAL_SESSION | if read_write { CKF_RW_SESSION } else { 0 },
                ulDeviceError: 0,
            };
            // SAFETY: the caller passes a valid pointer.
            unsafe { info.write(value) };
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Login(
    session: CK_SESSION_HANDLE,
    user_type: CK_USER_TYPE,
    pin: *mut CK_UTF8CHAR,
    pin_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            module.session(session)?;
            let role = match user_type {
                CKU_USER => Role::User,
                CKU_SO => Role::SecurityOfficer,
                // Re-authentication for a single operation. No operation exists
                // yet that could ask for it.
                CKU_CONTEXT_SPECIFIC => return Err(CKR_OPERATION_NOT_INITIALIZED),
                _ => return Err(CKR_USER_TYPE_INVALID),
            };
            match module.login {
                Some(current) if current == role => return Err(CKR_USER_ALREADY_LOGGED_IN),
                Some(_) => return Err(CKR_USER_ANOTHER_ALREADY_LOGGED_IN),
                None => {}
            }
            if role == Role::SecurityOfficer && module.sessions.values().any(|s| !s.read_write) {
                return Err(CKR_SESSION_READ_ONLY_EXISTS);
            }
            // SAFETY: the caller passes the PIN.
            let pin = unsafe { pin_bytes(pin, pin_len).map_err(wrong_length_is_incorrect)? };
            module
                .expect_ok(&transport::Wiped(Request::Login {
                    role,
                    pin: pin.to_vec(),
                }))
                .map_err(wrong_length_is_incorrect)?;
            module.login = Some(role);
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Logout(session: CK_SESSION_HANDLE) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            module.session(session)?;
            if module.login.is_none() {
                return Err(CKR_USER_NOT_LOGGED_IN);
            }
            // The module forgets the login whatever the device answers. If
            // the device had lost it already, holding on to it here would
            // leave the application unable to log in or out.
            module.logged_out();
            module.expect_ok(&Request::Logout)
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GenerateRandom(
    session: CK_SESSION_HANDLE,
    random_data: *mut CK_BYTE,
    random_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            module.session(session)?;
            // SAFETY: the caller passes a buffer of `random_len` writable bytes.
            let output = unsafe { caller_items_mut(random_data, random_len)? };
            for chunk in output.chunks_mut(usize::from(MAX_RANDOM)) {
                let request = Request::GetRandom {
                    len: chunk.len() as u16,
                };
                match module.call(&request)? {
                    Response::Random(bytes) if bytes.len() == chunk.len() => {
                        chunk.copy_from_slice(&bytes)
                    }
                    _ => return Err(CKR_DEVICE_ERROR),
                }
            }
            Ok(())
        })
    })
}

impl Module {
    /// Checks that a session may create or destroy keys.
    fn check_can_change_keys(&self, session: CK_SESSION_HANDLE) -> Result<(), CK_RV> {
        if !self.session(session)?.read_write {
            return Err(CKR_SESSION_READ_ONLY);
        }
        if self.login != Some(Role::User) {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        Ok(())
    }

    fn generate(
        &mut self,
        (kind, label, key_id, usage): (KeyKind, String, Vec<u8>, Usage),
    ) -> Result<ObjectInfo, CK_RV> {
        if label.len() > MAX_OBJECT_LABEL_LEN || key_id.len() > MAX_KEY_ID_LEN {
            return Err(CKR_ATTRIBUTE_VALUE_INVALID);
        }
        let request = Request::GenerateKey {
            kind,
            label,
            key_id,
            usage,
        };
        match self.call(&request)? {
            Response::Object(info) if info.kind == kind && objects::plausible(&info) => Ok(info),
            _ => Err(CKR_DEVICE_ERROR),
        }
    }

    /// Asks the device for one object. The answer is not taken on trust: it
    /// must be the object asked for, with fields of the lengths that kind
    /// of key has.
    fn object_info(&mut self, handle: u32) -> Result<ObjectInfo, CK_RV> {
        match self.call(&Request::GetObject { handle })? {
            Response::Object(info) if info.handle == handle && objects::plausible(&info) => {
                Ok(info)
            }
            _ => Err(CKR_DEVICE_ERROR),
        }
    }

    /// Every object the application can see. Keys are hidden until the user
    /// logs in.
    fn visible_objects(&mut self) -> Result<Vec<objects::Object>, CK_RV> {
        if self.login != Some(Role::User) {
            return Ok(Vec::new());
        }
        let started = std::time::Instant::now();
        let Response::ObjectHandles(handles) = self.call(&Request::ListObjects)? else {
            return Err(CKR_DEVICE_ERROR);
        };
        // Each handle costs a request, so a device that lists more than it
        // could hold is not followed.
        if handles.len() > objects::MAX_OBJECTS {
            return Err(CKR_DEVICE_ERROR);
        }
        let mut found = Vec::new();
        for handle in handles {
            // Bound the whole scan as well as each individual exchange.
            if started.elapsed() >= std::time::Duration::from_secs(30) {
                return Err(CKR_DEVICE_ERROR);
            }
            found.extend(objects::objects_of(self.object_info(handle)?));
        }
        Ok(found)
    }

    /// The object behind a handle the application passed.
    fn object(&mut self, handle: CK_OBJECT_HANDLE) -> Result<objects::Object, CK_RV> {
        // To an application that has not logged in, the keys do not exist.
        if self.login != Some(Role::User) {
            return Err(CKR_OBJECT_HANDLE_INVALID);
        }
        let (device, public) = objects::device_handle(handle).ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        let info = self.object_info(device)?;
        objects::Object::resolve(info, public).ok_or(CKR_OBJECT_HANDLE_INVALID)
    }
}

/// Reads the mechanism type from a mechanism argument.
unsafe fn mechanism_type(mechanism: *mut CK_MECHANISM) -> Result<CK_MECHANISM_TYPE, CK_RV> {
    if mechanism.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: the caller passes a valid mechanism.
    Ok(unsafe { (*mechanism).mechanism })
}

#[no_mangle]
pub unsafe extern "C" fn C_GenerateKey(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
    key: *mut CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            module.session(session)?;
            // SAFETY: forwarded from the caller.
            let (mechanism, template) = unsafe {
                (
                    mechanism_type(mechanism)?,
                    objects::template(template, count)?,
                )
            };
            if key.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            if mechanism != CKM_AES_KEY_GEN {
                return Err(CKR_MECHANISM_INVALID);
            }
            let spec = objects::Spec::parse(&template, objects::Class::Secret)?.aes()?;
            module.check_can_change_keys(session)?;
            let info = module.generate(spec)?;
            // SAFETY: the caller passes a valid pointer.
            unsafe { key.write(objects::handle(info.handle, objects::Class::Secret)) };
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GenerateKeyPair(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    public_template: *mut CK_ATTRIBUTE,
    public_count: CK_ULONG,
    private_template: *mut CK_ATTRIBUTE,
    private_count: CK_ULONG,
    public_key: *mut CK_OBJECT_HANDLE,
    private_key: *mut CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            module.session(session)?;
            // SAFETY: forwarded from the caller.
            let (mechanism, public, private) = unsafe {
                (
                    mechanism_type(mechanism)?,
                    objects::template(public_template, public_count)?,
                    objects::template(private_template, private_count)?,
                )
            };
            if public_key.is_null() || private_key.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let build = match mechanism {
                CKM_EC_KEY_PAIR_GEN => objects::Spec::ec_pair,
                CKM_ML_DSA_KEY_PAIR_GEN => objects::Spec::ml_dsa_pair,
                CKM_RSA_PKCS_KEY_PAIR_GEN => objects::Spec::rsa_pair,
                CKM_EC_EDWARDS_KEY_PAIR_GEN => objects::Spec::ed25519_pair,
                _ => return Err(CKR_MECHANISM_INVALID),
            };
            let spec = build(
                objects::Spec::parse(&public, objects::Class::Public)?,
                objects::Spec::parse(&private, objects::Class::Private)?,
            )?;
            module.check_can_change_keys(session)?;
            let info = module.generate(spec)?;
            // SAFETY: the caller passes valid pointers.
            unsafe {
                public_key.write(objects::handle(info.handle, objects::Class::Public));
                private_key.write(objects::handle(info.handle, objects::Class::Private));
            }
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_DestroyObject(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            module.session(session)?;
            let target = module.object(object)?;
            module.check_can_change_keys(session)?;
            // The public half is a view of the pair. Destroying it would destroy
            // the private key with it, which nobody asking to delete a public
            // key expects.
            if target.class == objects::Class::Public {
                return Err(CKR_ACTION_PROHIBITED);
            }
            module.expect_ok(&Request::DestroyObject {
                handle: target.info.handle,
            })
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetAttributeValue(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            module.session(session)?;
            let target = module.object(object)?;
            // SAFETY: the caller passes `count` attributes.
            let attributes = unsafe { caller_items_mut(template, count)? };
            // Every attribute is attempted. If any fails, one of the failures is
            // reported and the failed entries have their length set to "unknown".
            let mut result = Ok(());
            for attribute in attributes {
                let value = match target.attribute(attribute.type_) {
                    objects::Value::Bytes(value) => value,
                    objects::Value::Sensitive => {
                        attribute.ulValueLen = UNAVAILABLE;
                        result = Err(CKR_ATTRIBUTE_SENSITIVE);
                        continue;
                    }
                    objects::Value::Absent => {
                        attribute.ulValueLen = UNAVAILABLE;
                        result = Err(CKR_ATTRIBUTE_TYPE_INVALID);
                        continue;
                    }
                };
                if attribute.pValue.is_null() {
                    attribute.ulValueLen = value.len() as CK_ULONG;
                } else if (attribute.ulValueLen as usize) < value.len() {
                    attribute.ulValueLen = UNAVAILABLE;
                    result = Err(CKR_BUFFER_TOO_SMALL);
                } else {
                    // SAFETY: the caller's buffer holds at least `ulValueLen`
                    // bytes, which is enough.
                    unsafe {
                        ptr::copy_nonoverlapping(
                            value.as_ptr(),
                            attribute.pValue.cast(),
                            value.len(),
                        )
                    };
                    attribute.ulValueLen = value.len() as CK_ULONG;
                }
            }
            result
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjectsInit(
    session: CK_SESSION_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            if module.session(session)?.found.is_some() {
                return Err(CKR_OPERATION_ACTIVE);
            }
            // SAFETY: forwarded from the caller.
            let template = unsafe { objects::template(template, count)? };
            let mut found: Vec<CK_OBJECT_HANDLE> = module
                .visible_objects()?
                .iter()
                .filter(|object| object.matches(&template))
                .map(objects::Object::handle)
                .collect();
            // Handed out from the end.
            found.reverse();
            // The device call can end every session if the link fails, so the
            // session is looked up again.
            module
                .sessions
                .get_mut(&session)
                .ok_or(CKR_SESSION_HANDLE_INVALID)?
                .found = Some(found);
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjects(
    session: CK_SESSION_HANDLE,
    object: *mut CK_OBJECT_HANDLE,
    max_count: CK_ULONG,
    count: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            let session = module
                .sessions
                .get_mut(&session)
                .ok_or(CKR_SESSION_HANDLE_INVALID)?;
            let found = session
                .found
                .as_mut()
                .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
            if count.is_null() || (object.is_null() && max_count > 0) {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let mut written = 0;
            while written < max_count as usize {
                let Some(handle) = found.pop() else { break };
                // SAFETY: the caller's buffer has room for `max_count` handles.
                unsafe { object.add(written).write(handle) };
                written += 1;
            }
            // SAFETY: the caller passes a valid pointer.
            unsafe { count.write(written as CK_ULONG) };
            Ok(())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjectsFinal(session: CK_SESSION_HANDLE) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            module
                .sessions
                .get_mut(&session)
                .ok_or(CKR_SESSION_HANDLE_INVALID)?
                .found
                .take()
                .map(|_| ())
                .ok_or(CKR_OPERATION_NOT_INITIALIZED)
        })
    })
}

/// `CK_GCM_PARAMS` as the first PKCS#11 2.40 headers declared it, without
/// `ulIvBits`. Applications built against those headers still pass this
/// shape, and the two are told apart by size. On Windows the PKCS#11
/// headers pack every structure to one byte, as cryptoki-sys does for
/// `CK_GCM_PARAMS`; unpacked, this one would be 32 bytes there, the size of
/// `CK_GCM_PARAMS`, and never be told apart from it.
#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
struct LegacyGcmParams {
    pIv: *mut CK_BYTE,
    ulIvLen: CK_ULONG,
    pAAD: *mut CK_BYTE,
    ulAADLen: CK_ULONG,
    ulTagBits: CK_ULONG,
}

/// Reads the nonce and additional data from an AES-GCM mechanism.
unsafe fn gcm_params(mechanism: &CK_MECHANISM) -> Result<(Vec<u8>, Vec<u8>), CK_RV> {
    let invalid = CKR_MECHANISM_PARAM_INVALID;
    if mechanism.pParameter.is_null() {
        return Err(invalid);
    }
    let size = mechanism.ulParameterLen as usize;
    // SAFETY: the caller passes a parameter of the size it states, and the
    // size says which of the two layouts it is.
    let (iv, iv_len, aad, aad_len, tag_bits) = unsafe {
        if size == std::mem::size_of::<CK_GCM_PARAMS>() {
            let params = &*mechanism.pParameter.cast::<CK_GCM_PARAMS>();
            (
                params.pIv,
                params.ulIvLen,
                params.pAAD,
                params.ulAADLen,
                params.ulTagBits,
            )
        } else if size == std::mem::size_of::<LegacyGcmParams>() {
            let params = &*mechanism.pParameter.cast::<LegacyGcmParams>();
            (
                params.pIv,
                params.ulIvLen,
                params.pAAD,
                params.ulAADLen,
                params.ulTagBits,
            )
        } else {
            return Err(invalid);
        }
    };
    // The device takes one nonce length and never truncates the tag.
    if iv.is_null()
        || iv_len as usize != GCM_NONCE_LEN
        || tag_bits as usize != GCM_TAG_LEN * 8
        || aad_len as usize > MAX_AAD_LEN
        || (aad.is_null() && aad_len != 0)
    {
        return Err(invalid);
    }
    // SAFETY: the caller passes buffers of the lengths it states.
    unsafe {
        let nonce = slice::from_raw_parts(iv, iv_len as usize).to_vec();
        let aad = if aad_len == 0 {
            Vec::new()
        } else {
            slice::from_raw_parts(aad, aad_len as usize).to_vec()
        };
        Ok((nonce, aad))
    }
}

/// Reads the hash and the label from an OAEP mechanism. MGF1 must use the
/// same hash.
unsafe fn oaep_params(mechanism: &CK_MECHANISM) -> Result<(HashAlg, Vec<u8>), CK_RV> {
    let invalid = CKR_MECHANISM_PARAM_INVALID;
    if mechanism.pParameter.is_null()
        || mechanism.ulParameterLen as usize != std::mem::size_of::<CK_RSA_PKCS_OAEP_PARAMS>()
    {
        return Err(invalid);
    }
    // SAFETY: the caller passes a parameter of the size it states.
    let params = unsafe { &*mechanism.pParameter.cast::<CK_RSA_PKCS_OAEP_PARAMS>() };
    let (hash, mgf) = hash_param(params.hashAlg).ok_or(invalid)?;
    let len = params.ulSourceDataLen as usize;
    // The label is the source data. A caller without one may leave the
    // source unset.
    let source_ok = params.source == CKZ_DATA_SPECIFIED || (params.source == 0 && len == 0);
    if params.mgf != mgf
        || !source_ok
        || len > MAX_OAEP_LABEL_LEN
        || (params.pSourceData.is_null() && len != 0)
    {
        return Err(invalid);
    }
    let label = if len == 0 {
        Vec::new()
    } else {
        // SAFETY: the caller passes a label of the length it states.
        unsafe { slice::from_raw_parts(params.pSourceData.cast::<u8>(), len).to_vec() }
    };
    Ok((hash, label))
}

/// Sets up an encryption or decryption on a session.
unsafe fn crypt_init(
    module: &mut Module,
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
    decrypt: bool,
) -> Result<(), CK_RV> {
    if module.session(session)?.crypt.is_some() {
        return Err(CKR_OPERATION_ACTIVE);
    }
    if mechanism.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: the caller passes a valid mechanism.
    let mechanism = unsafe { &*mechanism };
    let mut params = match mechanism.mechanism {
        CKM_AES_GCM => {
            // SAFETY: forwarded from the caller.
            let (nonce, aad) = unsafe { gcm_params(mechanism)? };
            CryptParams::Gcm { nonce, aad }
        }
        // Encrypting with an RSA public key is left to the application.
        CKM_RSA_PKCS_OAEP if decrypt => {
            // SAFETY: forwarded from the caller.
            let (hash, label) = unsafe { oaep_params(mechanism)? };
            CryptParams::Oaep {
                hash,
                label,
                key_len: 0,
            }
        }
        _ => return Err(CKR_MECHANISM_INVALID),
    };
    if module.login != Some(Role::User) {
        return Err(CKR_USER_NOT_LOGGED_IN);
    }
    let object = module.object(key).map_err(|code| match code {
        CKR_OBJECT_HANDLE_INVALID => CKR_KEY_HANDLE_INVALID,
        code => code,
    })?;
    let fits = match &mut params {
        CryptParams::Gcm { .. } => object.class == objects::Class::Secret,
        CryptParams::Oaep { key_len, .. } => {
            *key_len = object.info.public.len();
            object.class == objects::Class::Private && object.info.kind.family() == KeyFamily::Rsa
        }
    };
    if !fits {
        return Err(CKR_KEY_TYPE_INCONSISTENT);
    }
    let usage = object.info.usage;
    if !(if decrypt {
        usage.decrypt
    } else {
        usage.encrypt
    }) {
        return Err(CKR_KEY_FUNCTION_NOT_PERMITTED);
    }
    // The device call can end every session if the link fails, so the
    // session is looked up again.
    module
        .sessions
        .get_mut(&session)
        .ok_or(CKR_SESSION_HANDLE_INVALID)?
        .crypt = Some(Crypt {
        decrypt,
        key: object.info.handle,
        params,
        parts: Zeroizing::new(Vec::new()),
        pending_query: false,
    });
    Ok(())
}

/// Runs the encryption or decryption a session has set up, in one call.
///
/// Asking for the output length, or passing a buffer that is too small,
/// leaves the operation in place for another try. Anything else ends it.
/// Runs an encryption or decryption. `input` is the data of a single call,
/// or `None` to use what the update calls collected.
unsafe fn crypt(
    module: &mut Module,
    session: CK_SESSION_HANDLE,
    input: Option<(*mut CK_BYTE, CK_ULONG)>,
    output: *mut CK_BYTE,
    output_len: *mut CK_ULONG,
    decrypt: bool,
) -> Result<(), CK_RV> {
    let state = module
        .sessions
        .get_mut(&session)
        .ok_or(CKR_SESSION_HANDLE_INVALID)?;
    let crypt = match state.crypt.as_ref() {
        Some(crypt) if crypt.decrypt == decrypt => crypt,
        _ => return Err(CKR_OPERATION_NOT_INITIALIZED),
    };
    // Never authenticate a truncated message after a length-only update.
    if input.is_none() && crypt.pending_query {
        state.crypt = None;
        return Err(CKR_ARGUMENTS_BAD);
    }
    let input_len = match input {
        Some((_, len)) => len as usize,
        None => crypt.parts.len(),
    };
    // The length of the output, or for OAEP the most it can be. `None`
    // means no input of this length can be right, and then no length is
    // offered for the output: the call fails with the input's error.
    let limit = MAX_CRYPT_LEN + if decrypt { GCM_TAG_LEN } else { 0 };
    let needed = match &crypt.params {
        CryptParams::Gcm { .. } if decrypt => input_len.checked_sub(GCM_TAG_LEN),
        CryptParams::Gcm { .. } => input_len.checked_add(GCM_TAG_LEN),
        CryptParams::Oaep { hash, key_len, .. } => (input_len == *key_len)
            .then(|| key_len.checked_sub(2 * hash.output_len() + 2))
            .flatten(),
    }
    .filter(|_| input_len <= limit);
    if let (Some(needed), false) = (needed, output_len.is_null()) {
        // SAFETY: the caller passes a valid length pointer.
        let available = unsafe { output_len.read() } as usize;
        if output.is_null() || available < needed {
            // SAFETY: as above.
            unsafe { output_len.write(needed as CK_ULONG) };
            return if output.is_null() {
                Ok(())
            } else {
                Err(CKR_BUFFER_TOO_SMALL)
            };
        }
    }

    let Some(Crypt {
        key,
        params,
        mut parts,
        ..
    }) = state.crypt.take()
    else {
        return Err(CKR_OPERATION_NOT_INITIALIZED);
    };
    if output_len.is_null() || matches!(input, Some((data, len)) if data.is_null() && len != 0) {
        return Err(CKR_ARGUMENTS_BAD);
    }
    let too_long = if decrypt {
        CKR_ENCRYPTED_DATA_LEN_RANGE
    } else {
        CKR_DATA_LEN_RANGE
    };
    let needed = needed.ok_or(too_long)?;
    let data = match input {
        // Moved out, not copied; the request zeroes it.
        None => std::mem::take(&mut *parts),
        Some((_, 0)) => Vec::new(),
        // SAFETY: the caller passes `input_len` readable bytes.
        Some((data, _)) => unsafe { slice::from_raw_parts(data, input_len).to_vec() },
    };
    let (request, exact) = match params {
        CryptParams::Gcm { nonce, aad } if decrypt => (
            Request::AesGcmDecrypt {
                handle: key,
                nonce,
                aad,
                ciphertext: data,
            },
            true,
        ),
        CryptParams::Gcm { nonce, aad } => (
            Request::AesGcmEncrypt {
                handle: key,
                nonce,
                aad,
                plaintext: data,
            },
            true,
        ),
        CryptParams::Oaep { hash, label, .. } => (
            Request::RsaOaepDecrypt {
                handle: key,
                hash,
                label,
                ciphertext: data,
            },
            false,
        ),
    };
    // The request may hold data to encrypt and the answer what was
    // decrypted, so both are zeroed once they have been used.
    let request = transport::Wiped(request);
    let result = match module.call(&request) {
        Ok(Response::Data(result))
            if result.len() == needed || (!exact && result.len() < needed) =>
        {
            Zeroizing::new(result)
        }
        Ok(_) => return Err(CKR_DEVICE_ERROR),
        // The device refuses a ciphertext that cannot be right as invalid.
        Err(CKR_ARGUMENTS_BAD) if !exact => return Err(CKR_ENCRYPTED_DATA_INVALID),
        Err(code) => return Err(code),
    };
    // SAFETY: the buffer was checked above to hold `needed` bytes, and the
    // result is no longer.
    unsafe {
        ptr::copy_nonoverlapping(result.as_ptr(), output, result.len());
        output_len.write(result.len() as CK_ULONG);
    }
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn C_EncryptInit(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        // SAFETY: forwarded from the caller.
        run(|module| unsafe { crypt_init(module, session, mechanism, key, false) })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Encrypt(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: CK_ULONG,
    encrypted: *mut CK_BYTE,
    encrypted_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        // SAFETY: forwarded from the caller.
        run(|module| unsafe {
            crypt(
                module,
                session,
                Some((data, data_len)),
                encrypted,
                encrypted_len,
                false,
            )
        })
    })
}

/// Takes the next part of the data. Nothing comes out until the last call,
/// because AES-GCM on the device works on a whole message. A failure ends the
/// operation.
unsafe fn crypt_update(
    module: &mut Module,
    session: CK_SESSION_HANDLE,
    part: *mut CK_BYTE,
    part_len: CK_ULONG,
    output: *mut CK_BYTE,
    output_len: *mut CK_ULONG,
    decrypt: bool,
) -> Result<(), CK_RV> {
    let state = module
        .sessions
        .get_mut(&session)
        .ok_or(CKR_SESSION_HANDLE_INVALID)?;
    let crypt = match state.crypt.as_mut() {
        Some(crypt) if crypt.decrypt == decrypt => crypt,
        _ => return Err(CKR_OPERATION_NOT_INITIALIZED),
    };
    let limit = MAX_CRYPT_LEN + if decrypt { GCM_TAG_LEN } else { 0 };
    let result = if matches!(crypt.params, CryptParams::Oaep { .. }) {
        // OAEP decrypts one ciphertext in one call.
        Err(CKR_FUNCTION_NOT_SUPPORTED)
    } else if output_len.is_null() || (part.is_null() && part_len != 0) {
        Err(CKR_ARGUMENTS_BAD)
    } else if !matches!(
        crypt.parts.len().checked_add(part_len as usize),
        Some(total) if total <= limit
    ) {
        // Checked before the part is touched: a length that is too large,
        // or large enough to wrap the sum, must not be read from.
        Err(if decrypt {
            CKR_ENCRYPTED_DATA_LEN_RANGE
        } else {
            CKR_DATA_LEN_RANGE
        })
    } else if output.is_null() {
        crypt.pending_query |= part_len != 0;
        // SAFETY: the caller passes a valid length pointer.
        unsafe { output_len.write(0) };
        Ok(())
    } else {
        if part_len != 0 {
            crypt.pending_query = false;
            if crypt.parts.capacity() < limit {
                crypt.parts.reserve_exact(limit);
            }
            // SAFETY: the caller passes `part_len` readable bytes.
            crypt
                .parts
                .extend_from_slice(unsafe { slice::from_raw_parts(part, part_len as usize) });
        }
        // SAFETY: the caller passes a valid length pointer.
        unsafe { output_len.write(0) };
        Ok(())
    };
    if result.is_err() {
        state.crypt = None;
    }
    result
}

#[no_mangle]
pub unsafe extern "C" fn C_EncryptUpdate(
    session: CK_SESSION_HANDLE,
    part: *mut CK_BYTE,
    part_len: CK_ULONG,
    encrypted: *mut CK_BYTE,
    encrypted_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        // SAFETY: forwarded from the caller.
        run(|module| unsafe {
            crypt_update(
                module,
                session,
                part,
                part_len,
                encrypted,
                encrypted_len,
                false,
            )
        })
    })
}

/// Encrypts what `C_EncryptUpdate` took in. The answer is the ciphertext
/// followed by the tag.
#[no_mangle]
pub unsafe extern "C" fn C_EncryptFinal(
    session: CK_SESSION_HANDLE,
    encrypted: *mut CK_BYTE,
    encrypted_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        // SAFETY: forwarded from the caller.
        run(|module| unsafe { crypt(module, session, None, encrypted, encrypted_len, false) })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_DecryptInit(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        // SAFETY: forwarded from the caller.
        run(|module| unsafe { crypt_init(module, session, mechanism, key, true) })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Decrypt(
    session: CK_SESSION_HANDLE,
    encrypted: *mut CK_BYTE,
    encrypted_len: CK_ULONG,
    data: *mut CK_BYTE,
    data_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        // SAFETY: forwarded from the caller.
        run(|module| unsafe {
            crypt(
                module,
                session,
                Some((encrypted, encrypted_len)),
                data,
                data_len,
                true,
            )
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_DecryptUpdate(
    session: CK_SESSION_HANDLE,
    encrypted: *mut CK_BYTE,
    encrypted_len: CK_ULONG,
    part: *mut CK_BYTE,
    part_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        // SAFETY: forwarded from the caller.
        run(|module| unsafe {
            crypt_update(
                module,
                session,
                encrypted,
                encrypted_len,
                part,
                part_len,
                true,
            )
        })
    })
}

/// Decrypts what `C_DecryptUpdate` took in, which ends with the tag. No
/// plaintext is given out before the tag has been checked.
#[no_mangle]
pub unsafe extern "C" fn C_DecryptFinal(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        // SAFETY: forwarded from the caller.
        run(|module| unsafe { crypt(module, session, None, data, data_len, true) })
    })
}

/// Reads the context string from an ML-DSA mechanism. The parameter is
/// optional; without it the context is empty.
unsafe fn ml_dsa_context(mechanism: &CK_MECHANISM) -> Result<Vec<u8>, CK_RV> {
    let invalid = CKR_MECHANISM_PARAM_INVALID;
    if mechanism.pParameter.is_null() {
        return if mechanism.ulParameterLen == 0 {
            Ok(Vec::new())
        } else {
            Err(invalid)
        };
    }
    if mechanism.ulParameterLen as usize != std::mem::size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() {
        return Err(invalid);
    }
    // SAFETY: the caller passes a parameter of the size it states.
    let params = unsafe { &*mechanism.pParameter.cast::<CK_SIGN_ADDITIONAL_CONTEXT>() };
    // The device always mixes in fresh randomness. A caller that insists on
    // deterministic signatures cannot have them.
    if params.hedgeVariant != CKH_HEDGE_PREFERRED && params.hedgeVariant != CKH_HEDGE_REQUIRED {
        return Err(invalid);
    }
    let len = params.ulContextLen as usize;
    if len > MAX_ML_DSA_CONTEXT_LEN || (params.pContext.is_null() && len != 0) {
        return Err(invalid);
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    // SAFETY: the caller passes a context of the length it states.
    Ok(unsafe { slice::from_raw_parts(params.pContext, len).to_vec() })
}

/// Reads a PSS mechanism's parameters. A mechanism that hashes first must
/// name its own hash, and MGF1 must use the same one.
unsafe fn pss_params(
    mechanism: &CK_MECHANISM,
    hash_first: Option<Hash>,
) -> Result<(Hash, u16), CK_RV> {
    let invalid = CKR_MECHANISM_PARAM_INVALID;
    if mechanism.pParameter.is_null()
        || mechanism.ulParameterLen as usize != std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>()
    {
        return Err(invalid);
    }
    // SAFETY: the caller passes a parameter of the size it states.
    let params = unsafe { &*mechanism.pParameter.cast::<CK_RSA_PKCS_PSS_PARAMS>() };
    let (alg, mgf) = hash_param(params.hashAlg).ok_or(invalid)?;
    let hash = hash_of(alg).ok_or(invalid)?;
    if params.mgf != mgf || hash_first.is_some_and(|first| first != hash) {
        return Err(invalid);
    }
    let salt_len = u16::try_from(params.sLen).map_err(|_| invalid)?;
    Ok((hash, salt_len))
}

/// Checks an EdDSA mechanism's parameters. The parameter is optional; with
/// it, only Ed25519 in its pure form, without a context, is accepted.
unsafe fn eddsa_params(mechanism: &CK_MECHANISM) -> Result<(), CK_RV> {
    let invalid = CKR_MECHANISM_PARAM_INVALID;
    if mechanism.pParameter.is_null() {
        return if mechanism.ulParameterLen == 0 {
            Ok(())
        } else {
            Err(invalid)
        };
    }
    if mechanism.ulParameterLen as usize != std::mem::size_of::<CK_EDDSA_PARAMS>() {
        return Err(invalid);
    }
    // SAFETY: the caller passes a parameter of the size it states.
    let params = unsafe { &*mechanism.pParameter.cast::<CK_EDDSA_PARAMS>() };
    if params.phFlag != CK_FALSE || params.ulContextDataLen != 0 {
        return Err(invalid);
    }
    Ok(())
}

/// The scheme a signing mechanism names, and the ML-DSA context if it is
/// ML-DSA.
unsafe fn sign_scheme(mechanism: &CK_MECHANISM) -> Result<(Scheme, Option<Vec<u8>>), CK_RV> {
    let none_given = mechanism.pParameter.is_null() && mechanism.ulParameterLen == 0;
    let kind = mechanism.mechanism;
    if let Some(hash) = ecdsa_hash(kind) {
        return Ok((Scheme::Ecdsa(hash), None));
    }
    if let Some(hash) = rsa_pkcs1_hash(kind) {
        if !none_given {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
        return Ok((Scheme::RsaPkcs1(hash), None));
    }
    if let Some(hash_first) = rsa_pss_hash(kind) {
        // SAFETY: forwarded from the caller.
        let (hash, salt_len) = unsafe { pss_params(mechanism, hash_first)? };
        let scheme = Scheme::RsaPss {
            hash,
            salt_len,
            prehashed: hash_first.is_none(),
        };
        return Ok((scheme, None));
    }
    match kind {
        // SAFETY: forwarded from the caller.
        CKM_ML_DSA => Ok((Scheme::MlDsa, Some(unsafe { ml_dsa_context(mechanism)? }))),
        CKM_EDDSA => {
            // SAFETY: forwarded from the caller.
            unsafe { eddsa_params(mechanism)? };
            Ok((Scheme::Ed25519, None))
        }
        _ => Err(CKR_MECHANISM_INVALID),
    }
}

/// Length of the signatures a key of this kind makes, in bytes.
fn signature_len(kind: KeyKind) -> Option<usize> {
    match kind {
        KeyKind::EcP384 => Some(96),
        KeyKind::EcP521 => Some(132),
        KeyKind::MlDsa44 => Some(2420),
        KeyKind::MlDsa65 => Some(3309),
        KeyKind::MlDsa87 => Some(4627),
        KeyKind::Rsa3072 => Some(384),
        KeyKind::Rsa4096 => Some(512),
        KeyKind::Ed25519 => Some(64),
        KeyKind::Aes256 | KeyKind::RetiredEcP256 => None,
    }
}

#[no_mangle]
pub unsafe extern "C" fn C_SignInit(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            if module.session(session)?.sign.is_some() {
                return Err(CKR_OPERATION_ACTIVE);
            }
            if mechanism.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            // SAFETY: the caller passes a valid mechanism.
            let mechanism = unsafe { &*mechanism };
            // SAFETY: forwarded from the caller.
            let (scheme, context) = unsafe { sign_scheme(mechanism)? };
            if module.login != Some(Role::User) {
                return Err(CKR_USER_NOT_LOGGED_IN);
            }
            let object = module.object(key).map_err(|code| match code {
                CKR_OBJECT_HANDLE_INVALID => CKR_KEY_HANDLE_INVALID,
                code => code,
            })?;
            // Only a private key signs, and only with its own algorithm.
            if object.class != objects::Class::Private {
                return Err(CKR_KEY_TYPE_INCONSISTENT);
            }
            if object.info.kind.family() != scheme.family() {
                return Err(CKR_KEY_TYPE_INCONSISTENT);
            }
            let signature_len = signature_len(object.info.kind).ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
            // The salt has to fit beside the hash in the encoded message.
            if let Scheme::RsaPss { hash, salt_len, .. } = scheme {
                if usize::from(salt_len) + hash.alg().output_len() + 2 > signature_len {
                    return Err(CKR_MECHANISM_PARAM_INVALID);
                }
            }
            if !object.info.usage.sign {
                return Err(CKR_KEY_FUNCTION_NOT_PERMITTED);
            }
            let parts = match context {
                Some(context) => Parts::Mu(MlDsaMu::new(&object.info.public, &context)),
                None => Parts::None,
            };
            // The device call can end every session if the link fails, so the
            // session is looked up again.
            module
                .sessions
                .get_mut(&session)
                .ok_or(CKR_SESSION_HANDLE_INVALID)?
                .sign = Some(Sign {
                key: object.info.handle,
                signature_len,
                scheme,
                parts,
            });
            Ok(())
        })
    })
}

/// Whether the caller's buffer can take a signature of `needed` bytes. When
/// it cannot, or the caller only asked for the length, the length is written
/// and the answer to return is given as the error or as `Ok(false)`; the
/// operation stays in place for another try.
///
/// # Safety
///
/// `signature_len`, when not null, must point to a length the caller owns.
unsafe fn room_for(
    signature: *mut CK_BYTE,
    signature_len: *mut CK_ULONG,
    needed: usize,
) -> Result<bool, CK_RV> {
    if signature_len.is_null() {
        return Ok(true);
    }
    // SAFETY: the caller passes a valid length pointer.
    let available = unsafe { signature_len.read() } as usize;
    if signature.is_null() || available < needed {
        // SAFETY: as above.
        unsafe { signature_len.write(needed as CK_ULONG) };
        return if signature.is_null() {
            Ok(false)
        } else {
            Err(CKR_BUFFER_TOO_SMALL)
        };
    }
    Ok(true)
}

impl Module {
    /// Has the device sign what the operation has taken in.
    fn finish_signature(&mut self, sign: Sign) -> Result<Vec<u8>, CK_RV> {
        let Sign {
            key,
            signature_len,
            scheme,
            parts,
            ..
        } = sign;
        // A mechanism that hashes first signs the hash of what it took in,
        // which with nothing taken in is the hash of the empty message.
        let data = match (scheme.hash_first(), parts) {
            (Some(_), Parts::Hash(hasher)) => Some(hasher.finish()),
            (Some(hash), _) => Some(Hasher::new(hash).finish()),
            (None, Parts::Message(data)) => Some(data),
            (None, Parts::Mu(mu)) => Some(mu.finish()),
            (None, _) => None,
        };
        let request = match (scheme, data) {
            (Scheme::Ecdsa(_), Some(digest)) => Request::EcdsaSign {
                handle: key,
                digest,
            },
            (Scheme::MlDsa, Some(mu)) => Request::MlDsaSignMu { handle: key, mu },
            (Scheme::MlDsa, None) => return Err(CKR_GENERAL_ERROR),
            (Scheme::RsaPkcs1(hash), Some(data)) => {
                let data = match hash {
                    Some(hash) => [hash.digest_info(), &data].concat(),
                    None => data,
                };
                if data.len() + 11 > signature_len {
                    return Err(CKR_DATA_LEN_RANGE);
                }
                Request::RsaPkcs1Sign { handle: key, data }
            }
            (Scheme::RsaPss { hash, salt_len, .. }, Some(digest)) => {
                if digest.len() != hash.alg().output_len() {
                    return Err(CKR_DATA_LEN_RANGE);
                }
                Request::RsaPssSign {
                    handle: key,
                    hash: hash.alg(),
                    salt_len,
                    digest,
                }
            }
            (Scheme::Ed25519, message) => Request::Ed25519Sign {
                handle: key,
                message: message.unwrap_or_default(),
            },
            // Data that comes in one piece did not come.
            (_, None) => return Err(CKR_DATA_LEN_RANGE),
        };
        match self.call(&request) {
            Ok(Response::Data(result)) if result.len() == signature_len => Ok(result),
            Ok(_) => Err(CKR_DEVICE_ERROR),
            // The device refuses digests of a length no hash produces.
            Err(CKR_ARGUMENTS_BAD) => Err(CKR_DATA_LEN_RANGE),
            Err(code) => Err(code),
        }
    }
}

/// Signs in one call. Asking for the signature length, or passing a buffer
/// that is too small, leaves the operation in place for another try.
/// Anything else ends it.
#[no_mangle]
pub unsafe extern "C" fn C_Sign(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: CK_ULONG,
    signature: *mut CK_BYTE,
    signature_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            let state = module
                .sessions
                .get_mut(&session)
                .ok_or(CKR_SESSION_HANDLE_INVALID)?;
            let needed = state
                .sign
                .as_ref()
                .ok_or(CKR_OPERATION_NOT_INITIALIZED)?
                .signature_len;
            // SAFETY: forwarded from the caller.
            if !unsafe { room_for(signature, signature_len, needed)? } {
                return Ok(());
            }

            let Some(mut sign) = state.sign.take() else {
                return Err(CKR_OPERATION_NOT_INITIALIZED);
            };
            if signature_len.is_null() || (data.is_null() && data_len != 0) {
                return Err(CKR_ARGUMENTS_BAD);
            }
            if sign.scheme.whole() {
                let max = match sign.scheme {
                    Scheme::Ecdsa(_) => 64,
                    Scheme::RsaPss { hash, .. } => hash.alg().output_len(),
                    _ => sign.signature_len.saturating_sub(11),
                };
                if data_len as usize > max {
                    return Err(CKR_DATA_LEN_RANGE);
                }
            }
            // SAFETY: the caller supplies data_len readable bytes.
            let data = unsafe { bytes(data, data_len)? };
            if sign.scheme.whole() {
                sign.parts = Parts::Message(data.to_vec());
            } else {
                sign.absorb(data)?;
            }
            let result = module.finish_signature(sign)?;
            // SAFETY: the buffer was checked above to hold `needed` bytes.
            unsafe {
                ptr::copy_nonoverlapping(result.as_ptr(), signature, needed);
                signature_len.write(needed as CK_ULONG);
            }
            Ok(())
        })
    })
}

/// Takes the next part of the data to sign. A failure ends the operation.
#[no_mangle]
pub unsafe extern "C" fn C_SignUpdate(
    session: CK_SESSION_HANDLE,
    part: *mut CK_BYTE,
    part_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            let state = module
                .sessions
                .get_mut(&session)
                .ok_or(CKR_SESSION_HANDLE_INVALID)?;
            let sign = state.sign.as_mut().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
            // SAFETY: the caller passes `part_len` readable bytes.
            let result = unsafe { bytes(part, part_len) }.and_then(|part| sign.absorb(part));
            if result.is_err() {
                state.sign = None;
            }
            result
        })
    })
}

/// Signs what `C_SignUpdate` took in. The length query and the short buffer
/// work as they do in `C_Sign`.
#[no_mangle]
pub unsafe extern "C" fn C_SignFinal(
    session: CK_SESSION_HANDLE,
    signature: *mut CK_BYTE,
    signature_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        run(|module| {
            let state = module
                .sessions
                .get_mut(&session)
                .ok_or(CKR_SESSION_HANDLE_INVALID)?;
            let needed = state
                .sign
                .as_ref()
                .ok_or(CKR_OPERATION_NOT_INITIALIZED)?
                .signature_len;
            // SAFETY: forwarded from the caller.
            if !unsafe { room_for(signature, signature_len, needed)? } {
                return Ok(());
            }
            let Some(sign) = state.sign.take() else {
                return Err(CKR_OPERATION_NOT_INITIALIZED);
            };
            if signature_len.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let result = module.finish_signature(sign)?;
            // SAFETY: the buffer was checked above to hold `needed` bytes.
            unsafe {
                ptr::copy_nonoverlapping(result.as_ptr(), signature, needed);
                signature_len.write(needed as CK_ULONG);
            }
            Ok(())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests here share the module's one state, so they take turns.
    static TURN: Mutex<()> = Mutex::new(());

    mod boundary;

    fn module_without_a_device() -> Module {
        Module {
            pid: std::process::id(),
            device: None,
            link: None,
            sessions: BTreeMap::new(),
            next_handle: 1,
            login: Some(Role::User),
        }
    }

    /// A module with one session, linked to a device in this process that
    /// answers each request as `answer` says. Such a device can say what a
    /// real one never would.
    fn module_with_a_device(name: &str, answer: fn(Request) -> Response) -> Module {
        use baohsm_proto::frame::Direction;
        use baohsm_proto::message;
        use baohsm_proto::stdio::{read_message, write_message};

        let path = baohsm_emu::scratch_path(name);
        let listener = baohsm_emu::Listener::bind(&path).unwrap();
        std::thread::spawn(move || {
            loop {
                let stream = listener.accept().unwrap();
                let mut reader = std::io::BufReader::new(&stream);
                while let Ok(Some(request)) = read_message(&mut reader) {
                    let reply = answer(message::decode(&request.body).unwrap());
                    let body = message::encode(&reply).unwrap();
                    let id = request.request_id;
                    write_message(&mut &stream, Direction::Response, id, &body).unwrap();
                }
            }
        });
        let mut module = module_without_a_device();
        module.device = Some(transport::Device {
            target: transport::Target::Socket(path),
            serial: None,
        });
        module.sessions.insert(
            1,
            Session {
                read_write: true,
                found: Some(vec![2]),
                crypt: None,
                sign: None,
            },
        );
        module
    }

    #[test]
    #[cfg_attr(miri, ignore = "a device on a socket")]
    fn a_login_the_device_has_lost_is_forgotten() {
        let mut module =
            module_with_a_device("lost-login", |_| Response::Error(ErrorCode::NotLoggedIn));
        assert_eq!(module.login, Some(Role::User));
        assert_eq!(
            module.call(&Request::ListObjects).err(),
            Some(CKR_USER_NOT_LOGGED_IN)
        );
        // The module no longer believes in the login, so the application can
        // log in again, and what the sessions held under it is gone.
        assert_eq!(module.login, None);
        assert!(module.sessions[&1].found.is_none());
    }

    #[test]
    #[cfg_attr(miri, ignore = "a device on a socket")]
    fn what_the_device_lists_is_not_taken_on_trust() {
        let mut module = module_with_a_device("long-list", |request| match request {
            Request::ListObjects => Response::ObjectHandles(vec![1; objects::MAX_OBJECTS + 1]),
            _ => Response::Error(ErrorCode::Device),
        });
        assert_eq!(module.visible_objects().err(), Some(CKR_DEVICE_ERROR));

        // An object other than the one asked for, and one whose public key
        // is no length a key of its kind has.
        let mut module = module_with_a_device("odd-objects", |request| match request {
            Request::GetObject { handle } => Response::Object(ObjectInfo {
                handle: if handle == 5 { 6 } else { handle },
                kind: KeyKind::EcP384,
                label: String::new(),
                key_id: Vec::new(),
                usage: Usage::default(),
                public: vec![4; if handle == 7 { 300 } else { 97 }],
            }),
            _ => Response::Error(ErrorCode::Device),
        });
        assert_eq!(module.object_info(5).err(), Some(CKR_DEVICE_ERROR));
        assert_eq!(module.object_info(7).err(), Some(CKR_DEVICE_ERROR));
        assert_eq!(module.object_info(8).map(|info| info.handle), Ok(8));
    }

    #[test]
    fn a_forked_child_starts_uninitialised() {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        // As a child sees the module it inherited: made by another process.
        *module() = Some(Module {
            pid: std::process::id().wrapping_add(1),
            ..module_without_a_device()
        });
        assert_eq!(run(|_| Ok(())), CKR_CRYPTOKI_NOT_INITIALIZED);
        assert!(module().is_none());
    }

    #[test]
    fn no_token_is_present_when_no_device_is_named() {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let mut module = module_without_a_device();
        module.login = None;
        assert_eq!(module.hello(), Err(CKR_TOKEN_NOT_PRESENT));
    }

    fn module_with_gcm() -> Module {
        let mut module = module_without_a_device();
        module.sessions.insert(
            1,
            Session {
                read_write: false,
                found: None,
                sign: None,
                crypt: Some(Crypt {
                    decrypt: false,
                    key: 1,
                    params: CryptParams::Gcm {
                        nonce: vec![0; GCM_NONCE_LEN],
                        aad: Vec::new(),
                    },
                    parts: Zeroizing::new(vec![1, 2, 3]),
                    pending_query: false,
                }),
            },
        );
        module
    }

    #[test]
    fn final_refuses_an_unsubmitted_part() {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let mut module = module_with_gcm();
        let (mut byte, mut len) = (1, 99);
        unsafe {
            crypt_update(
                &mut module,
                1,
                &mut byte,
                1,
                std::ptr::null_mut(),
                &mut len,
                false,
            )
            .unwrap();
            assert_eq!(len, 0);
            assert_eq!(
                crypt(&mut module, 1, None, std::ptr::null_mut(), &mut len, false),
                Err(CKR_ARGUMENTS_BAD)
            );
        }
        assert!(module.sessions[&1].crypt.is_none());
    }

    #[test]
    fn an_update_with_an_impossible_length_reads_nothing() {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let mut module = module_with_gcm();
        // Added to what is already held, this length wraps round to a small
        // one. The part is never read, so a pointer to one byte will do.
        let (mut part, mut output, mut output_len) = ([0u8], [0u8], 0);
        let rv = unsafe {
            crypt_update(
                &mut module,
                1,
                part.as_mut_ptr(),
                CK_ULONG::MAX,
                output.as_mut_ptr(),
                &mut output_len,
                false,
            )
        };
        assert_eq!(rv, Err(CKR_DATA_LEN_RANGE));
        // A failure ends the operation.
        assert!(module.sessions[&1].crypt.is_none());
    }

    #[test]
    fn a_pin_too_long_to_be_one_is_not_read() {
        let pin = [b'1'; 1];
        // The length is a lie; the PIN must be refused without reading it.
        let long = unsafe { pin_bytes(pin.as_ptr(), MAX_PIN_LEN as CK_ULONG + 1) };
        assert_eq!(long.err(), Some(CKR_PIN_LEN_RANGE));
        assert_eq!(unsafe { pin_bytes(pin.as_ptr(), 1) }, Ok(&pin[..]));
        assert_eq!(
            unsafe { pin_bytes(ptr::null(), 1) }.err(),
            Some(CKR_ARGUMENTS_BAD)
        );
    }

    #[test]
    fn a_panic_becomes_an_error_and_drops_the_link() {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        *module() = Some(module_without_a_device());
        // A panic with the module locked, which poisons the lock.
        let rv = catch_panics(|| {
            let _held = module();
            panic!("a bug in an entry point");
        });
        assert_eq!(rv, CKR_GENERAL_ERROR);
        // The link went, and the login with it, and the module still works.
        assert_eq!(module().as_ref().map(|m| m.login), Some(None));
        assert_eq!(run(|_| Ok(())), CKR_OK);
        assert_eq!(
            catch_panics(|| CKR_SESSION_HANDLE_INVALID),
            CKR_SESSION_HANDLE_INVALID
        );
        *module() = None;
    }

    /// What `C_GetInterface` gives for a name, version and flags, as the
    /// version of its list.
    fn interface_for(
        name: Option<&[u8]>,
        version: Option<(u8, u8)>,
        flags: CK_FLAGS,
    ) -> Result<(u8, u8), CK_RV> {
        let mut name = name.map(<[u8]>::to_vec);
        let mut version = version.map(|(major, minor)| CK_VERSION { major, minor });
        let mut found = ptr::null_mut();
        let rv = unsafe {
            C_GetInterface(
                name.as_mut()
                    .map_or(ptr::null_mut(), |name| name.as_mut_ptr()),
                version.as_mut().map_or(ptr::null_mut(), ptr::from_mut),
                &mut found,
                flags,
            )
        };
        if rv != CKR_OK {
            return Err(rv);
        }
        // SAFETY: the module returned one of its own interfaces.
        let found = unsafe { &*found };
        // SAFETY: the name is NUL-terminated.
        let found_name = unsafe { std::ffi::CStr::from_ptr(found.pInterfaceName.cast()) };
        assert_eq!(found_name.to_bytes_with_nul(), INTERFACE_NAME);
        assert_eq!({ found.flags }, 0);
        let have = interface_version(found);
        Ok((have.major, have.minor))
    }

    #[test]
    fn the_interfaces_are_3_2_3_0_and_2_40() {
        let mut count: CK_ULONG = 0;
        assert_eq!(
            unsafe { C_GetInterfaceList(ptr::null_mut(), ptr::null_mut()) },
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(
            unsafe { C_GetInterfaceList(ptr::null_mut(), &mut count) },
            CKR_OK
        );
        assert_eq!(count, 3);
        let mut list = [interface(ptr::null()); 3];
        count = 2;
        assert_eq!(
            unsafe { C_GetInterfaceList(list.as_mut_ptr(), &mut count) },
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(count, 3);
        assert_eq!(
            unsafe { C_GetInterfaceList(list.as_mut_ptr(), &mut count) },
            CKR_OK
        );
        let versions: Vec<_> = list
            .iter()
            .map(|i| {
                let v = interface_version(i);
                (v.major, v.minor)
            })
            .collect();
        assert_eq!(versions, [(3, 2), (3, 0), (2, 40)]);

        // The 2.40 interface is the list C_GetFunctionList gives.
        let mut legacy = ptr::null_mut();
        assert_eq!(unsafe { C_GetFunctionList(&mut legacy) }, CKR_OK);
        assert_eq!({ list[2].pFunctionList }, legacy.cast());

        // The newer lists' entries work when called through them. Function
        // addresses are not compared: Rust does not promise a function has
        // only one, and Miri gives it several.
        let get_list = generated::FUNCTION_LIST_3_2.C_GetInterfaceList.unwrap();
        let mut count = 0;
        assert_eq!(unsafe { get_list(ptr::null_mut(), &mut count) }, CKR_OK);
        assert_eq!(count, 3);
        let get_interface = generated::FUNCTION_LIST_3_0.C_GetInterface.unwrap();
        let mut version = CK_VERSION { major: 3, minor: 0 };
        let mut found = ptr::null_mut();
        assert_eq!(
            unsafe { get_interface(ptr::null_mut(), &mut version, &mut found, 0) },
            CKR_OK
        );
        // SAFETY: the module returned one of its own interfaces.
        assert_eq!(interface_version(unsafe { &*found }).minor, 0);
    }

    #[test]
    fn an_interface_is_chosen_by_name_version_and_flags() {
        assert_eq!(interface_for(None, None, 0), Ok((3, 2)));
        assert_eq!(interface_for(Some(b"PKCS 11\0"), None, 0), Ok((3, 2)));
        assert_eq!(
            interface_for(Some(b"PKCS 11\0"), Some((3, 0)), 0),
            Ok((3, 0))
        );
        assert_eq!(interface_for(None, Some((2, 40)), 0), Ok((2, 40)));
        assert_eq!(
            interface_for(Some(b"PKCS 11 other\0"), None, 0),
            Err(CKR_ARGUMENTS_BAD)
        );
        assert_eq!(
            interface_for(Some(b"PKCS 11\0"), Some((4, 50)), 0),
            Err(CKR_ARGUMENTS_BAD)
        );
        assert_eq!(
            interface_for(Some(b"PKCS 11\0"), None, CKF_INTERFACE_FORK_SAFE),
            Err(CKR_ARGUMENTS_BAD)
        );
        assert_eq!(
            unsafe { C_GetInterface(ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), 0) },
            CKR_ARGUMENTS_BAD,
        );
    }

    #[test]
    fn pads_and_truncates() {
        assert_eq!(&padded::<6>("ab"), b"ab    ");
        assert_eq!(&padded::<3>("abcdef"), b"abc");
        // "é" is two bytes; it must not be split.
        assert_eq!(&padded::<3>("abé"), b"ab ");
    }

    #[test]
    fn pin_flags_follow_the_count() {
        assert_eq!(pin_flags(false, 0, 1, 2), 0);
        assert_eq!(pin_flags(true, 0, 1, 2), 2);
        assert_eq!(pin_flags(true, 1, 1, 2), 1);
        assert_eq!(pin_flags(true, 5, 1, 2), 0);
    }
}
