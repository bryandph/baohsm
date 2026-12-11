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
use std::ptr;
use std::slice;
use std::sync::{Mutex, MutexGuard, PoisonError};

use baohsm_proto::message::{
    ErrorCode, GCM_NONCE_LEN, GCM_TAG_LEN, HelloInfo, KeyKind, MAX_AAD_LEN, MAX_CRYPT_LEN,
    MAX_KEY_ID_LEN, MAX_LABEL_LEN, MAX_ML_DSA_CONTEXT_LEN, MAX_OBJECT_LABEL_LEN, MAX_PIN_LEN,
    MAX_RANDOM, MIN_PIN_LEN, ObjectInfo, Request, Response, Role, StatusInfo, Usage,
};
use cryptoki_sys::*;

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
    /// Most bytes of message an ML-DSA signature will hold for.
    max_message: usize,
}

/// Default for [`max_message`]: 16 MiB.
const DEFAULT_MAX_MESSAGE: usize = 16 << 20;

/// Longest ML-DSA message, in bytes, the module will keep until
/// `C_SignFinal`. `$BAOHSM_MAX_MESSAGE` sets it.
fn max_message() -> usize {
    std::env::var("BAOHSM_MAX_MESSAGE")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(DEFAULT_MAX_MESSAGE)
}

/// The data of a signature made in several calls.
enum Parts {
    /// Nothing yet.
    None,
    /// ECDSA with a hash: the hash of the parts so far.
    Hash(Hasher),
    /// ML-DSA: the parts themselves. The device takes a long message in
    /// pieces, but only one such message at a time and for whoever sends
    /// next, so two sessions feeding it in turn would mix their messages.
    /// Keeping the message here until the last call avoids that.
    Message(Vec<u8>),
}

enum Hasher {
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
}

impl Hasher {
    fn new(hash: Hash) -> Self {
        use sha2::Digest;
        match hash {
            Hash::Sha256 => Self::Sha256(sha2::Sha256::new()),
            Hash::Sha384 => Self::Sha384(sha2::Sha384::new()),
            Hash::Sha512 => Self::Sha512(sha2::Sha512::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        match self {
            Self::Sha256(hasher) => hasher.update(data),
            Self::Sha384(hasher) => hasher.update(data),
            Self::Sha512(hasher) => hasher.update(data),
        }
    }

    fn finish(self) -> Vec<u8> {
        use sha2::Digest;
        match self {
            Self::Sha256(hasher) => hasher.finalize().to_vec(),
            Self::Sha384(hasher) => hasher.finalize().to_vec(),
            Self::Sha512(hasher) => hasher.finalize().to_vec(),
        }
    }
}

impl Sign {
    /// Takes in the next part of the data to sign.
    fn absorb(&mut self, data: &[u8]) -> Result<(), CK_RV> {
        match (&self.scheme, &mut self.parts) {
            // With plain ECDSA the data is a digest the application made,
            // which comes in one piece.
            (Scheme::Ecdsa(None), _) => return Err(CKR_FUNCTION_NOT_SUPPORTED),
            (Scheme::Ecdsa(Some(_)), Parts::Hash(hasher)) => hasher.update(data),
            (Scheme::Ecdsa(Some(hash)), _) => {
                let mut hasher = Hasher::new(*hash);
                hasher.update(data);
                self.parts = Parts::Hash(hasher);
            }
            (Scheme::MlDsa(_), Parts::Message(message)) => {
                if message.len().saturating_add(data.len()) > self.max_message {
                    return Err(CKR_DATA_LEN_RANGE);
                }
                message.extend_from_slice(data);
            }
            (Scheme::MlDsa(_), _) => {
                if data.len() > self.max_message {
                    return Err(CKR_DATA_LEN_RANGE);
                }
                self.parts = Parts::Message(data.to_vec());
            }
        }
        Ok(())
    }
}

enum Scheme {
    /// ECDSA, with the hash the mechanism applies to the data first, if any.
    Ecdsa(Option<Hash>),
    /// ML-DSA in its pure form, with the context string.
    MlDsa(Vec<u8>),
}

#[derive(Clone, Copy)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

struct Crypt {
    decrypt: bool,
    /// The device's handle for the key.
    key: u32,
    nonce: Vec<u8>,
    aad: Vec<u8>,
    /// What `C_EncryptUpdate` or `C_DecryptUpdate` has taken in. The device
    /// works on a whole message, so the parts wait here for the last call.
    parts: Vec<u8>,
}

struct Module {
    /// Where the device is reached.
    target: transport::Target,
    /// Open while any session exists.
    link: Option<transport::Link>,
    sessions: BTreeMap<CK_SESSION_HANDLE, Session>,
    next_handle: CK_SESSION_HANDLE,
    /// Who the device has logged in on our link. PKCS#11 logins belong to
    /// the token, not to one session.
    login: Option<Role>,
}

static MODULE: Mutex<Option<Module>> = Mutex::new(None);

fn module() -> MutexGuard<'static, Option<Module>> {
    // Every path that changes the state leaves it consistent before it can
    // fail, so a panic elsewhere cannot leave it broken.
    MODULE.lock().unwrap_or_else(PoisonError::into_inner)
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
            None => match transport::connect(&self.target) {
                Ok(link) => link,
                Err(_) => return Err(self.link_lost()),
            },
        };
        let response = match transport::call(&link, &body) {
            Ok(response) => response,
            Err(_) => return Err(self.link_lost()),
        };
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
    /// point; closing the link makes the device do the same.
    fn sessions_ended(&mut self) {
        self.link = None;
        self.login = None;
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

/// Borrows a PIN or other byte string the caller passed. A null pointer
/// would mean a PIN pad on the device, which it does not have.
unsafe fn bytes<'a>(pointer: *const u8, len: CK_ULONG) -> Result<&'a [u8], CK_RV> {
    if pointer.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: the caller passes `len` readable bytes.
    Ok(unsafe { slice::from_raw_parts(pointer, len as usize) })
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
    if list.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    // SAFETY: the caller passes a valid pointer. The list is immutable; the
    // mutable pointer type is what the C interface declares.
    unsafe { *list = ptr::addr_of!(generated::FUNCTION_LIST).cast_mut() };
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_Initialize(init_args: *mut std::os::raw::c_void) -> CK_RV {
    if !init_args.is_null() {
        // SAFETY: a non-null argument points to a CK_C_INITIALIZE_ARGS.
        let args = unsafe { &*init_args.cast::<CK_C_INITIALIZE_ARGS>() };
        if !args.pReserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let callbacks = [
            args.CreateMutex.is_some(),
            args.DestroyMutex.is_some(),
            args.LockMutex.is_some(),
            args.UnlockMutex.is_some(),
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
    let mut guard = module();
    if guard.is_some() {
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    }
    *guard = Some(Module {
        target: transport::Target::from_env(),
        link: None,
        sessions: BTreeMap::new(),
        next_handle: 1,
        login: None,
    });
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_Finalize(reserved: *mut std::os::raw::c_void) -> CK_RV {
    if !reserved.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    // Dropping the module closes the link, which logs out on the device.
    match module().take() {
        Some(_) => CKR_OK,
        None => CKR_CRYPTOKI_NOT_INITIALIZED,
    }
}

#[no_mangle]
pub unsafe extern "C" fn C_GetInfo(info: *mut CK_INFO) -> CK_RV {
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
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotList(
    token_present: CK_BBOOL,
    slot_list: *mut CK_SLOT_ID,
    count: *mut CK_ULONG,
) -> CK_RV {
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
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotInfo(slot_id: CK_SLOT_ID, info: *mut CK_SLOT_INFO) -> CK_RV {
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
            format!("{} (dev)", device.model)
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
}

#[no_mangle]
pub unsafe extern "C" fn C_GetMechanismList(
    slot_id: CK_SLOT_ID,
    mechanism_list: *mut CK_MECHANISM_TYPE,
    count: *mut CK_ULONG,
) -> CK_RV {
    run(|_| {
        check_slot(slot_id)?;
        // SAFETY: forwarded from the caller.
        unsafe { write_list(MECHANISMS, mechanism_list, count) }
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
];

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
    run(|_| {
        check_slot(slot_id)?;
        if info.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        let value = match mechanism {
            // Key sizes are in bytes for AES and in bits for elliptic curves.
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
                ulMinKeySize: 256,
                ulMaxKeySize: 521,
                flags: CKF_HW | CKF_SIGN | CKF_EC_F_P | CKF_EC_NAMEDCURVE | CKF_EC_UNCOMPRESS,
            },
            CKM_EC_KEY_PAIR_GEN => CK_MECHANISM_INFO {
                ulMinKeySize: 256,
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
}

#[no_mangle]
pub unsafe extern "C" fn C_InitToken(
    slot_id: CK_SLOT_ID,
    pin: *mut CK_UTF8CHAR,
    pin_len: CK_ULONG,
    label: *mut CK_UTF8CHAR,
) -> CK_RV {
    run(|module| {
        check_slot(slot_id)?;
        if !module.sessions.is_empty() {
            return Err(CKR_SESSION_EXISTS);
        }
        // SAFETY: the caller passes the PIN, and a label of exactly 32 bytes
        // padded with spaces.
        let (so_pin, label) = unsafe {
            (
                bytes(pin, pin_len)?,
                bytes(label, MAX_LABEL_LEN as CK_ULONG)?,
            )
        };
        let label = std::str::from_utf8(label)
            .map_err(|_| CKR_ARGUMENTS_BAD)?
            .trim_end_matches(' ');
        module.expect_ok(&Request::InitToken {
            so_pin: so_pin.to_vec(),
            label: label.into(),
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_InitPIN(
    session: CK_SESSION_HANDLE,
    pin: *mut CK_UTF8CHAR,
    pin_len: CK_ULONG,
) -> CK_RV {
    run(|module| {
        module.session(session)?;
        if module.login != Some(Role::SecurityOfficer) {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        // SAFETY: the caller passes the PIN.
        let pin = unsafe { bytes(pin, pin_len)? };
        module.expect_ok(&Request::InitPin { pin: pin.to_vec() })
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
    run(|module| {
        if !module.session(session)?.read_write {
            return Err(CKR_SESSION_READ_ONLY);
        }
        // SAFETY: the caller passes both PINs.
        let (old, new) = unsafe { (bytes(old_pin, old_len)?, bytes(new_pin, new_len)?) };
        if !(MIN_PIN_LEN..=MAX_PIN_LEN).contains(&new.len()) {
            return Err(CKR_PIN_LEN_RANGE);
        }
        // The new PIN's length is fine, so a length complaint from the device
        // is about the old one.
        module
            .expect_ok(&Request::SetPin {
                old: old.to_vec(),
                new: new.to_vec(),
            })
            .map_err(wrong_length_is_incorrect)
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
}

#[no_mangle]
pub unsafe extern "C" fn C_CloseSession(session: CK_SESSION_HANDLE) -> CK_RV {
    run(|module| {
        module
            .sessions
            .remove(&session)
            .ok_or(CKR_SESSION_HANDLE_INVALID)?;
        if module.sessions.is_empty() {
            module.sessions_ended();
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_CloseAllSessions(slot_id: CK_SLOT_ID) -> CK_RV {
    run(|module| {
        check_slot(slot_id)?;
        module.sessions.clear();
        module.sessions_ended();
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSessionInfo(
    session: CK_SESSION_HANDLE,
    info: *mut CK_SESSION_INFO,
) -> CK_RV {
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
}

#[no_mangle]
pub unsafe extern "C" fn C_Login(
    session: CK_SESSION_HANDLE,
    user_type: CK_USER_TYPE,
    pin: *mut CK_UTF8CHAR,
    pin_len: CK_ULONG,
) -> CK_RV {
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
        let pin = unsafe { bytes(pin, pin_len)? };
        module
            .expect_ok(&Request::Login {
                role,
                pin: pin.to_vec(),
            })
            .map_err(wrong_length_is_incorrect)?;
        module.login = Some(role);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Logout(session: CK_SESSION_HANDLE) -> CK_RV {
    run(|module| {
        module.session(session)?;
        if module.login.is_none() {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        // The login is the token's, so every session's operations end with
        // it, along with anything they were holding.
        for state in module.sessions.values_mut() {
            state.found = None;
            state.crypt = None;
            state.sign = None;
        }
        module.expect_ok(&Request::Logout)?;
        module.login = None;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GenerateRandom(
    session: CK_SESSION_HANDLE,
    random_data: *mut CK_BYTE,
    random_len: CK_ULONG,
) -> CK_RV {
    run(|module| {
        module.session(session)?;
        if random_data.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: the caller passes a buffer of `random_len` writable bytes.
        let output = unsafe { slice::from_raw_parts_mut(random_data, random_len as usize) };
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
            Response::Object(info) => Ok(info),
            _ => Err(CKR_DEVICE_ERROR),
        }
    }

    /// Every object the application can see. Keys are hidden until the user
    /// logs in.
    fn visible_objects(&mut self) -> Result<Vec<objects::Object>, CK_RV> {
        if self.login != Some(Role::User) {
            return Ok(Vec::new());
        }
        let Response::ObjectHandles(handles) = self.call(&Request::ListObjects)? else {
            return Err(CKR_DEVICE_ERROR);
        };
        let mut found = Vec::new();
        for handle in handles {
            match self.call(&Request::GetObject { handle })? {
                Response::Object(info) => found.extend(objects::objects_of(info)),
                _ => return Err(CKR_DEVICE_ERROR),
            }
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
        match self.call(&Request::GetObject { handle: device })? {
            Response::Object(info) => {
                objects::Object::resolve(info, public).ok_or(CKR_OBJECT_HANDLE_INVALID)
            }
            _ => Err(CKR_DEVICE_ERROR),
        }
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
}

#[no_mangle]
pub unsafe extern "C" fn C_DestroyObject(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
) -> CK_RV {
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
}

#[no_mangle]
pub unsafe extern "C" fn C_GetAttributeValue(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    run(|module| {
        module.session(session)?;
        let target = module.object(object)?;
        if template.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: the caller passes `count` attributes.
        let attributes = unsafe { slice::from_raw_parts_mut(template, count as usize) };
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
                    ptr::copy_nonoverlapping(value.as_ptr(), attribute.pValue.cast(), value.len())
                };
                attribute.ulValueLen = value.len() as CK_ULONG;
            }
        }
        result
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjectsInit(
    session: CK_SESSION_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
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
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjects(
    session: CK_SESSION_HANDLE,
    object: *mut CK_OBJECT_HANDLE,
    max_count: CK_ULONG,
    count: *mut CK_ULONG,
) -> CK_RV {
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
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjectsFinal(session: CK_SESSION_HANDLE) -> CK_RV {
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
}

/// `CK_GCM_PARAMS` as the first PKCS#11 2.40 headers declared it, without
/// `ulIvBits`. Applications built against those headers still pass this
/// shape, and the two are told apart by size.
#[repr(C)]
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
    if mechanism.mechanism != CKM_AES_GCM {
        return Err(CKR_MECHANISM_INVALID);
    }
    // SAFETY: forwarded from the caller.
    let (nonce, aad) = unsafe { gcm_params(mechanism)? };
    if module.login != Some(Role::User) {
        return Err(CKR_USER_NOT_LOGGED_IN);
    }
    let object = module.object(key).map_err(|code| match code {
        CKR_OBJECT_HANDLE_INVALID => CKR_KEY_HANDLE_INVALID,
        code => code,
    })?;
    if object.class != objects::Class::Secret {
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
        nonce,
        aad,
        parts: Vec::new(),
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
    let collected = match state.crypt.as_ref() {
        Some(crypt) if crypt.decrypt == decrypt => crypt.parts.len(),
        _ => return Err(CKR_OPERATION_NOT_INITIALIZED),
    };
    let input_len = match input {
        Some((_, len)) => len as usize,
        None => collected,
    };
    let needed = if decrypt {
        input_len.checked_sub(GCM_TAG_LEN)
    } else {
        input_len.checked_add(GCM_TAG_LEN)
    };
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
        nonce,
        aad,
        parts,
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
    let limit = MAX_CRYPT_LEN + if decrypt { GCM_TAG_LEN } else { 0 };
    if input_len > limit {
        return Err(too_long);
    }
    let data = match input {
        None => parts,
        Some((_, 0)) => Vec::new(),
        // SAFETY: the caller passes `input_len` readable bytes.
        Some((data, _)) => unsafe { slice::from_raw_parts(data, input_len).to_vec() },
    };
    let request = if decrypt {
        Request::AesGcmDecrypt {
            handle: key,
            nonce,
            aad,
            ciphertext: data,
        }
    } else {
        Request::AesGcmEncrypt {
            handle: key,
            nonce,
            aad,
            plaintext: data,
        }
    };
    let result = match module.call(&request)? {
        Response::Data(result) if result.len() == needed => result,
        _ => return Err(CKR_DEVICE_ERROR),
    };
    // SAFETY: the buffer was checked above to hold `needed` bytes.
    unsafe {
        ptr::copy_nonoverlapping(result.as_ptr(), output, needed);
        output_len.write(needed as CK_ULONG);
    }
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn C_EncryptInit(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    // SAFETY: forwarded from the caller.
    run(|module| unsafe { crypt_init(module, session, mechanism, key, false) })
}

#[no_mangle]
pub unsafe extern "C" fn C_Encrypt(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: CK_ULONG,
    encrypted: *mut CK_BYTE,
    encrypted_len: *mut CK_ULONG,
) -> CK_RV {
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
    let result = if output_len.is_null() || (part.is_null() && part_len != 0) {
        Err(CKR_ARGUMENTS_BAD)
    } else if output.is_null() {
        // Only asking how much this part would produce: nothing.
        // SAFETY: the caller passes a valid length pointer.
        unsafe { output_len.write(0) };
        return Ok(());
    } else if crypt.parts.len() + part_len as usize > limit {
        Err(if decrypt {
            CKR_ENCRYPTED_DATA_LEN_RANGE
        } else {
            CKR_DATA_LEN_RANGE
        })
    } else {
        if part_len != 0 {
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
}

/// Encrypts what `C_EncryptUpdate` took in. The answer is the ciphertext
/// followed by the tag.
#[no_mangle]
pub unsafe extern "C" fn C_EncryptFinal(
    session: CK_SESSION_HANDLE,
    encrypted: *mut CK_BYTE,
    encrypted_len: *mut CK_ULONG,
) -> CK_RV {
    // SAFETY: forwarded from the caller.
    run(|module| unsafe { crypt(module, session, None, encrypted, encrypted_len, false) })
}

#[no_mangle]
pub unsafe extern "C" fn C_DecryptInit(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    // SAFETY: forwarded from the caller.
    run(|module| unsafe { crypt_init(module, session, mechanism, key, true) })
}

#[no_mangle]
pub unsafe extern "C" fn C_Decrypt(
    session: CK_SESSION_HANDLE,
    encrypted: *mut CK_BYTE,
    encrypted_len: CK_ULONG,
    data: *mut CK_BYTE,
    data_len: *mut CK_ULONG,
) -> CK_RV {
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
}

#[no_mangle]
pub unsafe extern "C" fn C_DecryptUpdate(
    session: CK_SESSION_HANDLE,
    encrypted: *mut CK_BYTE,
    encrypted_len: CK_ULONG,
    part: *mut CK_BYTE,
    part_len: *mut CK_ULONG,
) -> CK_RV {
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
}

/// Decrypts what `C_DecryptUpdate` took in, which ends with the tag. No
/// plaintext is given out before the tag has been checked.
#[no_mangle]
pub unsafe extern "C" fn C_DecryptFinal(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: *mut CK_ULONG,
) -> CK_RV {
    // SAFETY: forwarded from the caller.
    run(|module| unsafe { crypt(module, session, None, data, data_len, true) })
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

#[no_mangle]
pub unsafe extern "C" fn C_SignInit(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    run(|module| {
        if module.session(session)?.sign.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        if mechanism.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: the caller passes a valid mechanism.
        let mechanism = unsafe { &*mechanism };
        let scheme = match (mechanism.mechanism, ecdsa_hash(mechanism.mechanism)) {
            (_, Some(hash)) => Scheme::Ecdsa(hash),
            // SAFETY: forwarded from the caller.
            (CKM_ML_DSA, None) => Scheme::MlDsa(unsafe { ml_dsa_context(mechanism)? }),
            _ => return Err(CKR_MECHANISM_INVALID),
        };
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
        let signature_len = match (&scheme, object.info.kind) {
            (Scheme::Ecdsa(_), KeyKind::EcP256) => 64,
            (Scheme::Ecdsa(_), KeyKind::EcP384) => 96,
            (Scheme::Ecdsa(_), KeyKind::EcP521) => 132,
            (Scheme::MlDsa(_), KeyKind::MlDsa44) => 2420,
            (Scheme::MlDsa(_), KeyKind::MlDsa65) => 3309,
            (Scheme::MlDsa(_), KeyKind::MlDsa87) => 4627,
            _ => return Err(CKR_KEY_TYPE_INCONSISTENT),
        };
        if !object.info.usage.sign {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED);
        }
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
            parts: Parts::None,
            max_message: max_message(),
        });
        Ok(())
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
        let request = match (scheme, parts) {
            (Scheme::Ecdsa(_), Parts::Hash(hasher)) => Request::EcdsaSign {
                handle: key,
                digest: hasher.finish(),
            },
            // With plain ECDSA the application has hashed already.
            (Scheme::Ecdsa(None), Parts::Message(digest)) => Request::EcdsaSign {
                handle: key,
                digest,
            },
            // Nothing was given, so the message is empty.
            (Scheme::Ecdsa(Some(hash)), _) => Request::EcdsaSign {
                handle: key,
                digest: Hasher::new(hash).finish(),
            },
            (Scheme::Ecdsa(None), _) => return Err(CKR_DATA_LEN_RANGE),
            (Scheme::MlDsa(context), parts) => {
                let message = match parts {
                    Parts::Message(message) => message,
                    _ => Vec::new(),
                };
                // ML-DSA signs the message itself, so all of it goes to the
                // device. One that fits goes in a single request.
                if message.len() <= MAX_CRYPT_LEN {
                    Request::MlDsaSign {
                        handle: key,
                        context,
                        message,
                    }
                } else {
                    // A longer one is sent in parts, which the device hashes
                    // as they arrive. The module lock is held throughout, so
                    // no other session's request can come between the parts.
                    self.expect_ok(&Request::MlDsaSignInit {
                        handle: key,
                        context,
                    })?;
                    for part in message.chunks(MAX_CRYPT_LEN) {
                        self.expect_ok(&Request::MlDsaSignUpdate {
                            data: part.to_vec(),
                        })?;
                    }
                    Request::MlDsaSignFinal
                }
            }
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
        let data: &[u8] = if data_len == 0 {
            &[]
        } else {
            // SAFETY: the caller passes `data_len` readable bytes.
            unsafe { slice::from_raw_parts(data, data_len as usize) }
        };
        match sign.scheme {
            Scheme::Ecdsa(None) => sign.parts = Parts::Message(data.to_vec()),
            _ => sign.absorb(data)?,
        }
        let result = module.finish_signature(sign)?;
        // SAFETY: the buffer was checked above to hold `needed` bytes.
        unsafe {
            ptr::copy_nonoverlapping(result.as_ptr(), signature, needed);
            signature_len.write(needed as CK_ULONG);
        }
        Ok(())
    })
}

/// Takes the next part of the data to sign. A failure ends the operation.
#[no_mangle]
pub unsafe extern "C" fn C_SignUpdate(
    session: CK_SESSION_HANDLE,
    part: *mut CK_BYTE,
    part_len: CK_ULONG,
) -> CK_RV {
    run(|module| {
        let state = module
            .sessions
            .get_mut(&session)
            .ok_or(CKR_SESSION_HANDLE_INVALID)?;
        let sign = state.sign.as_mut().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let result = if part.is_null() && part_len != 0 {
            Err(CKR_ARGUMENTS_BAD)
        } else if part_len == 0 {
            sign.absorb(&[])
        } else {
            // SAFETY: the caller passes `part_len` readable bytes.
            sign.absorb(unsafe { slice::from_raw_parts(part, part_len as usize) })
        };
        if result.is_err() {
            state.sign = None;
        }
        result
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ml_dsa_message_stops_at_the_limit() {
        let mut sign = Sign {
            key: 1,
            signature_len: 0,
            scheme: Scheme::MlDsa(Vec::new()),
            parts: Parts::None,
            max_message: 10,
        };
        assert_eq!(sign.absorb(&[0; 11]), Err(CKR_DATA_LEN_RANGE));
        assert_eq!(sign.absorb(&[0; 6]), Ok(()));
        assert_eq!(sign.absorb(&[0; 4]), Ok(()));
        assert_eq!(sign.absorb(&[0; 1]), Err(CKR_DATA_LEN_RANGE));
        assert!(matches!(&sign.parts, Parts::Message(message) if message.len() == 10));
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
