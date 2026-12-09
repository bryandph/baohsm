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
mod transport;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::ptr;
use std::slice;
use std::sync::{Mutex, MutexGuard, PoisonError};

use baohsm_proto::message::{
    ErrorCode, HelloInfo, MAX_LABEL_LEN, MAX_PIN_LEN, MAX_RANDOM, MIN_PIN_LEN, Request, Response,
    Role, StatusInfo,
};
use baohsm_proto::stdio::default_socket_path;
use cryptoki_sys::*;

/// The one slot this module exposes.
pub const SLOT_ID: CK_SLOT_ID = 0;

const MANUFACTURER: &str = "baohsm";
/// PKCS#11's "unavailable information" marker for `CK_ULONG` fields.
const UNAVAILABLE: CK_ULONG = CK_ULONG::MAX;

struct Session {
    read_write: bool,
}

struct Module {
    /// Where the device is reached. Only the emulator's Unix socket so far.
    socket: PathBuf,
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
        let link = match self.link.take() {
            Some(link) => link,
            None => match transport::connect(&self.socket) {
                Ok(link) => link,
                Err(_) => return Err(self.link_lost()),
            },
        };
        let response = match transport::call(&link, request) {
            Ok(response) => response,
            Err(_) => return Err(self.link_lost()),
        };
        // Without sessions there is no login to preserve, and letting go of
        // the link lets other applications reach the device.
        if !self.sessions.is_empty() {
            self.link = Some(link);
        }
        match response {
            Response::Error(code) => Err(device_error(code)),
            response => Ok(response),
        }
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

    fn status(&mut self) -> Result<StatusInfo, CK_RV> {
        match self.call(&Request::Status)? {
            Response::Status(info) => Ok(info),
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
        socket: default_socket_path(),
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
        let status = module.status()?;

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
        // No mechanisms are implemented yet.
        // SAFETY: forwarded from the caller.
        unsafe { write_list::<CK_MECHANISM_TYPE>(&[], mechanism_list, count) }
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
        module.sessions.insert(handle, Session { read_write });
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

#[cfg(test)]
mod tests {
    use super::*;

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
