//! PKCS#11 module for a baohsm device.
//!
//! The functions here are the ones implemented so far. Every other entry
//! point is a generated stub in [`generated`] that returns
//! `CKR_FUNCTION_NOT_SUPPORTED`.

#![allow(non_snake_case)]
// The entry points have the safety contract PKCS#11 defines for them.
#![allow(clippy::missing_safety_doc)]

pub mod generated;
mod transport;

use std::path::PathBuf;
use std::ptr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use baohsm_proto::message::{HelloInfo, Request, Response};
use baohsm_proto::stdio::default_socket_path;
use cryptoki_sys::*;

/// The one slot this module exposes.
pub const SLOT_ID: CK_SLOT_ID = 0;

const MANUFACTURER: &str = "baohsm";
/// PKCS#11's "unavailable information" marker for `CK_ULONG` fields.
const UNAVAILABLE: CK_ULONG = CK_ULONG::MAX;

struct Module {
    /// Where the device is reached. Only the emulator's Unix socket so far.
    socket: PathBuf,
}

static MODULE: Mutex<Option<Module>> = Mutex::new(None);

fn module() -> MutexGuard<'static, Option<Module>> {
    // The state is a plain path, so a panic elsewhere cannot leave it broken.
    MODULE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Asks the device who it is. `Err` carries the code to return.
fn hello() -> Result<HelloInfo, CK_RV> {
    let guard = module();
    let module = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    match transport::call(&module.socket, &Request::Hello) {
        Ok(Response::Hello(info)) => Ok(info),
        Ok(_) => Err(CKR_DEVICE_ERROR),
        Err(_) => Err(CKR_TOKEN_NOT_PRESENT),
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

/// Writes a list through the two-call convention PKCS#11 uses: a null buffer
/// asks for the count, a short buffer gets `CKR_BUFFER_TOO_SMALL`.
unsafe fn write_list<T: Copy>(items: &[T], buffer: *mut T, count: *mut CK_ULONG) -> CK_RV {
    if count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let needed = items.len() as CK_ULONG;
    // SAFETY: the caller passes a valid count pointer, and a buffer with room
    // for `*count` items when it is not null.
    unsafe {
        if buffer.is_null() {
            *count = needed;
            return CKR_OK;
        }
        let available = *count;
        *count = needed;
        if available < needed {
            return CKR_BUFFER_TOO_SMALL;
        }
        ptr::copy_nonoverlapping(items.as_ptr(), buffer, items.len());
    }
    CKR_OK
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
    });
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_Finalize(reserved: *mut std::os::raw::c_void) -> CK_RV {
    if !reserved.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    match module().take() {
        Some(_) => CKR_OK,
        None => CKR_CRYPTOKI_NOT_INITIALIZED,
    }
}

#[no_mangle]
pub unsafe extern "C" fn C_GetInfo(info: *mut CK_INFO) -> CK_RV {
    if module().is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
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
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotList(
    token_present: CK_BBOOL,
    slot_list: *mut CK_SLOT_ID,
    count: *mut CK_ULONG,
) -> CK_RV {
    let present = match hello() {
        Ok(_) => true,
        Err(CKR_CRYPTOKI_NOT_INITIALIZED) => return CKR_CRYPTOKI_NOT_INITIALIZED,
        Err(_) => false,
    };
    let slots: &[CK_SLOT_ID] = if present || token_present == CK_FALSE {
        &[SLOT_ID]
    } else {
        &[]
    };
    // SAFETY: forwarded from the caller.
    unsafe { write_list(slots, slot_list, count) }
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotInfo(slot_id: CK_SLOT_ID, info: *mut CK_SLOT_INFO) -> CK_RV {
    let present = match hello() {
        Ok(_) => true,
        Err(CKR_CRYPTOKI_NOT_INITIALIZED) => return CKR_CRYPTOKI_NOT_INITIALIZED,
        Err(_) => false,
    };
    if slot_id != SLOT_ID {
        return CKR_SLOT_ID_INVALID;
    }
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let mut flags = CKF_HW_SLOT | CKF_REMOVABLE_DEVICE;
    if present {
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
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetTokenInfo(slot_id: CK_SLOT_ID, info: *mut CK_TOKEN_INFO) -> CK_RV {
    let device = match hello() {
        Ok(device) => device,
        Err(CKR_CRYPTOKI_NOT_INITIALIZED) => return CKR_CRYPTOKI_NOT_INITIALIZED,
        Err(_) if slot_id != SLOT_ID => return CKR_SLOT_ID_INVALID,
        Err(code) => return code,
    };
    if slot_id != SLOT_ID {
        return CKR_SLOT_ID_INVALID;
    }
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    // A device that cannot keep a secret says so in its label, so that it is
    // never mistaken for a production token.
    let label = if device.developer {
        "baohsm (developer)"
    } else {
        "baohsm"
    };
    let value = CK_TOKEN_INFO {
        label: padded(label),
        manufacturerID: padded(MANUFACTURER),
        model: padded(&device.model),
        serialNumber: padded(&device.serial),
        // No PIN can be set yet, so the token never reports itself
        // initialised.
        flags: CKF_RNG | CKF_LOGIN_REQUIRED,
        ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
        ulSessionCount: UNAVAILABLE,
        ulMaxRwSessionCount: CK_EFFECTIVELY_INFINITE,
        ulRwSessionCount: UNAVAILABLE,
        ulMaxPinLen: 64,
        ulMinPinLen: 6,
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
    CKR_OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetMechanismList(
    slot_id: CK_SLOT_ID,
    mechanism_list: *mut CK_MECHANISM_TYPE,
    count: *mut CK_ULONG,
) -> CK_RV {
    if module().is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slot_id != SLOT_ID {
        return CKR_SLOT_ID_INVALID;
    }
    // No mechanisms are implemented yet.
    // SAFETY: forwarded from the caller.
    unsafe { write_list::<CK_MECHANISM_TYPE>(&[], mechanism_list, count) }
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
}
