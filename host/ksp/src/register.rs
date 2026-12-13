//! Registering the provider with Windows, which `regsvr32` does by calling
//! these from an elevated prompt, once the DLL is in System32:
//!
//! ```text
//! copy baohsm_ksp.dll %SystemRoot%\System32\
//! regsvr32 %SystemRoot%\System32\baohsm_ksp.dll
//! regsvr32 /u %SystemRoot%\System32\baohsm_ksp.dll
//! ```
//!
//! CNG records only the DLL's file name and loads it from System32, as it
//! does its own providers, so a copy anywhere else is refused here rather
//! than registered and then never found.

use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_BAD_PATHNAME, HMODULE, NTE_INTERNAL_ERROR};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameW, GetModuleHandleExW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::core::HRESULT;

use crate::PROVIDER_NAME;
use crate::ffi::{self, Result};

/// The longest path the DLL may be at, in UTF-16 units.
const MAX_PATH: usize = 32 * 1024;

/// Registers the provider for every user of this machine. Needs an
/// administrator.
#[no_mangle]
pub unsafe extern "system" fn DllRegisterServer() -> HRESULT {
    match register() {
        Ok(()) => 0,
        Err(status) => status,
    }
}

/// Removes the provider. Keys stay on the device.
#[no_mangle]
pub unsafe extern "system" fn DllUnregisterServer() -> HRESULT {
    let name = ffi::wide(PROVIDER_NAME);
    // SAFETY: plain calls with NUL-terminated strings. Removing what is
    // not there fails, which is no reason to stop.
    unsafe {
        BCryptRemoveContextFunctionProvider(
            CRYPT_LOCAL,
            ptr::null(),
            NCRYPT_KEY_STORAGE_INTERFACE,
            NCRYPT_KEY_STORAGE_ALGORITHM,
            name.as_ptr(),
        );
        match ffi::nt(BCryptUnregisterProvider(name.as_ptr())) {
            Ok(()) => 0,
            Err(status) => status,
        }
    }
}

fn register() -> Result<()> {
    let path = String::from_utf16(&own_path()?).map_err(|_| NTE_INTERNAL_ERROR)?;
    let (directory, file) = path.rsplit_once('\\').ok_or(NTE_INTERNAL_ERROR)?;
    if !directory.eq_ignore_ascii_case(&system_directory()?) {
        // HRESULT_FROM_WIN32: regsvr32 shows "The specified path is invalid."
        return Err((ERROR_BAD_PATHNAME | 0x8007_0000) as HRESULT);
    }
    let mut image = ffi::wide(file);
    let name = ffi::wide(PROVIDER_NAME);
    let mut functions = [NCRYPT_KEY_STORAGE_ALGORITHM.cast_mut()];
    let mut interface = CRYPT_INTERFACE_REG {
        dwInterface: NCRYPT_KEY_STORAGE_INTERFACE,
        dwFlags: CRYPT_LOCAL,
        cFunctions: functions.len() as u32,
        rgpszFunctions: functions.as_mut_ptr(),
    };
    let mut interfaces = [ptr::addr_of_mut!(interface)];
    let mut user_mode = CRYPT_IMAGE_REG {
        pszImage: image.as_mut_ptr(),
        cInterfaces: interfaces.len() as u32,
        rgpInterfaces: interfaces.as_mut_ptr(),
    };
    let registration = CRYPT_PROVIDER_REG {
        cAliases: 0,
        rgpszAliases: ptr::null_mut(),
        pUM: &mut user_mode,
        pKM: ptr::null_mut(),
    };
    // SAFETY: every pointer is to a local that outlives the calls.
    unsafe {
        ffi::nt(BCryptRegisterProvider(
            name.as_ptr(),
            CRYPT_OVERWRITE,
            &registration,
        ))?;
        // Registering again must not fail on the entry the first time made.
        BCryptRemoveContextFunctionProvider(
            CRYPT_LOCAL,
            ptr::null(),
            NCRYPT_KEY_STORAGE_INTERFACE,
            NCRYPT_KEY_STORAGE_ALGORITHM,
            name.as_ptr(),
        );
        ffi::nt(BCryptAddContextFunctionProvider(
            CRYPT_LOCAL,
            ptr::null(),
            NCRYPT_KEY_STORAGE_INTERFACE,
            NCRYPT_KEY_STORAGE_ALGORITHM,
            name.as_ptr(),
            CRYPT_PRIORITY_BOTTOM,
        ))
    }
}

/// This DLL's module handle.
pub(crate) fn module() -> Result<HMODULE> {
    let mut module: HMODULE = ptr::null_mut();
    let here = DllRegisterServer as *const () as *const u16;
    // SAFETY: any address inside the DLL names it; its reference count is
    // left alone.
    let found = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            here,
            &mut module,
        )
    };
    if found == 0 {
        return Err(NTE_INTERNAL_ERROR);
    }
    Ok(module)
}

/// The system directory, where CNG loads providers from.
fn system_directory() -> Result<String> {
    let mut directory = vec![0u16; MAX_PATH];
    // SAFETY: the buffer holds MAX_PATH units.
    let len = unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), MAX_PATH as u32) } as usize;
    if len == 0 || len >= MAX_PATH {
        return Err(NTE_INTERNAL_ERROR);
    }
    String::from_utf16(&directory[..len]).map_err(|_| NTE_INTERNAL_ERROR)
}

/// The full path of this DLL.
fn own_path() -> Result<Vec<u16>> {
    let module = module()?;
    let mut path = vec![0u16; MAX_PATH];
    // SAFETY: the buffer holds MAX_PATH units.
    let len = unsafe { GetModuleFileNameW(module, path.as_mut_ptr(), MAX_PATH as u32) } as usize;
    if len == 0 || len >= MAX_PATH {
        return Err(NTE_INTERNAL_ERROR);
    }
    path.truncate(len);
    Ok(path)
}
