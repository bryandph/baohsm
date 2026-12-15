//! CNG key storage provider for a baohsm device.
//!
//! Windows programs that use CNG, such as certutil, certreq, signtool and
//! the certificate store, reach a key through the key storage provider that
//! holds it. This is one: a DLL that Windows loads into each program that
//! opens it, registered with `regsvr32` (see [`DllRegisterServer`]).
//!
//! It finds the device as the PKCS#11 module does, from `BAOHSM_DEVICE` or
//! `BAOHSM_SOCKET`, and holds the link open while the program has the
//! provider open, because the device ends a login when its link closes.
//!
//! It offers the device's RSA, ECDSA and ML-DSA keys, named by their labels. The
//! private-key operations, signing and OAEP decryption, run on the device.
//! The public-key ones, encryption and checking a signature, need no
//! secret, so they go to Windows' own primitives with the public key.
//!
//! The PIN comes from the program, as the `SmartCardPin` property of the
//! provider or of a key, or else from the user, whom the provider asks in a
//! dialog of its own unless the program said not to.

#![cfg(windows)]
#![allow(non_snake_case)]
// The entry points have the safety contract CNG defines for them.
#![allow(clippy::missing_safety_doc)]

mod alg;
mod ffi;
mod prompt;
mod register;
mod state;

use std::ffi::c_void;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;

use windows_sys::Win32::Foundation::{
    HANDLE, NTE_BUFFER_TOO_SMALL, NTE_INTERNAL_ERROR, NTE_INVALID_PARAMETER, NTE_NOT_SUPPORTED,
    NTSTATUS, STATUS_INVALID_PARAMETER,
};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::core::{HRESULT, PCWSTR};

pub use register::{DllRegisterServer, DllUnregisterServer};

/// For tests, which cannot type into a dialog: put another prompt in its
/// place. Not part of the provider's interface.
#[doc(hidden)]
pub mod test_support {
    pub use crate::prompt::{Answer, Prompt, Request, replace};
}

use ffi::Result;
use state::ksp;

/// The name the provider is registered under, which programs open it by.
pub const PROVIDER_NAME: &str = "baohsm Key Storage Provider";

/// Runs an entry point, turning a panic into `NTE_INTERNAL_ERROR`. A panic
/// is a bug in the provider; it must not unwind into the program, nor take
/// the program down with it. The link is dropped, since the panic may have
/// come in the middle of an exchange with the device.
fn entry(body: impl FnOnce() -> Result<()>) -> HRESULT {
    match panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => 0,
        Ok(Err(status)) => status,
        Err(_) => {
            let _ = panic::catch_unwind(state::link_lost);
            NTE_INTERNAL_ERROR
        }
    }
}

/// A caller's string that must be there.
unsafe fn required(text: PCWSTR) -> Result<String> {
    // SAFETY: the caller passes a string or null.
    unsafe { ffi::string(text) }?.ok_or(NTE_INVALID_PARAMETER)
}

static TABLE: NCRYPT_KEY_STORAGE_FUNCTION_TABLE = NCRYPT_KEY_STORAGE_FUNCTION_TABLE {
    Version: BCRYPT_INTERFACE_VERSION {
        MajorVersion: 1,
        MinorVersion: 0,
    },
    OpenProvider: Some(open_provider),
    OpenKey: Some(open_key),
    CreatePersistedKey: Some(create_persisted_key),
    GetProviderProperty: Some(get_provider_property),
    GetKeyProperty: Some(get_key_property),
    SetProviderProperty: Some(set_provider_property),
    SetKeyProperty: Some(set_key_property),
    FinalizeKey: Some(finalize_key),
    DeleteKey: Some(delete_key),
    FreeProvider: Some(free_provider),
    FreeKey: Some(free_key),
    FreeBuffer: Some(free_buffer),
    Encrypt: Some(encrypt),
    Decrypt: Some(decrypt),
    IsAlgSupported: Some(is_alg_supported),
    EnumAlgorithms: Some(enum_algorithms),
    EnumKeys: Some(enum_keys),
    ImportKey: Some(import_key),
    ExportKey: Some(export_key),
    SignHash: Some(sign_hash),
    VerifySignature: Some(verify_signature),
    PromptUser: Some(prompt_user),
    NotifyChangeKey: Some(notify_change_key),
    SecretAgreement: Some(secret_agreement),
    DeriveKey: Some(derive_key),
    FreeSecret: Some(free_secret),
    // Version 1 of the table ends here.
    KeyDerivation: None,
    CreateClaim: None,
    VerifyClaim: None,
};

/// What CNG calls to load the provider: the table of its functions.
#[no_mangle]
pub unsafe extern "system" fn GetKeyStorageInterface(
    _name: PCWSTR,
    table: *mut *mut NCRYPT_KEY_STORAGE_FUNCTION_TABLE,
    _flags: u32,
) -> NTSTATUS {
    if table.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked for null; the caller only reads the table.
    unsafe { *table = ptr::addr_of!(TABLE).cast_mut() };
    0
}

unsafe extern "system" fn open_provider(
    provider: *mut NCRYPT_PROV_HANDLE,
    _name: PCWSTR,
    _flags: u32,
) -> HRESULT {
    entry(|| {
        // SAFETY: CNG passes a place for the handle.
        unsafe { ffi::out(provider) }?.write(ksp().open_provider());
        Ok(())
    })
}

unsafe extern "system" fn open_key(
    provider: NCRYPT_PROV_HANDLE,
    key: *mut NCRYPT_KEY_HANDLE,
    name: PCWSTR,
    _legacy_key_spec: u32,
    flags: u32,
) -> HRESULT {
    entry(|| {
        // SAFETY: CNG passes a place for the handle, and a string.
        let key = unsafe { ffi::out(key) }?;
        let name = unsafe { required(name) }?;
        key.write(ksp().open_key(provider, &name, flags)?);
        Ok(())
    })
}

unsafe extern "system" fn create_persisted_key(
    provider: NCRYPT_PROV_HANDLE,
    key: *mut NCRYPT_KEY_HANDLE,
    algorithm: PCWSTR,
    name: PCWSTR,
    _legacy_key_spec: u32,
    flags: u32,
) -> HRESULT {
    entry(|| {
        // SAFETY: as for `open_key`.
        let key = unsafe { ffi::out(key) }?;
        let algorithm = unsafe { required(algorithm) }?;
        // A key without a name is ephemeral, which a key on the device
        // cannot be.
        let name = unsafe { ffi::string(name) }?.ok_or(NTE_NOT_SUPPORTED)?;
        let overwrite = flags & NCRYPT_OVERWRITE_KEY_FLAG != 0;
        key.write(ksp().create_key(provider, &algorithm, name, overwrite)?);
        Ok(())
    })
}

unsafe extern "system" fn get_provider_property(
    provider: NCRYPT_PROV_HANDLE,
    property: PCWSTR,
    output: *mut u8,
    capacity: u32,
    written: *mut u32,
    _flags: u32,
) -> HRESULT {
    entry(|| {
        // SAFETY: CNG passes a string, and a buffer as `output` describes.
        let property = unsafe { required(property) }?;
        let value = ksp().provider_property(provider, &property)?;
        unsafe { ffi::output(&value, output, capacity, written) }
    })
}

unsafe extern "system" fn get_key_property(
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
    property: PCWSTR,
    output: *mut u8,
    capacity: u32,
    written: *mut u32,
    _flags: u32,
) -> HRESULT {
    entry(|| {
        // SAFETY: as for `get_provider_property`.
        let property = unsafe { required(property) }?;
        let value = ksp().key_property(provider, key, &property)?;
        unsafe { ffi::output(&value, output, capacity, written) }
    })
}

unsafe extern "system" fn set_provider_property(
    provider: NCRYPT_PROV_HANDLE,
    property: PCWSTR,
    input: *const u8,
    len: u32,
    _flags: u32,
) -> HRESULT {
    entry(|| {
        // SAFETY: CNG passes a string, and `len` bytes at `input`.
        let property = unsafe { required(property) }?;
        let value = unsafe { ffi::input(input, len) }?;
        ksp().set_provider_property(provider, &property, value)
    })
}

unsafe extern "system" fn set_key_property(
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
    property: PCWSTR,
    input: *const u8,
    len: u32,
    _flags: u32,
) -> HRESULT {
    entry(|| {
        // SAFETY: as for `set_provider_property`.
        let property = unsafe { required(property) }?;
        let value = unsafe { ffi::input(input, len) }?;
        ksp().set_key_property(provider, key, &property, value)
    })
}

unsafe extern "system" fn finalize_key(
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
    flags: u32,
) -> HRESULT {
    entry(|| ksp().finalize(provider, key, flags))
}

unsafe extern "system" fn delete_key(
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
    flags: u32,
) -> HRESULT {
    entry(|| ksp().delete_key(provider, key, flags))
}

unsafe extern "system" fn free_provider(provider: NCRYPT_PROV_HANDLE) -> HRESULT {
    entry(|| ksp().free_provider(provider))
}

unsafe extern "system" fn free_key(
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
) -> HRESULT {
    entry(|| ksp().free_key(provider, key))
}

unsafe extern "system" fn free_buffer(buffer: *mut c_void) -> HRESULT {
    // SAFETY: only a buffer this provider made is freed.
    entry(|| unsafe { ffi::free(buffer) })
}

unsafe extern "system" fn encrypt(
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
    input: *const u8,
    len: u32,
    padding: *const c_void,
    output: *mut u8,
    capacity: u32,
    written: *mut u32,
    flags: u32,
) -> HRESULT {
    entry(|| {
        let info = ksp().stored(provider, key)?;
        // SAFETY: CNG passes `len` bytes at `input`, and the padding and
        // output go to Windows' RSA as they came.
        // In-place encryption is allowed. Keep raw pointers across BCrypt
        // so no shared Rust slice aliases the writable output.
        if (len != 0 && input.is_null()) || written.is_null() {
            return Err(NTE_INVALID_PARAMETER);
        }
        unsafe { alg::encrypt(&info, input, len, padding, output, capacity, written, flags) }
    })
}

unsafe extern "system" fn decrypt(
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
    input: *const u8,
    len: u32,
    padding: *const c_void,
    output: *mut u8,
    capacity: u32,
    written: *mut u32,
    flags: u32,
) -> HRESULT {
    entry(|| {
        let info = ksp().stored(provider, key)?;
        // SAFETY: CNG passes the padding its flags name, `len` bytes at
        // `input`, a place for the length, and a buffer or null.
        let oaep = unsafe { alg::oaep(flags, padding) }?;
        let written = unsafe { ffi::out(written) }?;
        if output.is_null() {
            // Asked how much room to leave: as much as the key can hold.
            written.write(alg::oaep_capacity(&info, oaep.hash) as u32);
            return Ok(());
        }
        let ciphertext = unsafe { ffi::input(input, len) }?;
        let request = alg::decrypt_request(&info, oaep, ciphertext)?;
        let plaintext = ksp().operate(provider, key, request, flags)?;
        unsafe { ffi::output(&plaintext, output, capacity, written.as_mut_ptr()) }
    })
}

unsafe extern "system" fn is_alg_supported(
    provider: NCRYPT_PROV_HANDLE,
    algorithm: PCWSTR,
    _flags: u32,
) -> HRESULT {
    entry(|| {
        ksp().check_provider(provider)?;
        // SAFETY: CNG passes a string.
        let algorithm = unsafe { required(algorithm) }?;
        alg::Spec::new(&algorithm).map(drop)
    })
}

unsafe extern "system" fn enum_algorithms(
    provider: NCRYPT_PROV_HANDLE,
    operations: u32,
    count: *mut u32,
    list: *mut *mut NCryptAlgorithmName,
    _flags: u32,
) -> HRESULT {
    entry(|| {
        ksp().check_provider(provider)?;
        // SAFETY: CNG passes a place for each.
        let (count, list) = unsafe { (ffi::out(count)?, ffi::out(list)?) };
        let algorithms = alg::algorithms(operations);
        list.write(ffi::algorithm_list(&algorithms)?);
        count.write(algorithms.len() as u32);
        Ok(())
    })
}

unsafe extern "system" fn enum_keys(
    provider: NCRYPT_PROV_HANDLE,
    _scope: PCWSTR,
    name: *mut *mut NCryptKeyName,
    state: *mut *mut c_void,
    flags: u32,
) -> HRESULT {
    entry(|| {
        // SAFETY: CNG passes a place for each, and a state that is null at
        // first and after that one this provider made.
        let name = unsafe { ffi::out(name) }?;
        // Unlike the output name, the cursor is an initialised in/out value.
        let state = unsafe { ffi::out(state)?.assume_init_mut() };
        let after = match state.is_null() {
            true => None,
            false => Some(unsafe { ffi::read_enum_state(*state) }?),
        };
        let info = ksp().next_key(provider, after, flags)?;
        let algorithm = alg::algorithm(info.kind).ok_or(NTE_INTERNAL_ERROR)?;
        let found = ffi::key_name(&info.label, algorithm)?;
        let updated = if state.is_null() {
            ffi::enum_state(info.handle).map(|made| *state = made)
        } else {
            // SAFETY: CNG supplied the cursor. The helper checks it again.
            unsafe { ffi::write_enum_state(*state, info.handle) }
        };
        if let Err(err) = updated {
            // SAFETY: just allocated and not yet handed to CNG.
            let _ = unsafe { ffi::free(found.cast()) };
            return Err(err);
        }
        name.write(found);
        Ok(())
    })
}

/// A key cannot be put on the device: it makes its own.
unsafe extern "system" fn import_key(
    _provider: NCRYPT_PROV_HANDLE,
    _import_key: NCRYPT_KEY_HANDLE,
    _blob_type: PCWSTR,
    _parameters: *const BCryptBufferDesc,
    _key: *mut NCRYPT_KEY_HANDLE,
    _data: *const u8,
    _len: u32,
    _flags: u32,
) -> HRESULT {
    NTE_NOT_SUPPORTED
}

unsafe extern "system" fn export_key(
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
    export_key: NCRYPT_KEY_HANDLE,
    blob_type: PCWSTR,
    _parameters: *const BCryptBufferDesc,
    output: *mut u8,
    capacity: u32,
    written: *mut u32,
    _flags: u32,
) -> HRESULT {
    entry(|| {
        // Only the public half leaves, and it is not wrapped.
        if export_key != 0 {
            return Err(NTE_NOT_SUPPORTED);
        }
        let info = ksp().stored(provider, key)?;
        // SAFETY: CNG passes a string, and a buffer as `output` describes.
        let blob_type = unsafe { required(blob_type) }?;
        let blob = alg::public_blob(&info, &blob_type)?;
        unsafe { ffi::output(&blob, output, capacity, written) }
    })
}

unsafe extern "system" fn sign_hash(
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
    padding: *const c_void,
    hash: *const u8,
    hash_len: u32,
    signature: *mut u8,
    capacity: u32,
    written: *mut u32,
    flags: u32,
) -> HRESULT {
    entry(|| {
        let info = ksp().stored(provider, key)?;
        // SAFETY: CNG passes the padding its flags name, `hash_len` bytes
        // at `hash`, a place for the length, and a buffer or null.
        let scheme = unsafe { alg::scheme(flags, padding) }?;
        let written = unsafe { ffi::out(written) }?;
        let len = alg::signature_len(&info) as u32;
        written.write(len);
        if signature.is_null() {
            return Ok(());
        }
        if capacity < len {
            return Err(NTE_BUFFER_TOO_SMALL);
        }
        let hash = unsafe { ffi::input(hash, hash_len) }?;
        let request = alg::sign_request(&info, scheme, hash)?;
        let made = ksp().operate(provider, key, request, flags)?;
        unsafe { ffi::output(&made, signature, capacity, written.as_mut_ptr()) }
    })
}

unsafe extern "system" fn verify_signature(
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
    padding: *const c_void,
    hash: *const u8,
    hash_len: u32,
    signature: *const u8,
    signature_len: u32,
    flags: u32,
) -> HRESULT {
    entry(|| {
        let info = ksp().stored(provider, key)?;
        // SAFETY: CNG passes the lengths it gives, and the padding goes to
        // Windows' own primitive as it came.
        let hash = unsafe { ffi::input(hash, hash_len) }?;
        let signature = unsafe { ffi::input(signature, signature_len) }?;
        unsafe { alg::verify(&info, padding, hash, signature, flags) }
    })
}

unsafe extern "system" fn prompt_user(
    _provider: NCRYPT_PROV_HANDLE,
    _key: NCRYPT_KEY_HANDLE,
    _operation: PCWSTR,
    _flags: u32,
) -> HRESULT {
    NTE_NOT_SUPPORTED
}

unsafe extern "system" fn notify_change_key(
    _provider: NCRYPT_PROV_HANDLE,
    _event: *mut HANDLE,
    _flags: u32,
) -> HRESULT {
    NTE_NOT_SUPPORTED
}

/// ECDH is not offered: the device's EC keys only sign.
unsafe extern "system" fn secret_agreement(
    _provider: NCRYPT_PROV_HANDLE,
    _private: NCRYPT_KEY_HANDLE,
    _public: NCRYPT_KEY_HANDLE,
    _secret: *mut NCRYPT_SECRET_HANDLE,
    _flags: u32,
) -> HRESULT {
    NTE_NOT_SUPPORTED
}

unsafe extern "system" fn derive_key(
    _provider: NCRYPT_PROV_HANDLE,
    _secret: NCRYPT_SECRET_HANDLE,
    _kdf: PCWSTR,
    _parameters: *const BCryptBufferDesc,
    _output: *mut u8,
    _capacity: u32,
    _written: *mut u32,
    _flags: u32,
) -> HRESULT {
    NTE_NOT_SUPPORTED
}

unsafe extern "system" fn free_secret(
    _provider: NCRYPT_PROV_HANDLE,
    _secret: NCRYPT_SECRET_HANDLE,
) -> HRESULT {
    NTE_NOT_SUPPORTED
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;

    #[test]
    fn provider_writes_uninitialised_outputs_and_returns_one_owned_list() {
        let mut handle = MaybeUninit::uninit();
        let mut count = MaybeUninit::uninit();
        let mut list = MaybeUninit::uninit();
        // SAFETY: the outputs are aligned, writable and read only on success.
        // The strings are read while the provider's allocation is live.
        unsafe {
            assert_eq!(open_provider(handle.as_mut_ptr(), ptr::null(), 0), 0);
            let handle = handle.assume_init();
            assert_eq!(
                enum_algorithms(handle, 0, count.as_mut_ptr(), list.as_mut_ptr(), 0),
                0
            );
            let list = list.assume_init();
            let expected = alg::algorithms(0);
            assert_eq!(count.assume_init() as usize, expected.len());
            for (index, algorithm) in expected.iter().enumerate() {
                let item = &*list.add(index);
                assert_eq!(required(item.pszName).unwrap(), algorithm.name);
                assert_eq!(item.dwAlgOperations, algorithm.operations);
            }
            assert_eq!(free_buffer(list.cast()), 0);
            assert_eq!(free_provider(handle), 0);
        }
    }
}
