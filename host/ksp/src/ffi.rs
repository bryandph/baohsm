//! What crosses the C boundary: strings, caller buffers, and the buffers
//! this provider allocates and CNG later gives back to `FreeBuffer`.

use std::alloc::{self, Layout};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::{MaybeUninit, size_of};
use std::ptr;
use std::slice;
use std::sync::{Mutex, MutexGuard, PoisonError};

use windows_sys::Win32::Foundation::{
    NTE_BAD_SIGNATURE, NTE_BUFFER_TOO_SMALL, NTE_INTERNAL_ERROR, NTE_INVALID_PARAMETER,
    NTE_NO_MEMORY, NTE_NOT_SUPPORTED, NTSTATUS, STATUS_BUFFER_TOO_SMALL,
    STATUS_INVALID_BUFFER_SIZE, STATUS_INVALID_PARAMETER, STATUS_INVALID_SIGNATURE,
    STATUS_NOT_SUPPORTED,
};
use windows_sys::Win32::Security::Cryptography::{
    NCRYPT_UI_POLICY_BLOB, NCryptAlgorithmName, NCryptKeyName,
};
use windows_sys::core::{HRESULT, PCWSTR};
use zeroize::Zeroizing;

pub type Result<T> = std::result::Result<T, HRESULT>;

/// Longest string a caller may pass, in UTF-16 units. Names and properties
/// are far shorter; this only stops a missing terminator from being read
/// without end.
const MAX_STRING: usize = 4096;

/// Reads a caller's NUL-terminated UTF-16 string. `None` for a null pointer.
pub unsafe fn string(text: PCWSTR) -> Result<Option<String>> {
    if text.is_null() {
        return Ok(None);
    }
    if !text.is_aligned() {
        return Err(NTE_INVALID_PARAMETER);
    }
    let mut len = 0;
    // SAFETY: the caller passes a NUL-terminated string; no more than
    // MAX_STRING content units plus the required terminator are inspected.
    while unsafe { *text.add(len) } != 0 {
        len += 1;
        if len > MAX_STRING {
            return Err(NTE_INVALID_PARAMETER);
        }
    }
    // SAFETY: the `len` units before the terminator were just read.
    let units = unsafe { slice::from_raw_parts(text, len) };
    String::from_utf16(units)
        .map(Some)
        .map_err(|_| NTE_INVALID_PARAMETER)
}

/// A string as CNG takes it: UTF-16, NUL-terminated.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// A string property's value: UTF-16 with its terminator, as bytes.
pub fn wide_bytes(text: &str) -> Vec<u8> {
    wide(text)
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

/// A `DWORD` property's value.
pub fn dword_bytes(value: u32) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

/// Reads a `DWORD` property value.
pub fn dword(value: &[u8]) -> Result<u32> {
    let bytes: [u8; 4] = value.try_into().map_err(|_| NTE_INVALID_PARAMETER)?;
    Ok(u32::from_le_bytes(bytes))
}

/// Reads a string property value, which may or may not end with its
/// terminator. Anything after a NUL is ignored.
pub fn wide_value(value: &[u8]) -> Result<Zeroizing<String>> {
    if !value.len().is_multiple_of(2) {
        return Err(NTE_INVALID_PARAMETER);
    }
    let units = value
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&unit| unit != 0);
    // The value may be a PIN. Reserve enough UTF-8 space before copying it
    // so growth cannot leave an unwiped prefix in a previous allocation.
    let capacity = units.clone().count().checked_mul(3).ok_or(NTE_NO_MEMORY)?;
    let mut text = Zeroizing::new(String::new());
    text.try_reserve_exact(capacity)
        .map_err(|_| NTE_NO_MEMORY)?;
    for unit in char::decode_utf16(units) {
        text.push(unit.map_err(|_| NTE_INVALID_PARAMETER)?);
    }
    Ok(text)
}

/// A key's UI policy, as a program sets it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UiPolicy {
    pub version: u32,
    pub flags: u32,
    pub title: Option<String>,
    pub friendly_name: Option<String>,
    pub description: Option<String>,
}

/// Reads a `UI Policy` property value. A program sets an
/// `NCRYPT_UI_POLICY`, of pointers, but CNG hands the provider it as an
/// `NCRYPT_UI_POLICY_BLOB`: the version, the flags and the byte length of
/// each string, then the title, the friendly name and the description, in
/// UTF-16. An empty string is taken as none.
pub fn ui_policy(value: &[u8]) -> Result<UiPolicy> {
    let header = size_of::<NCRYPT_UI_POLICY_BLOB>();
    if value.len() < header {
        return Err(NTE_INVALID_PARAMETER);
    }
    let field = |index: usize| dword(&value[4 * index..4 * index + 4]);
    let mut rest = &value[header..];
    let mut text = |index| -> Result<Option<String>> {
        let len = field(index)? as usize;
        if len > rest.len() {
            return Err(NTE_INVALID_PARAMETER);
        }
        let (bytes, after) = rest.split_at(len);
        rest = after;
        let text = wide_value(bytes)?;
        Ok((!text.is_empty()).then(|| text.to_string()))
    };
    Ok(UiPolicy {
        title: text(2)?,
        friendly_name: text(3)?,
        description: text(4)?,
        version: field(0)?,
        flags: field(1)?,
    })
}

/// A `UI Policy` property value, as CNG takes one from the provider: an
/// `NCRYPT_UI_POLICY_BLOB` with these flags and no strings.
pub fn ui_policy_bytes(flags: u32) -> Vec<u8> {
    [1, flags, 0, 0, 0]
        .iter()
        .flat_map(|word: &u32| word.to_le_bytes())
        .collect()
}

/// A caller's input buffer.
pub unsafe fn input<'a>(data: *const u8, len: u32) -> Result<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() || len as usize > isize::MAX as usize {
        return Err(NTE_INVALID_PARAMETER);
    }
    // SAFETY: the caller passes `len` readable bytes at `data`.
    Ok(unsafe { slice::from_raw_parts(data, len as usize) })
}

/// A caller's place to put one value.
pub unsafe fn out<'a, T>(place: *mut T) -> Result<&'a mut MaybeUninit<T>> {
    if !place.is_aligned() {
        return Err(NTE_INVALID_PARAMETER);
    }
    // SAFETY: a non-null pointer the caller passes is writable.
    unsafe { place.cast::<MaybeUninit<T>>().as_mut() }.ok_or(NTE_INVALID_PARAMETER)
}

/// Gives `value` to the caller the CNG way: its length always, and the
/// value itself when there is a buffer, and it is large enough.
pub unsafe fn output(
    value: &[u8],
    buffer: *mut u8,
    capacity: u32,
    written: *mut u32,
) -> Result<()> {
    // SAFETY: as for `out`.
    let written = unsafe { out(written) }?;
    let len = u32::try_from(value.len()).map_err(|_| NTE_INTERNAL_ERROR)?;
    written.write(len);
    if buffer.is_null() {
        return Ok(());
    }
    if capacity < len {
        return Err(NTE_BUFFER_TOO_SMALL);
    }
    // SAFETY: the caller's buffer holds `capacity` bytes, at least `len`.
    unsafe { ptr::copy_nonoverlapping(value.as_ptr(), buffer, value.len()) };
    Ok(())
}

/// The status a CNG primitive returned, as a provider reports it.
pub fn nt(status: NTSTATUS) -> Result<()> {
    match status {
        0 => Ok(()),
        STATUS_INVALID_SIGNATURE => Err(NTE_BAD_SIGNATURE),
        STATUS_BUFFER_TOO_SMALL => Err(NTE_BUFFER_TOO_SMALL),
        STATUS_INVALID_PARAMETER | STATUS_INVALID_BUFFER_SIZE => Err(NTE_INVALID_PARAMETER),
        STATUS_NOT_SUPPORTED => Err(NTE_NOT_SUPPORTED),
        // HRESULT_FROM_NT.
        other => Err(other | 0x1000_0000),
    }
}

/// Every buffer handed out and not yet freed, with its layout, so that
/// `FreeBuffer` can tell its own from anything else.
static BUFFERS: Mutex<BTreeMap<usize, Layout>> = Mutex::new(BTreeMap::new());

fn buffers() -> MutexGuard<'static, BTreeMap<usize, Layout>> {
    BUFFERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A zeroed buffer for the caller, who gives it back to `FreeBuffer`.
fn allocate(len: usize) -> Result<*mut u8> {
    let layout = Layout::from_size_align(len.max(1), 8).map_err(|_| NTE_NO_MEMORY)?;
    // SAFETY: the layout is not zero-sized.
    let buffer = unsafe { alloc::alloc_zeroed(layout) };
    if buffer.is_null() {
        return Err(NTE_NO_MEMORY);
    }
    buffers().insert(buffer as usize, layout);
    Ok(buffer)
}

/// Frees a buffer this provider allocated. Anything else is refused.
pub unsafe fn free(buffer: *mut c_void) -> Result<()> {
    if buffer.is_null() {
        return Ok(());
    }
    let layout = buffers()
        .remove(&(buffer as usize))
        .ok_or(NTE_INVALID_PARAMETER)?;
    // SAFETY: `allocate` made this buffer with this layout, and it was in
    // the table, so it has not been freed.
    unsafe { alloc::dealloc(buffer.cast(), layout) };
    Ok(())
}

/// Copies strings in after a header, returning a pointer to each.
unsafe fn strings_after(buffer: *mut u8, header: usize, texts: &[&[u16]]) -> Vec<*mut u16> {
    // SAFETY: the buffer was sized for the header and every string.
    let mut at = unsafe { buffer.add(header) }.cast::<u16>();
    texts
        .iter()
        .map(|text| {
            let start = at;
            // SAFETY: as above.
            unsafe {
                ptr::copy_nonoverlapping(text.as_ptr(), at, text.len());
                at = at.add(text.len());
            }
            start
        })
        .collect()
}

/// One key's name and algorithm, for `EnumKeys`, in one buffer.
pub fn key_name(name: &str, algorithm: &str) -> Result<*mut NCryptKeyName> {
    let (name, algorithm) = (wide(name), wide(algorithm));
    let header = size_of::<NCryptKeyName>();
    let buffer = allocate(header + 2 * (name.len() + algorithm.len()))?;
    // SAFETY: the buffer was just allocated with room for the header and
    // both strings, and is aligned for the header.
    unsafe {
        let texts = strings_after(buffer, header, &[&name, &algorithm]);
        buffer.cast::<NCryptKeyName>().write(NCryptKeyName {
            pszName: texts[0],
            pszAlgid: texts[1],
            dwLegacyKeySpec: 0,
            dwFlags: 0,
        });
    }
    Ok(buffer.cast())
}

/// An algorithm `EnumAlgorithms` reports.
pub struct Algorithm {
    pub name: &'static str,
    pub class: u32,
    pub operations: u32,
}

/// The algorithms for `EnumAlgorithms`, as one array followed by the names.
pub fn algorithm_list(algorithms: &[Algorithm]) -> Result<*mut NCryptAlgorithmName> {
    let names: Vec<Vec<u16>> = algorithms.iter().map(|alg| wide(alg.name)).collect();
    let header = size_of::<NCryptAlgorithmName>() * algorithms.len();
    let buffer = allocate(header + 2 * names.iter().map(Vec::len).sum::<usize>())?;
    let names: Vec<&[u16]> = names.iter().map(Vec::as_slice).collect();
    // SAFETY: the buffer holds the array and every name after it, and is
    // aligned for the array.
    unsafe {
        let texts = strings_after(buffer, header, &names);
        let list = buffer.cast::<NCryptAlgorithmName>();
        for (index, (alg, text)) in algorithms.iter().zip(texts).enumerate() {
            list.add(index).write(NCryptAlgorithmName {
                pszName: text,
                dwClass: alg.class,
                dwAlgOperations: alg.operations,
                dwFlags: 0,
            });
        }
    }
    Ok(buffer.cast())
}

/// Where `EnumKeys` is in the list: the device handle of the key it
/// returned last. CNG holds it between calls and frees it.
pub fn enum_state(after: u32) -> Result<*mut c_void> {
    let buffer = allocate(size_of::<u32>())?;
    // SAFETY: just allocated, four bytes, aligned.
    unsafe { buffer.cast::<u32>().write(after) };
    Ok(buffer.cast())
}

/// Keep the allocation registered for the whole access. FreeBuffer takes
/// the same lock. Do not hold it across device I/O or a PIN prompt.
unsafe fn with_enum_state<T>(
    state: *mut c_void,
    use_state: impl FnOnce(&mut u32) -> T,
) -> Result<T> {
    let live = buffers();
    if live
        .get(&(state as usize))
        .is_none_or(|layout| layout.size() != size_of::<u32>())
    {
        return Err(NTE_INVALID_PARAMETER);
    }
    // SAFETY: only enum_state allocates four bytes. It initialises the
    // value and all later accesses are serialised by the allocation lock.
    let result = use_state(unsafe { &mut *state.cast::<u32>() });
    drop(live);
    Ok(result)
}

pub unsafe fn read_enum_state(state: *mut c_void) -> Result<u32> {
    // SAFETY: the pointer comes from CNG and is checked under the lock.
    unsafe { with_enum_state(state, |value| *value) }
}

pub unsafe fn write_enum_state(state: *mut c_void, after: u32) -> Result<()> {
    // SAFETY: revalidate after the device call, even if a read succeeded.
    unsafe { with_enum_state(state, |value| *value = after) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_buffers_and_uninitialised_output_slots() {
        let mut written = MaybeUninit::<u32>::uninit();
        let mut bytes = [0xa5; 5];
        // SAFETY: all non-null buffers have the indicated capacities.
        unsafe {
            assert_eq!(input(ptr::null(), 0), Ok(&[][..]));
            assert_eq!(input(ptr::null(), 1), Err(NTE_INVALID_PARAMETER));
            assert_eq!(
                output(b"a", ptr::null_mut(), 0, ptr::null_mut()),
                Err(NTE_INVALID_PARAMETER)
            );
            output(b"abc", bytes.as_mut_ptr().add(1), 3, written.as_mut_ptr()).unwrap();
            assert_eq!(written.assume_init(), 3);
        }
        assert_eq!(bytes, [0xa5, b'a', b'b', b'c', 0xa5]);
    }

    #[test]
    fn ui_policy_lengths_are_checked_before_decoding() {
        let mut blob = ui_policy_bytes(1);
        for n in 0..blob.len() {
            assert_eq!(ui_policy(&blob[..n]), Err(NTE_INVALID_PARAMETER));
        }
        let title = wide_bytes("🔐");
        blob.extend_from_slice(&title);
        for len in [1, 2, 7, u32::MAX] {
            blob[8..12].copy_from_slice(&len.to_le_bytes());
            assert_eq!(ui_policy(&blob), Err(NTE_INVALID_PARAMETER));
        }
        blob[8..12].copy_from_slice(&(title.len() as u32).to_le_bytes());
        assert_eq!(ui_policy(&blob).unwrap().title.as_deref(), Some("🔐"));
    }

    #[test]
    fn a_string_value_is_read_with_or_without_its_terminator() {
        assert_eq!(*wide_value(&wide_bytes("123456")).unwrap(), "123456");
        let bare: Vec<u8> = "ab".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(*wide_value(&bare).unwrap(), "ab");
        assert_eq!(wide_value(&[0x61]), Err(NTE_INVALID_PARAMETER));
        // A lone surrogate is not text.
        assert_eq!(wide_value(&[0x00, 0xd8]), Err(NTE_INVALID_PARAMETER));
    }

    #[test]
    fn output_reports_the_length_and_refuses_a_short_buffer() {
        let mut written = 0;
        unsafe { output(b"abcd", ptr::null_mut(), 0, &mut written) }.unwrap();
        assert_eq!(written, 4);
        let mut small = [0u8; 3];
        assert_eq!(
            unsafe { output(b"abcd", small.as_mut_ptr(), 3, &mut written) },
            Err(NTE_BUFFER_TOO_SMALL)
        );
        let mut room = [0u8; 8];
        unsafe { output(b"abcd", room.as_mut_ptr(), 8, &mut written) }.unwrap();
        assert_eq!((&room[..4], written), (&b"abcd"[..], 4));
    }

    #[test]
    fn only_a_buffer_this_provider_made_is_freed() {
        let name = key_name("signing", "ECDSA_P384").unwrap();
        let read = |text: *mut u16| unsafe { string(text) }.unwrap().unwrap();
        unsafe {
            assert_eq!(read((*name).pszName), "signing");
            assert_eq!(read((*name).pszAlgid), "ECDSA_P384");
        }
        let mut other = 0u64;
        assert_eq!(
            unsafe { free(ptr::addr_of_mut!(other).cast()) },
            Err(NTE_INVALID_PARAMETER)
        );
        assert_eq!(unsafe { free(name.cast()) }, Ok(()));
        assert_eq!(unsafe { free(name.cast()) }, Err(NTE_INVALID_PARAMETER));
    }

    #[test]
    fn a_state_is_only_read_from_an_enum_state() {
        let state = enum_state(7).unwrap();
        assert_eq!(unsafe { read_enum_state(state) }, Ok(7));
        unsafe { write_enum_state(state, 9) }.unwrap();
        assert_eq!(unsafe { read_enum_state(state) }, Ok(9));
        let name = key_name("a", "RSA").unwrap();
        assert_eq!(
            unsafe { read_enum_state(name.cast()) },
            Err(NTE_INVALID_PARAMETER)
        );
        unsafe {
            free(state).unwrap();
            assert_eq!(write_enum_state(state, 10), Err(NTE_INVALID_PARAMETER));
            assert_eq!(read_enum_state(state), Err(NTE_INVALID_PARAMETER));
            free(name.cast()).unwrap();
        }
    }
}
