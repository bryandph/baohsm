//! The module's C boundary: what it makes of the pointers and lengths a
//! caller passes, and what it writes back. These make no system calls, so
//! they also run under Miri, which checks that no slice is made outside the
//! memory a test lends and nothing is read or written past it.

use super::*;

/// A byte the module must not write.
const UNTOUCHED: u8 = 0xa5;

#[test]
fn small_lengths_and_zero_sized_items_are_taken() {
    assert_eq!(caller_len::<u8>(0), Some(0));
    assert_eq!(caller_len::<u8>(1), Some(1));
    // Zero-sized items take no room however many there are.
    assert_eq!(
        caller_len::<()>(CK_ULONG::MAX),
        Some(CK_ULONG::MAX as usize)
    );
}

/// On Windows a `CK_ULONG` is 32 bits, so no count a caller can pass names
/// more than an allocation can hold.
#[test]
#[cfg(windows)]
fn every_32_bit_length_fits() {
    assert_eq!(
        caller_len::<u8>(CK_ULONG::MAX),
        Some(CK_ULONG::MAX as usize)
    );
    assert_eq!(
        caller_len::<CK_ATTRIBUTE>(CK_ULONG::MAX),
        Some(CK_ULONG::MAX as usize)
    );
}

/// Elsewhere a `CK_ULONG` is as wide as a `usize`, and a caller can pass a
/// count no allocation could hold.
#[test]
#[cfg(not(windows))]
fn lengths_beyond_any_allocation_are_refused() {
    let largest = isize::MAX as CK_ULONG;
    assert_eq!(caller_len::<u8>(largest), Some(isize::MAX as usize));
    assert_eq!(caller_len::<u8>(largest + 1), None);
    assert_eq!(caller_len::<u8>(CK_ULONG::MAX), None);
    let size = std::mem::size_of::<CK_ATTRIBUTE>() as CK_ULONG;
    assert_eq!(
        caller_len::<CK_ATTRIBUTE>(largest / size),
        Some(isize::MAX as usize / size as usize)
    );
    assert_eq!(caller_len::<CK_ATTRIBUTE>(largest / size + 1), None);
    // A count whose size in bytes wraps round.
    assert_eq!(caller_len::<CK_ATTRIBUTE>(CK_ULONG::MAX / 2), None);
}

#[test]
fn every_null_and_empty_combination_is_handled() {
    let data = [1u8, 2, 3];
    // SAFETY, for each call: the pointer is null or points to `data`, and
    // no count exceeds what it holds unless it must be refused unread.
    unsafe {
        assert_eq!(caller_items::<u8>(ptr::null(), 0), Ok(&[][..]));
        assert_eq!(caller_items::<u8>(ptr::null(), 1), Err(CKR_ARGUMENTS_BAD));
        assert_eq!(caller_items(data.as_ptr(), 0), Ok(&[][..]));
        assert_eq!(caller_items(data.as_ptr(), 3), Ok(&data[..]));
        assert_eq!(caller_items(data.as_ptr(), 2), Ok(&data[..2]));
        // Refused before anything is read. On Windows a `CK_ULONG` is 32
        // bits, its largest value a length an allocation can have, and a
        // caller that lies about it is believed, as by any C interface.
        #[cfg(not(windows))]
        assert_eq!(
            caller_items(data.as_ptr(), CK_ULONG::MAX),
            Err(CKR_ARGUMENTS_BAD)
        );
        assert_eq!(bytes(ptr::null(), 0), Ok(&[][..]));
        assert_eq!(bytes(ptr::null(), 4), Err(CKR_ARGUMENTS_BAD));
        // A PIN pad is not there, so a null PIN is refused even when empty,
        // and a PIN too long for the device is refused unread.
        assert_eq!(pin_bytes(ptr::null(), 0), Err(CKR_ARGUMENTS_BAD));
        assert_eq!(
            pin_bytes(data.as_ptr(), CK_ULONG::MAX),
            Err(CKR_PIN_LEN_RANGE)
        );
        assert_eq!(pin_bytes(data.as_ptr(), 3), Ok(&data[..]));

        let mut out = [UNTOUCHED; 4];
        assert!(caller_items_mut::<u8>(ptr::null_mut(), 0).is_ok_and(|s| s.is_empty()));
        assert_eq!(
            caller_items_mut::<u8>(ptr::null_mut(), 1).err(),
            Some(CKR_ARGUMENTS_BAD)
        );
        #[cfg(not(windows))]
        assert_eq!(
            caller_items_mut(out.as_mut_ptr(), CK_ULONG::MAX).err(),
            Some(CKR_ARGUMENTS_BAD)
        );
        caller_items_mut(out.as_mut_ptr(), 2).unwrap().fill(0);
        assert_eq!(out, [0, 0, UNTOUCHED, UNTOUCHED]);
    }
}

#[test]
fn a_list_is_written_only_when_it_fits() {
    let items: [CK_SLOT_ID; 3] = [7, 8, 9];
    let mut count: CK_ULONG = 0;
    // SAFETY, for each call: `count` and `buffer` are live, and `count`
    // never says the buffer holds more than it does.
    unsafe {
        assert_eq!(
            write_list(&items, ptr::null_mut(), ptr::null_mut()),
            Err(CKR_ARGUMENTS_BAD)
        );
        // No buffer: only the count.
        assert_eq!(write_list(&items, ptr::null_mut(), &mut count), Ok(()));
        assert_eq!(count, 3);
        // Too short: the count, and nothing in the buffer.
        let mut buffer = [0xffff; 4];
        count = 2;
        assert_eq!(
            write_list(&items, buffer.as_mut_ptr(), &mut count),
            Err(CKR_BUFFER_TOO_SMALL)
        );
        assert_eq!((count, buffer), (3, [0xffff; 4]));
        // Long enough: the items, and nothing after them.
        count = 4;
        assert_eq!(write_list(&items, buffer.as_mut_ptr(), &mut count), Ok(()));
        assert_eq!((count, buffer), (3, [7, 8, 9, 0xffff]));
        // An empty list into no buffer.
        count = 5;
        assert_eq!(
            write_list::<CK_SLOT_ID>(&[], ptr::null_mut(), &mut count),
            Ok(())
        );
        assert_eq!(count, 0);
    }
}

#[test]
fn a_short_signature_buffer_gets_only_the_length() {
    let mut buffer = [UNTOUCHED; 8];
    let mut len: CK_ULONG = 4;
    // SAFETY, for each call: the pointers are null or live.
    unsafe {
        assert_eq!(room_for(buffer.as_mut_ptr(), ptr::null_mut(), 6), Ok(true));
        assert_eq!(room_for(ptr::null_mut(), &mut len, 6), Ok(false));
        assert_eq!(len, 6);
        len = 5;
        assert_eq!(
            room_for(buffer.as_mut_ptr(), &mut len, 6),
            Err(CKR_BUFFER_TOO_SMALL)
        );
        assert_eq!(len, 6);
        len = 8;
        assert_eq!(room_for(buffer.as_mut_ptr(), &mut len, 6), Ok(true));
        assert_eq!(len, 8);
    }
    assert_eq!(buffer, [UNTOUCHED; 8]);
}

/// A module with one session holding an AES-GCM operation, and no device:
/// what runs before the device would be asked.
fn module_with_an_operation(decrypt: bool) -> Module {
    let mut module = super::module_without_a_device();
    module.sessions.insert(
        1,
        Session {
            read_write: false,
            found: None,
            sign: None,
            crypt: Some(Crypt {
                pending_query: false,
                decrypt,
                key: 1,
                params: CryptParams::Gcm {
                    nonce: std::vec![0; GCM_NONCE_LEN],
                    aad: Vec::new(),
                },
                parts: Zeroizing::new(Vec::new()),
            }),
        },
    );
    module
}

#[test]
fn a_short_output_buffer_gets_only_the_length() {
    let _turn = super::TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let mut input = [1u8; 20];
    let mut output = [UNTOUCHED; 64];
    for decrypt in [false, true] {
        let needed = if decrypt {
            20 - GCM_TAG_LEN
        } else {
            20 + GCM_TAG_LEN
        };
        let mut module = module_with_an_operation(decrypt);
        let input = Some((input.as_mut_ptr(), 20));
        let mut len: CK_ULONG = 0;
        // SAFETY, for each call: the buffers are live and `len` never says
        // the output holds more than it does.
        unsafe {
            // No buffer: the length, and the operation stays.
            let rv = crypt(&mut module, 1, input, ptr::null_mut(), &mut len, decrypt);
            assert_eq!((rv, len as usize), (Ok(()), needed));
            assert!(module.sessions[&1].crypt.is_some());
            // One byte short: the length, nothing written, and it stays.
            len = needed as CK_ULONG - 1;
            let rv = crypt(
                &mut module,
                1,
                input,
                output.as_mut_ptr(),
                &mut len,
                decrypt,
            );
            assert_eq!((rv, len as usize), (Err(CKR_BUFFER_TOO_SMALL), needed));
            assert!(module.sessions[&1].crypt.is_some());
            // No length pointer: refused, and the operation ends.
            let rv = crypt(
                &mut module,
                1,
                input,
                output.as_mut_ptr(),
                ptr::null_mut(),
                decrypt,
            );
            assert_eq!(rv, Err(CKR_ARGUMENTS_BAD));
            assert!(module.sessions[&1].crypt.is_none());
        }
        assert_eq!(output, [UNTOUCHED; 64]);
    }
}

#[test]
fn an_impossible_input_length_is_refused_unread() {
    let _turn = super::TURN.lock().unwrap_or_else(PoisonError::into_inner);
    // A pointer to one byte with lengths no buffer could have: nothing may
    // be read through it.
    let mut input = [0u8];
    let mut output = [UNTOUCHED; 4];
    for (decrypt, len, expected) in [
        (false, CK_ULONG::MAX, CKR_DATA_LEN_RANGE),
        (false, (MAX_CRYPT_LEN + 1) as CK_ULONG, CKR_DATA_LEN_RANGE),
        (true, CK_ULONG::MAX - 3, CKR_ENCRYPTED_DATA_LEN_RANGE),
        (true, 3, CKR_ENCRYPTED_DATA_LEN_RANGE),
    ] {
        let mut module = module_with_an_operation(decrypt);
        let mut out_len: CK_ULONG = 4;
        // SAFETY: refused before the input or output is touched.
        let rv = unsafe {
            crypt(
                &mut module,
                1,
                Some((input.as_mut_ptr(), len)),
                output.as_mut_ptr(),
                &mut out_len,
                decrypt,
            )
        };
        assert_eq!(rv, Err(expected), "{len}");
    }
    assert_eq!(output, [UNTOUCHED; 4]);
}

#[test]
fn a_null_input_is_refused_unless_it_is_empty() {
    let _turn = super::TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let mut module = module_with_an_operation(false);
    let mut output = [UNTOUCHED; 64];
    let mut len: CK_ULONG = 64;
    // SAFETY: the null input says it holds 5 bytes, which must be refused.
    let rv = unsafe {
        crypt(
            &mut module,
            1,
            Some((ptr::null_mut(), 5)),
            output.as_mut_ptr(),
            &mut len,
            false,
        )
    };
    assert_eq!(rv, Err(CKR_ARGUMENTS_BAD));
    assert_eq!(output, [UNTOUCHED; 64]);
}

#[test]
fn object_handles_encode_and_decode_exactly() {
    use objects::{Class, device_handle, handle, has_handle};
    for device in [1, 2, 3, 0x7fff_ffff, 0x8000_0000, u32::MAX - 1, u32::MAX] {
        // Above this, which on Windows is 2^31 - 1, the device's answer is
        // refused before a handle is made.
        if !has_handle(device) {
            continue;
        }
        for class in [Class::Secret, Class::Private, Class::Public] {
            let encoded = handle(device, class);
            assert_ne!(encoded, CK_INVALID_HANDLE);
            assert_eq!(
                device_handle(encoded),
                Some((device, class == Class::Public))
            );
        }
    }
    // Zero and one would name device handle 0, which does not exist.
    assert_eq!(device_handle(0), None);
    assert_eq!(device_handle(1), None);
    // Where a handle has 64 bits, handles past any device handle name
    // nothing. Where it has 32, the largest device handle takes the largest
    // handle there is.
    #[cfg(not(windows))]
    {
        assert_eq!(device_handle(2 * CK_ULONG::from(u32::MAX) + 2), None);
        assert_eq!(device_handle(CK_ULONG::MAX), None);
    }
    #[cfg(windows)]
    assert_eq!(
        handle(objects::MAX_DEVICE_HANDLE, Class::Public),
        CK_ULONG::MAX
    );
}

/// Every entry point turns a panic into an error rather than unwinding into
/// the caller: its body is `catch_panics`, or, for the generated ones, a
/// constant.
#[test]
fn no_entry_point_can_unwind() {
    let sources = [
        (include_str!("../lib.rs"), false),
        (include_str!("../generated.rs"), true),
    ];
    let mut entries = 0;
    for (source, generated) in sources {
        let mut rest = source;
        while let Some(at) = rest.find("extern \"C\" fn ") {
            rest = &rest[at..];
            let name: String = rest["extern \"C\" fn ".len()..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let body = &rest[rest.find(") -> CK_RV {").map_or(0, |at| at + 12)..];
            let first = body.trim_start();
            if !name.starts_with("C_") {
                // The fork handlers, which neither panic nor return a CK_RV.
                rest = &rest[1..];
                continue;
            }
            let ok = if generated {
                first.starts_with("CKR_FUNCTION_NOT_SUPPORTED\n}")
            } else {
                first.starts_with("catch_panics(")
            };
            assert!(ok, "{name} does not catch panics");
            entries += 1;
            rest = &rest[1..];
        }
    }
    // Every function in the PKCS#11 2.40 list, and the three of 3.0 the
    // module answers.
    assert!(entries >= 68, "{entries} entry points");
}

/// A fork while another thread is inside the module: the fork waits for it,
/// and the child finds the module unlocked and uninitialised.
#[test]
#[cfg(unix)]
#[cfg_attr(miri, ignore = "fork")]
fn a_fork_while_another_thread_is_inside_does_not_deadlock() {
    use std::time::{Duration, Instant};
    let _turn = super::TURN.lock().unwrap_or_else(PoisonError::into_inner);
    handle_forks();
    let path = baohsm_emu::scratch_path("fork");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let link = transport::connect(&transport::Target::Socket(path.clone())).unwrap();
    std::fs::remove_file(path).unwrap();
    drop(listener);
    *module() = Some(Module {
        link: Some(link),
        ..super::module_without_a_device()
    });
    let (entered, enter) = std::sync::mpsc::channel();
    let inside = std::thread::spawn(move || {
        let _guard = module();
        entered.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
    });
    enter.recv().unwrap();
    let start = Instant::now();
    // SAFETY: the child only calls into the module and exits.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // Inspect the handler's result before run() can do lazy cleanup.
        let released = MODULE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|state| state.link.is_none());
        let rv = run(|_| Ok(()));
        // SAFETY: ends the child without running the parent's tests.
        unsafe {
            libc::_exit(if released && rv == CKR_CRYPTOKI_NOT_INITIALIZED {
                0
            } else {
                1
            })
        };
    }
    assert!(child > 0, "fork failed");
    let waited = start.elapsed();
    inside.join().unwrap();
    // The child is reaped, or killed if it is stuck, before anything is
    // asserted, so that a failure never leaves it behind.
    let mut status = 0;
    let deadline = Instant::now() + Duration::from_secs(10);
    let stuck = loop {
        // SAFETY: waits for our own child.
        if unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) } == child {
            break false;
        }
        if Instant::now() > deadline {
            // SAFETY: ends and reaps our own child.
            unsafe {
                libc::kill(child, libc::SIGKILL);
                libc::waitpid(child, &mut status, 0);
            }
            break true;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        !stuck,
        "the child is stuck: the module was locked across the fork"
    );
    assert!(waited >= Duration::from_millis(200), "fork did not wait");
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    // The parent's module is still its own.
    assert!(module().take().unwrap().link.is_some());
}
