//! Reading a secret from the console without echo, on Windows.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::io::AsRawHandle;
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, GetConsoleMode, ReadConsoleW, SetConsoleCtrlHandler, SetConsoleMode,
};
use windows_sys::core::BOOL;
use zeroize::{Zeroize, Zeroizing};

/// Asks for a secret on the console, with echo off.
pub(crate) fn secret(prompt: &str, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    // The console itself, whatever standard input and output are.
    let input = OpenOptions::new().read(true).write(true).open("CONIN$")?;
    let mut output = OpenOptions::new().write(true).open("CONOUT$")?;
    write!(output, "{prompt}: ")?;
    output.flush()?;
    let _echo = EchoOff::new(&input)?;
    let line = read_line(&input, max);
    writeln!(output)?;
    line
}

/// Reads up to the end of a line from the console, as UTF-16, which is
/// what it holds whatever its code page, and keeps it as UTF-8, as a PIN
/// typed on Unix would be. Every buffer is zeroed. A line longer than `max`
/// bytes cannot be right and is not read to its end.
fn read_line(input: &File, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let too_long = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a PIN or passphrase here is at most {max} bytes"),
        )
    };
    // Room for the longest secret and one more character, so it is never
    // moved.
    let mut line = Zeroizing::new(Vec::with_capacity(max + 4));
    let mut units = Zeroizing::new([0u16; 256]);
    let mut overflow = false;
    let mut bytes = Zeroizing::new([0u8; 4]);
    loop {
        let mut read = 0u32;
        // SAFETY: the handle is the console's input, and the buffer holds
        // `units.len()` UTF-16 units.
        let ok = unsafe {
            ReadConsoleW(
                input.as_raw_handle(),
                units.as_mut_ptr().cast(),
                units.len() as u32,
                &mut read,
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if read == 0 {
            return if overflow { Err(too_long()) } else { Ok(line) };
        }
        for decoded in char::decode_utf16(units[..read as usize].iter().copied()) {
            let c = decoded.map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "the console sent broken UTF-16")
            })?;
            match c {
                '\n' => return if overflow { Err(too_long()) } else { Ok(line) },
                // The console ends a line with CR LF.
                '\r' => {}
                c => {
                    let encoded = c.encode_utf8(&mut *bytes);
                    if line.len() + encoded.len() > max {
                        overflow = true;
                        continue;
                    }
                    line.extend_from_slice(encoded.as_bytes());
                }
            }
        }
        units.zeroize();
    }
}

/// The console whose echo is off, and the mode to put back, for the
/// handler of Ctrl-C and the console closing. Null when there is nothing to
/// put back.
static ECHO_HANDLE: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(ptr::null_mut());
static ECHO_SAVED: AtomicU32 = AtomicU32::new(0);

/// Puts the console's echo back, then lets the next handler run: by
/// default, the one that ends the program. The console's mode outlives the
/// program, so ending at the prompt must not leave it silent.
unsafe extern "system" fn restore_echo(_event: u32) -> BOOL {
    let handle = ECHO_HANDLE.load(Ordering::SeqCst);
    if !handle.is_null() {
        // SAFETY: the handle is the console input, open until `EchoOff` is
        // dropped, which clears it first.
        unsafe { SetConsoleMode(handle, ECHO_SAVED.load(Ordering::SeqCst)) };
    }
    0
}

/// Turns console echo off until dropped, or until Ctrl-C, Ctrl-Break or the
/// console closing ends the program.
struct EchoOff {
    handle: HANDLE,
    saved: u32,
}

impl EchoOff {
    fn new(input: &File) -> io::Result<Self> {
        let handle = input.as_raw_handle();
        let mut saved = 0;
        // SAFETY: the handle is the console input and the pointer is valid.
        if unsafe { GetConsoleMode(handle, &mut saved) } == 0 {
            return Err(io::Error::last_os_error());
        }
        ECHO_SAVED.store(saved, Ordering::SeqCst);
        ECHO_HANDLE.store(handle, Ordering::SeqCst);
        // SAFETY: the handler is a function of the right type, and stays
        // for the life of the program.
        if unsafe { SetConsoleCtrlHandler(Some(restore_echo), 1) } == 0 {
            ECHO_HANDLE.store(ptr::null_mut(), Ordering::SeqCst);
            return Err(io::Error::last_os_error());
        }
        let echo = Self { handle, saved };
        // Line input stays on: echo can only be off with it.
        // SAFETY: as above. Dropping `echo` on failure undoes the rest.
        if unsafe { SetConsoleMode(handle, saved & !ENABLE_ECHO_INPUT) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(echo)
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        ECHO_HANDLE.store(ptr::null_mut(), Ordering::SeqCst);
        // SAFETY: restores the mode read in `new` on the same console input,
        // and removes the handler added there.
        unsafe {
            SetConsoleMode(self.handle, self.saved);
            SetConsoleCtrlHandler(Some(restore_echo), 0);
        }
    }
}
