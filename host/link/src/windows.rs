//! The port on Windows: a COM port, or the emulator's named pipe.
//!
//! Both are opened for overlapped I/O, so that every read and write can be
//! abandoned at the deadline of the exchange under way, as `poll` lets the
//! Unix side do.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Devices::Communication::{
    COMMTIMEOUTS, DCB, GetCommState, NOPARITY, ONESTOPBIT, PURGE_RXABORT, PURGE_RXCLEAR,
    PURGE_TXABORT, PURGE_TXCLEAR, PurgeComm, SetCommState, SetCommTimeouts,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_BUSY, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use super::TIMEOUT;

/// `fDtrControl` and `fRtsControl` in `DCB`'s bit field, each two bits.
const DTR_CONTROL_SHIFT: u32 = 4;
const RTS_CONTROL_SHIFT: u32 = 12;
/// `fBinary`, the lowest bit.
const F_BINARY: u32 = 1;
/// `DTR_CONTROL_ENABLE` and `RTS_CONTROL_ENABLE`: raised while the port is open.
const CONTROL_ENABLE: u32 = 1;

pub(crate) struct Port {
    handle: OwnedHandle,
    /// Signalled when an overlapped read or write ends. One is enough: a
    /// link is used from one thread at a time, and each operation is over
    /// before the next starts.
    event: OwnedHandle,
    serial: bool,
}

/// The other end of a [`Port::pair`].
#[cfg(test)]
pub(crate) type Peer = std::fs::File;

fn last_error() -> u32 {
    // SAFETY: reads the calling thread's last error; no preconditions.
    unsafe { GetLastError() }
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// The path as a NUL-terminated wide string. A path with a NUL in it is
/// refused: Windows would stop reading it there, and open another.
fn wide(path: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = path.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path has a NUL in it",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// `COM5` names the port only to some interfaces, and `COM10` and above to
/// none: `CreateFileW` wants `\\.\COM10`. A name that already starts with
/// `\\` is left as it is.
fn device_path(path: &Path) -> io::Result<Vec<u16>> {
    let path = path.as_os_str();
    if path.to_string_lossy().starts_with(r"\\") {
        wide(path)
    } else {
        let mut full = std::ffi::OsString::from(r"\\.\");
        full.push(path);
        wide(&full)
    }
}

/// The error for a COM port another program kept for the whole wait.
fn busy(named: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::ResourceBusy,
        format!(
            "{} is in use by another program; it was still busy after {} s",
            named.display(),
            TIMEOUT.as_secs()
        ),
    )
}

fn millis_until(deadline: Instant) -> u32 {
    let left = deadline.saturating_duration_since(Instant::now());
    // `INFINITE` is `u32::MAX`; anything short of it is a real limit.
    left.as_millis().min(u128::from(u32::MAX - 1)) as u32
}

/// Opens `path` for overlapped reading and writing, shared with nobody.
fn open(path: &[u16]) -> io::Result<OwnedHandle> {
    // SAFETY: `path` is NUL-terminated; the other pointers may be null.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            // For a pipe, the server may learn who the client is but not act
            // as it: whatever answers on the pipe name, it cannot use this
            // program's rights.
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle was just opened, and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn new_event() -> io::Result<OwnedHandle> {
    // A manual-reset event, unsignalled. `ReadFile` and `WriteFile` reset it
    // as each operation starts.
    // SAFETY: null attributes and name are allowed.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle was just created, and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(event) })
}

impl Port {
    fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle()
    }

    /// Connects to the emulator's named pipe, such as `\\.\pipe\baohsm-emu`.
    pub(crate) fn connect_socket(path: &Path) -> io::Result<Self> {
        let deadline = Instant::now() + TIMEOUT;
        let path = wide(path.as_os_str())?;
        let handle = loop {
            match open(&path) {
                Ok(handle) => break handle,
                // Every instance of the pipe is taken: wait for one to free,
                // up to the deadline.
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    let millis = millis_until(deadline);
                    if millis == 0 {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    // SAFETY: `path` is NUL-terminated. A failed wait is
                    // tried again by the loop until the deadline.
                    unsafe { WaitNamedPipeW(path.as_ptr(), millis) };
                }
                Err(err) => return Err(err),
            }
        };
        Ok(Self {
            handle,
            event: new_event()?,
            serial: false,
        })
    }

    /// Opens a COM port for this program alone, in raw mode.
    pub(crate) fn open_serial(named: &Path) -> io::Result<Self> {
        let deadline = Instant::now() + TIMEOUT;
        let path = device_path(named)?;
        // Windows lets one handle at a time have a COM port, whoever asks,
        // administrators included: no other program can slip requests into
        // a login or read its answers, and none needs a lock to keep out.
        // Another program holding the port makes this open fail as denied,
        // so it is tried again until that program is done or the time is up.
        // Windows says only "access denied", which reads as a matter of
        // rights; the error says what it means here.
        let held = |err: &io::Error| {
            matches!(
                err.raw_os_error(),
                Some(code) if code == ERROR_ACCESS_DENIED as i32
                    || code == ERROR_SHARING_VIOLATION as i32
            )
        };
        let handle = loop {
            match open(&path) {
                Ok(handle) => break handle,
                Err(err) if held(&err) => {
                    if Instant::now() >= deadline {
                        return Err(busy(named));
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(err) => return Err(err),
            }
        };
        let port = Self {
            handle,
            event: new_event()?,
            serial: true,
        };
        let raw = port.raw();

        // Raw bytes both ways: eight data bits, no parity, no flow control,
        // no characters with special meaning. DTR and RTS are raised while
        // the port is open, as opening a terminal does on Unix; a USB serial
        // device may wait for DTR before it sends.
        // SAFETY: `DCB` is plain data; zero is a valid value of every field.
        let mut dcb: DCB = unsafe { std::mem::zeroed() };
        dcb.DCBlength = std::mem::size_of::<DCB>() as u32;
        // SAFETY: the handle is an open COM port and the pointer is valid.
        if unsafe { GetCommState(raw, &mut dcb) } == 0 {
            return Err(io::Error::last_os_error());
        }
        dcb._bitfield = F_BINARY
            | (CONTROL_ENABLE << DTR_CONTROL_SHIFT)
            | (CONTROL_ENABLE << RTS_CONTROL_SHIFT);
        dcb.ByteSize = 8;
        dcb.Parity = NOPARITY;
        dcb.StopBits = ONESTOPBIT;
        // SAFETY: as above.
        if unsafe { SetCommState(raw, &dcb) } == 0 {
            return Err(io::Error::last_os_error());
        }

        // A read ends as soon as any bytes have arrived, or after the
        // constant with none; the constant is all but for ever, since each
        // read is abandoned at its own deadline. Writes have no limit of
        // their own, for the same reason.
        let timeouts = COMMTIMEOUTS {
            ReadIntervalTimeout: u32::MAX,
            ReadTotalTimeoutMultiplier: u32::MAX,
            ReadTotalTimeoutConstant: u32::MAX - 1,
            WriteTotalTimeoutMultiplier: 0,
            WriteTotalTimeoutConstant: 0,
        };
        // SAFETY: as above.
        if unsafe { SetCommTimeouts(raw, &timeouts) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Whatever an earlier user left unread or unsent is not ours.
        // SAFETY: as above.
        let purge = PURGE_RXABORT | PURGE_RXCLEAR | PURGE_TXABORT | PURGE_TXCLEAR;
        if unsafe { PurgeComm(raw, purge) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(port)
    }

    /// Whether this is a serial device, which cannot see the link close.
    pub(crate) fn is_serial(&self) -> bool {
        self.serial
    }

    /// Runs one overlapped read or write that `start` begins, and waits for
    /// it until `deadline`. At the deadline the operation is cancelled, and
    /// waited for, so that the buffer and `OVERLAPPED` it uses outlive it.
    fn overlapped(
        &self,
        deadline: Instant,
        start: impl FnOnce(*mut OVERLAPPED) -> i32,
    ) -> io::Result<usize> {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut overlapped = OVERLAPPED {
            hEvent: self.event.as_raw_handle(),
            ..Default::default()
        };
        if start(&mut overlapped) == 0 {
            let code = last_error();
            if code != ERROR_IO_PENDING {
                return Err(os_error(code));
            }
        }
        // SAFETY: the event is open.
        let waited =
            unsafe { WaitForSingleObject(self.event.as_raw_handle(), millis_until(deadline)) };
        let timed_out = match waited {
            WAIT_OBJECT_0 => false,
            WAIT_TIMEOUT => {
                // SAFETY: the handle is open and `overlapped` names the one
                // operation it may cancel. If it has just finished, nothing
                // is cancelled and its result stands.
                unsafe { CancelIoEx(self.raw(), &overlapped) };
                true
            }
            _ => {
                let err = io::Error::last_os_error();
                // Whatever happened to the wait, the operation must be over
                // before its buffer goes.
                // SAFETY: as above.
                unsafe { CancelIoEx(self.raw(), &overlapped) };
                let mut moved = 0;
                // SAFETY: the handle and `overlapped` are those of the operation.
                unsafe { GetOverlappedResult(self.raw(), &overlapped, &mut moved, 1) };
                return Err(err);
            }
        };
        let mut moved = 0;
        // SAFETY: the handle and `overlapped` are those of the operation;
        // waiting for it to be over is what keeps its buffer safe.
        if unsafe { GetOverlappedResult(self.raw(), &overlapped, &mut moved, 1) } == 0 {
            let code = last_error();
            return Err(if timed_out && code == ERROR_OPERATION_ABORTED {
                io::ErrorKind::TimedOut.into()
            } else {
                os_error(code)
            });
        }
        Ok(moved as usize)
    }

    /// Reads what has arrived, waiting no later than `deadline` for it.
    pub(crate) fn read(&self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(u32::MAX as usize) as u32;
        loop {
            let read = self.overlapped(deadline, |overlapped| {
                // SAFETY: the buffer holds `len` bytes and outlives the
                // operation, which `overlapped` waits out.
                unsafe {
                    ReadFile(
                        self.raw(),
                        buf.as_mut_ptr(),
                        len,
                        ptr::null_mut(),
                        overlapped,
                    )
                }
            });
            match read {
                // A COM port's read can end with nothing when its own time
                // runs out. Only a pipe closing is the end of the stream.
                Ok(0) if self.serial => {}
                Err(err) if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => return Ok(0),
                read => return read,
            }
        }
    }

    /// Writes what the port takes, waiting no later than `deadline` for room.
    pub(crate) fn write(&self, buf: &[u8], deadline: Instant) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(u32::MAX as usize) as u32;
        self.overlapped(deadline, |overlapped| {
            // SAFETY: the buffer holds `len` bytes and outlives the
            // operation, which `overlapped` waits out.
            unsafe { WriteFile(self.raw(), buf.as_ptr(), len, ptr::null_mut(), overlapped) }
        })
    }

    /// A port to a peer in this process, over a named pipe of its own.
    #[cfg(test)]
    pub(crate) fn pair() -> (Self, Peer) {
        use std::sync::atomic::{AtomicU32, Ordering};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
        };
        use windows_sys::Win32::System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_TYPE_BYTE, PIPE_WAIT,
        };

        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            r"\\.\pipe\baohsm-link-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let wide_name = wide(OsStr::new(&name)).unwrap();
        // SAFETY: the name is NUL-terminated; null attributes are allowed.
        let server = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                ptr::null(),
            )
        };
        assert_ne!(
            server,
            INVALID_HANDLE_VALUE,
            "{}",
            io::Error::last_os_error()
        );
        let ours = Self::connect_socket(Path::new(&name)).unwrap();
        // The client is already connected, which this reports as an error.
        // SAFETY: the server handle is open; no overlapped structure is used.
        unsafe { ConnectNamedPipe(server, ptr::null_mut()) };
        // SAFETY: the server handle was just created, and nothing else owns it.
        let theirs = unsafe { std::fs::File::from_raw_handle(server) };
        (ours, theirs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(wide: &[u16]) -> String {
        String::from_utf16(wide.strip_suffix(&[0]).unwrap()).unwrap()
    }

    #[test]
    fn a_bare_port_name_is_made_a_device_path() {
        let path = |name: &str| text(&device_path(Path::new(name)).unwrap());
        assert_eq!(path("COM5"), r"\\.\COM5");
        assert_eq!(path("COM12"), r"\\.\COM12");
        assert_eq!(path(r"\\.\COM12"), r"\\.\COM12");
        assert_eq!(path(r"\\?\usb#vid_1209"), r"\\?\usb#vid_1209");
    }

    #[test]
    fn a_path_with_a_nul_is_refused() {
        let err = device_path(Path::new("COM5\0COM6")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_busy_port_says_so() {
        let err = busy(Path::new("COM4"));
        assert_eq!(err.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(
            err.to_string(),
            "COM4 is in use by another program; it was still busy after 10 s"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "requires Win32 named pipes")]
    fn cancelled_read_leaves_the_next_pipe_read_usable() {
        use std::io::Write;

        let (port, mut peer) = Port::pair();
        let mut first = [0xa5];
        let deadline = Instant::now() + Duration::from_millis(50);
        assert_eq!(
            port.read(&mut first, deadline).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        peer.write_all(b"x").unwrap();
        let mut second = [0];
        assert_eq!(port.read(&mut second, Instant::now() + TIMEOUT).unwrap(), 1);
        assert_eq!(second, *b"x");
        assert_eq!(first, [0xa5]);
    }

    #[test]
    #[cfg_attr(miri, ignore = "requires Win32 named pipes")]
    fn a_pipe_nobody_serves_is_not_found() {
        let missing = format!(r"\\.\pipe\baohsm-link-test-missing-{}", std::process::id());
        let err = Port::connect_socket(Path::new(&missing)).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
