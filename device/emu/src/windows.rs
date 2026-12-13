//! The emulator's named pipe.
//!
//! Pipe names are global on a machine, so whoever creates a name first owns
//! it. The emulator creates its first instance with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE`, and so fails rather than join a pipe
//! somebody else made, and keeps one instance waiting for the next host at
//! all times, so the name is never free for somebody else to take. The pipe
//! has the default security of its kind: only this user, administrators and
//! the system may write to it, and it refuses clients on other machines.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

/// One host's connection to the emulator.
pub type Connection = File;

/// Where the emulator waits for the host.
pub struct Listener {
    /// The pipe name, NUL-terminated.
    name: Vec<u16>,
    /// The instance the next host connects to. `None` only after making
    /// one failed; the next `accept` tries again.
    waiting: Mutex<Option<OwnedHandle>>,
}

fn instance(name: &[u16], first: bool) -> io::Result<OwnedHandle> {
    let flags = if first {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_DUPLEX
    };
    // SAFETY: `name` is NUL-terminated; null attributes give the default
    // security.
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            flags,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            ptr::null(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle was just created, and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

impl Listener {
    /// Listens on the named pipe at `path`, such as `\\.\pipe\baohsm-emu`.
    /// Fails if a pipe of that name already exists.
    pub fn bind(path: &Path) -> io::Result<Self> {
        let mut name: Vec<u16> = OsStr::new(path).encode_wide().collect();
        if name.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the pipe name has a NUL in it",
            ));
        }
        name.push(0);
        let first = instance(&name, true).map_err(|err| {
            if err.kind() == io::ErrorKind::PermissionDenied {
                io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("a pipe named {} exists already", path.display()),
                )
            } else {
                err
            }
        })?;
        Ok(Self {
            name,
            waiting: Mutex::new(Some(first)),
        })
    }

    /// Waits for the next host to connect.
    pub fn accept(&self) -> io::Result<Connection> {
        let mut waiting = self.waiting.lock().unwrap_or_else(|err| err.into_inner());
        let pipe = match waiting.take() {
            Some(pipe) => pipe,
            None => instance(&self.name, false)?,
        };
        // Only one instance waits at a time: with two, a host could connect
        // to the one nobody is waiting on.
        // SAFETY: the handle is an open pipe instance, not overlapped.
        let connected = unsafe { ConnectNamedPipe(pipe.as_raw_handle(), ptr::null_mut()) } != 0;
        // A host that connected before the wait began is reported as an
        // error, and is connected all the same.
        // SAFETY: reads the calling thread's last error; no preconditions.
        let code = unsafe { GetLastError() };
        let connected = connected || code == ERROR_PIPE_CONNECTED;
        // The next host's instance, made before this one can close, so the
        // name stays this program's.
        *waiting = instance(&self.name, false).ok();
        if connected {
            // SAFETY: the handle is open, and ownership moves to the file.
            Ok(unsafe { File::from_raw_handle(pipe.into_raw_handle()) })
        } else {
            Err(io::Error::from_raw_os_error(code as i32))
        }
    }
}
