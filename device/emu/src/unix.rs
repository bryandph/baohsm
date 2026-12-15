//! The emulator's Unix socket.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

/// One host's connection to the emulator.
pub type Connection = UnixStream;

/// Where the emulator waits for the host.
pub struct Listener(UnixListener);

impl Listener {
    /// Listens on a socket at `path`, readable and writable by this user
    /// alone. A socket file left by an earlier run is removed first, since it
    /// would make binding fail.
    pub fn bind(path: &Path) -> io::Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => fs::remove_file(path)?,
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        // The emulator binds at startup, before starting any worker.
        // SAFETY: umask changes process state and takes an ordinary mode.
        let previous = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(path);
        // SAFETY: restore the saved mask even on bind failure.
        unsafe { libc::umask(previous) };
        let listener = bound?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(Self(listener))
    }

    /// Waits for the next host to connect.
    pub fn accept(&self) -> io::Result<Connection> {
        self.0.accept().map(|(stream, _)| stream)
    }
}
