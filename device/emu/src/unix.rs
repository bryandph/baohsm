//! The emulator's Unix socket.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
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
        match fs::remove_file(path) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(Self(listener))
    }

    /// Waits for the next host to connect.
    pub fn accept(&self) -> io::Result<Connection> {
        self.0.accept().map(|(stream, _)| stream)
    }
}
