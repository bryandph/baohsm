//! The emulated device on a pseudo-terminal, standing in for the chip's USB
//! serial port.
//!
//! A serial port differs from a socket in two ways that matter. The device
//! cannot tell when the host closes the port, so a login outlasts the
//! program that made it until someone sends `Reset`. And the stream can
//! carry leftovers or noise, so a bad frame is dropped, not fatal.

use std::ffi::CStr;
use std::fs::File;
use std::io::{self, BufReader};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::ptr;

use baohsm_core::{Hsm, KeyStore, Platform};
use baohsm_proto::frame::Direction;
use baohsm_proto::stdio::{read_message, write_message};

/// A pseudo-terminal pair. The emulator serves on the device end; the host
/// module opens [`Pty::path`] as it would a serial device.
pub struct Pty {
    device_end: File,
    /// Held open so the device end never sees the port as closed, which is
    /// how the real port behaves.
    _host_end: File,
    path: PathBuf,
}

impl Pty {
    pub fn open() -> io::Result<Self> {
        let (mut device_fd, mut host_fd) = (0, 0);
        // SAFETY: both pointers are to valid integers, and the optional
        // arguments are null.
        let rv = unsafe {
            libc::openpty(
                &mut device_fd,
                &mut host_fd,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rv != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openpty succeeded, so both are open descriptors that
        // nothing else owns.
        let (device_end, host_end) =
            unsafe { (File::from_raw_fd(device_fd), File::from_raw_fd(host_fd)) };

        // Raw mode, so that nothing is echoed or translated before the host
        // module opens the port and sets it up itself.
        // SAFETY: a zeroed termios is a valid value to pass to tcgetattr,
        // which fills it in.
        let mut settings: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open and the pointers are valid.
        let rv = unsafe {
            if libc::tcgetattr(host_end.as_raw_fd(), &mut settings) != 0 {
                -1
            } else {
                libc::cfmakeraw(&mut settings);
                libc::tcsetattr(host_end.as_raw_fd(), libc::TCSANOW, &settings)
            }
        };
        if rv != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut name = [0 as libc::c_char; 128];
        // SAFETY: the buffer is valid for the length given.
        let rv = unsafe { libc::ttyname_r(host_end.as_raw_fd(), name.as_mut_ptr(), name.len()) };
        if rv != 0 {
            return Err(io::Error::from_raw_os_error(rv));
        }
        // SAFETY: ttyname_r wrote a terminated string into the buffer.
        let path = unsafe { CStr::from_ptr(name.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        Ok(Self {
            device_end,
            _host_end: host_end,
            path: path.into(),
        })
    }

    /// The device path the host module should open.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Another handle on the device end.
    pub fn device_end(&self) -> io::Result<File> {
        self.device_end.try_clone()
    }
}

/// Answers requests on a serial port until it fails. A frame that does not
/// parse is dropped and the next one is read, as the device would do.
pub fn serve<P: Platform, K: KeyStore>(port: File, hsm: &mut Hsm<P, K>) -> io::Result<()> {
    let mut reader = BufReader::new(port.try_clone()?);
    let mut writer = port;
    loop {
        let message = match read_message(&mut reader) {
            Ok(Some(message)) if message.direction == Direction::Request => message,
            Ok(Some(_)) => continue,
            Ok(None) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => continue,
            Err(err) => return Err(err),
        };
        let reply = hsm.handle_bytes(&message.body);
        write_message(&mut writer, Direction::Response, message.request_id, &reply)?;
    }
}
