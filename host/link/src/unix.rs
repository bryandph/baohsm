//! The port on Unix: a serial device through termios, or the emulator's
//! Unix socket.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use super::TIMEOUT;

pub(crate) enum Port {
    Socket(UnixStream),
    Serial { port: File, exclusive: bool },
}

/// The other end of a [`Port::pair`].
#[cfg(test)]
pub(crate) type Peer = UnixStream;

fn check(rv: libc::c_int) -> io::Result<()> {
    if rv == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn privileged() -> bool {
    // SAFETY: these queries have no arguments or preconditions.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::getauxval(libc::AT_SECURE) != 0
            || libc::geteuid() != libc::getuid()
            || libc::getegid() != libc::getgid()
    }
    #[cfg(target_os = "macos")]
    unsafe {
        libc::issetugid() != 0
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    unsafe {
        libc::geteuid() != libc::getuid() || libc::getegid() != libc::getgid()
    }
}

impl Port {
    /// Connects to the emulator's socket.
    pub(crate) fn connect_socket(path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        // Reads and writes wait in `poll`, with a time limit.
        stream.set_nonblocking(true)?;
        Ok(Self::Socket(stream))
    }

    /// Opens a serial port for this program alone, in raw mode.
    pub(crate) fn open_serial(path: &Path) -> io::Result<Self> {
        let deadline = Instant::now() + TIMEOUT;
        // Opening without blocking, because some ports wait for a carrier
        // signal that a USB device never raises. The port stays that way:
        // reads and writes wait in `poll`, with a time limit.
        //
        // Another program using this module holds the port exclusively, which
        // makes this open fail as busy, so it is tried again until that program
        // is done or the time is up.
        let port = loop {
            let opened = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
                .open(path);
            match opened {
                Ok(port) => break port,
                Err(err)
                    if err.raw_os_error() == Some(libc::EBUSY) && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(err) => return Err(err),
            }
        };
        let fd = port.as_raw_fd();

        // One program at a time: two talking at once would mix their frames
        // and share a login. This lock is advisory, so it only orders programs
        // that use this module, including one that opened the port in the
        // moment before another made it exclusive. It is released when the
        // port closes.
        // SAFETY: the descriptor is open.
        while unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::WouldBlock || Instant::now() >= deadline {
                return Err(err);
            }
            thread::sleep(Duration::from_millis(50));
        }
        // And the port made exclusive, which the system enforces: until it
        // closes, nobody but root can open it, so no other program can slip
        // requests into a login or read its answers.
        // SAFETY: the descriptor is open; the request takes no argument.
        check(unsafe { libc::ioctl(fd, libc::TIOCEXCL as _) })?;

        // Own the exclusivity before the first fallible setup operation.
        let exclusive = Self::Serial {
            port,
            exclusive: true,
        };

        // Raw bytes both ways: no echo, no line editing, no translation of
        // line endings, no flow control characters.
        // SAFETY: a zeroed termios is a valid value to pass to tcgetattr,
        // which fills it in.
        let mut settings: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open and the pointer is valid.
        check(unsafe { libc::tcgetattr(fd, &mut settings) })?;
        // SAFETY: the pointer is to a termios that tcgetattr filled in.
        unsafe { libc::cfmakeraw(&mut settings) };
        settings.c_cflag |= libc::CLOCAL | libc::CREAD;
        settings.c_cc[libc::VMIN] = 1;
        settings.c_cc[libc::VTIME] = 0;
        // SAFETY: as above.
        check(unsafe { libc::tcsetattr(fd, libc::TCSANOW, &settings) })?;
        // Whatever an earlier user left unread is not ours.
        // SAFETY: as above.
        check(unsafe { libc::tcflush(fd, libc::TCIOFLUSH) })?;
        Ok(exclusive)
    }

    /// Whether this is a serial device, which cannot see the link close.
    pub(crate) fn is_serial(&self) -> bool {
        matches!(self, Self::Serial { .. })
    }

    /// The tty belongs to the parent. Only close our copy of its descriptor.
    pub(crate) fn abandon(&mut self) {
        if let Self::Serial { exclusive, .. } = self {
            *exclusive = false;
        }
    }

    fn fd(&self) -> RawFd {
        match self {
            Self::Socket(stream) => stream.as_raw_fd(),
            Self::Serial { port, .. } => port.as_raw_fd(),
        }
    }

    /// Waits until the port can be read or written, up to `deadline`.
    ///
    /// The device needs no prompting. Firmware built without the USB serial
    /// fix in xous-core pull request 1032 would: it held bytes that arrived
    /// while the application was busy until more bytes followed.
    fn wait(&self, events: libc::c_short, deadline: Instant) -> io::Result<()> {
        let mut poll = libc::pollfd {
            fd: self.fd(),
            events,
            revents: 0,
        };
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let millis = left.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
            // SAFETY: the pointer is to one valid pollfd.
            match unsafe { libc::poll(&mut poll, 1, millis) } {
                // Time may be up, or it woke early; the loop tells which.
                0 => {}
                -1 => {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    /// Reads what has arrived, waiting no later than `deadline` for it.
    pub(crate) fn read(&self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        loop {
            self.wait(libc::POLLIN, deadline)?;
            let read = match self {
                Self::Socket(stream) => (&*stream).read(buf),
                Self::Serial { port, .. } => (&*port).read(buf),
            };
            match read {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                read => return read,
            }
        }
    }

    /// Writes what the port takes, waiting no later than `deadline` for room.
    pub(crate) fn write(&self, buf: &[u8], deadline: Instant) -> io::Result<usize> {
        loop {
            self.wait(libc::POLLOUT, deadline)?;
            let written = match self {
                Self::Socket(stream) => (&*stream).write(buf),
                Self::Serial { port, .. } => (&*port).write(buf),
            };
            match written {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                written => return written,
            }
        }
    }

    /// A port to a peer in this process.
    #[cfg(test)]
    pub(crate) fn pair() -> (Self, Peer) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        (Self::Socket(ours), theirs)
    }
}

impl Drop for Port {
    /// Linux keeps a terminal exclusive after the last close for as long as
    /// the terminal itself lives, which for a pseudo-terminal is as long as
    /// its other end is open. So exclusivity is given up here, after the
    /// link has told the device it is over, while the lock still keeps other
    /// programs that use this module out until the port closes.
    fn drop(&mut self) {
        if let Self::Serial {
            port,
            exclusive: true,
        } = self
        {
            // SAFETY: the descriptor is open; the request takes no argument.
            unsafe { libc::ioctl(port.as_raw_fd(), libc::TIOCNXCL as _) };
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;

    #[test]
    #[cfg_attr(miri, ignore = "requires a Linux pseudo-terminal and tty ioctls")]
    fn abandoning_a_duplicate_leaves_the_tty_exclusive() {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty writes two descriptors and accepts null optional arguments.
        unsafe {
            check(libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ))
            .unwrap();
        }
        // SAFETY: openpty returned two distinct, owned descriptors.
        let (_master, port) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        // SAFETY: the descriptor is open and the request takes no argument.
        check(unsafe { libc::ioctl(port.as_raw_fd(), libc::TIOCEXCL as _) }).unwrap();
        let duplicate = port.try_clone().unwrap();
        let owner = Port::Serial {
            port,
            exclusive: true,
        };
        super::super::Link::new(Port::Serial {
            port: duplicate,
            exclusive: true,
        })
        .abandon();
        // Check the tty flag itself, not the advisory lock shared by both descriptors.
        let mut flag: libc::c_int = 0;
        // SAFETY: the ioctl writes one integer to flag.
        check(unsafe { libc::ioctl(owner.fd(), libc::TIOCGEXCL as _, &mut flag) }).unwrap();
        assert_eq!(flag, 1);
        drop(owner);
    }
}
