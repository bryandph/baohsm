//! Reaching the device: over USB serial, or the emulator's Unix socket.
//!
//! Shared by the PKCS#11 module and the `baohsm` tool.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use baohsm_proto::frame::{Direction, MAX_MESSAGE};
use baohsm_proto::message::{self, Request, Response};
use baohsm_proto::stdio::{default_socket_path, read_message, write_message};

static NEXT_REQUEST_ID: AtomicU16 = AtomicU16::new(1);

/// How long to wait for the device before giving up.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait before the first prompt to the device, and the longest
/// gap between later ones. See [`Serial`]'s `read`.
const FIRST_PROMPT: Duration = Duration::from_millis(5);
const LAST_PROMPT: Duration = Duration::from_millis(250);
/// How long to wait for the answer to `Reset`, which the device gives at
/// once.
const RESET_TIMEOUT: Duration = Duration::from_secs(2);

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Where the device is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A serial device, such as `/dev/cu.usbmodem…` or `/dev/ttyACM0`.
    Serial(PathBuf),
    /// The emulator's Unix socket.
    Socket(PathBuf),
}

impl Target {
    /// `$BAOHSM_DEVICE` names a serial device. Without it the emulator's
    /// socket is used: `$BAOHSM_SOCKET`, or its default place.
    pub fn from_env() -> Self {
        match std::env::var_os("BAOHSM_DEVICE").filter(|path| !path.is_empty()) {
            Some(path) => Self::Serial(path.into()),
            None => Self::Socket(default_socket_path()),
        }
    }
}

/// The link to the device. A login on the device lasts as long as this does.
pub enum Link {
    Socket(UnixStream),
    Serial(Serial),
}

/// An open serial port, locked against other programs that use this module.
pub struct Serial {
    port: File,
    /// How long a read waits for the device.
    patience: Duration,
}

fn check(rv: libc::c_int) -> io::Result<()> {
    if rv == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

impl Serial {
    fn open(path: &PathBuf) -> io::Result<Self> {
        // Opening without blocking, because some ports wait for a carrier
        // signal that a USB device never raises.
        let port = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(path)?;
        let fd = port.as_raw_fd();

        // One program at a time: two talking at once would mix their frames
        // and share a login. The lock is advisory, so it only keeps out
        // other users of this module. It is released when the port closes.
        let deadline = Instant::now() + TIMEOUT;
        // SAFETY: the descriptor is open.
        while unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::WouldBlock || Instant::now() >= deadline {
                return Err(err);
            }
            thread::sleep(Duration::from_millis(50));
        }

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
        // Reads wait in `poll`, with a time limit, so the descriptor itself
        // can block again.
        // SAFETY: the descriptor is open.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: as above.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } == -1 {
            return Err(io::Error::last_os_error());
        }
        // Whatever an earlier user left unread is not ours.
        // SAFETY: as above.
        check(unsafe { libc::tcflush(fd, libc::TCIOFLUSH) })?;
        Ok(Self {
            port,
            patience: TIMEOUT,
        })
    }
}

impl Read for &Serial {
    /// Waits for the device, prompting it now and then.
    ///
    /// The chip's USB service hands serial data to the application only when
    /// more data arrives. Bytes that come in while the application is busy
    /// with earlier ones sit there until something follows them. So while
    /// the module waits, it sends a frame delimiter from time to time, which
    /// the device skips, to push through anything that is stuck.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut poll = libc::pollfd {
            fd: self.port.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let deadline = Instant::now() + self.patience;
        let mut wait = FIRST_PROMPT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let millis = wait.min(left).as_millis().max(1) as libc::c_int;
            // SAFETY: the pointer is to one valid pollfd.
            match unsafe { libc::poll(&mut poll, 1, millis) } {
                0 if left.is_zero() => return Err(io::ErrorKind::TimedOut.into()),
                0 => {
                    (&self.port).write_all(&[0])?;
                    wait = (wait * 2).min(LAST_PROMPT);
                }
                -1 => {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                }
                _ => return (&self.port).read(buf),
            }
        }
    }
}

impl Drop for Serial {
    /// The device cannot see the port close, so it is told: otherwise the
    /// login would be left for the next program to open the port.
    fn drop(&mut self) {
        self.patience = RESET_TIMEOUT;
        let _ = reset(&*self);
    }
}

impl Read for &Link {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Link::Socket(stream) => (&*stream).read(buf),
            Link::Serial(serial) => (&*serial).read(buf),
        }
    }
}

impl Write for &Link {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Link::Socket(stream) => (&*stream).write(buf),
            Link::Serial(serial) => (&serial.port).write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Link::Socket(stream) => (&*stream).flush(),
            Link::Serial(serial) => (&serial.port).flush(),
        }
    }
}

/// Sends `Reset` and reads until its answer arrives. Anything else that
/// comes first, such as the tail of an answer nobody read, is dropped.
fn reset(serial: &Serial) -> io::Result<()> {
    let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let body = message::encode(&Request::Reset).map_err(|_| invalid("request not encoded"))?;
    // A frame ends at a zero byte. Sending one first closes off any partial
    // frame already on its way to the device, which then drops it.
    (&serial.port).write_all(&[0])?;
    write_message(&mut &serial.port, Direction::Request, id, &body)?;

    let deadline = Instant::now() + serial.patience;
    let mut reader = BufReader::new(serial);
    while Instant::now() < deadline {
        match read_message(&mut reader) {
            Ok(Some(reply)) if reply.direction == Direction::Response && reply.request_id == id => {
                return match message::decode(&reply.body) {
                    Ok(Response::Ok) => Ok(()),
                    _ => Err(invalid("the device did not accept the reset")),
                };
            }
            Ok(Some(_)) => {}
            Ok(None) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

pub fn connect(target: &Target) -> io::Result<Link> {
    match target {
        Target::Socket(path) => {
            let stream = UnixStream::connect(path)?;
            stream.set_read_timeout(Some(TIMEOUT))?;
            stream.set_write_timeout(Some(TIMEOUT))?;
            Ok(Link::Socket(stream))
        }
        Target::Serial(path) => {
            let mut serial = Serial::open(path)?;
            // Start clean: end whatever login an earlier program left, and
            // get past anything stale in the stream.
            serial.patience = RESET_TIMEOUT;
            reset(&serial)?;
            serial.patience = TIMEOUT;
            Ok(Link::Serial(serial))
        }
    }
}

/// Encodes a request. `None` means it is larger than one message may be, so
/// it cannot be sent at all.
pub fn encode(request: &Request) -> Option<Vec<u8>> {
    message::encode(request)
        .ok()
        .filter(|body| body.len() <= MAX_MESSAGE)
}

/// Sends one encoded request and waits for its response. After an error the
/// link is in an unknown state and must be dropped.
pub fn call(mut link: &Link, body: &[u8]) -> io::Result<Response> {
    let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    write_message(&mut link, Direction::Request, id, body)?;

    let reply = read_message(&mut BufReader::new(link))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "device closed the link"))?;
    if reply.direction != Direction::Response || reply.request_id != id {
        return Err(invalid("reply does not match the request"));
    }
    message::decode(&reply.body).map_err(|_| invalid("reply could not be decoded"))
}
