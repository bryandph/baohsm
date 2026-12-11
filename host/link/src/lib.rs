//! Reaching the device: over USB serial, or the emulator's Unix socket.
//!
//! Shared by the PKCS#11 module and the `baohsm` tool.

use std::cell::Cell;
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
use baohsm_proto::message::{self, KeyKind, Request, Response};
use baohsm_proto::stdio::{default_socket_path, read_message, write_message};

static NEXT_REQUEST_ID: AtomicU16 = AtomicU16::new(1);

/// How long to wait for the device before giving up, unless the request
/// needs longer.
const TIMEOUT: Duration = Duration::from_secs(10);
/// An RSA signature or decryption takes up to 3 s on the chip.
const RSA_TIMEOUT: Duration = Duration::from_secs(30);
/// RSA key generation searches for primes, so its time varies. On the chip
/// a 3072-bit key took about a minute, a 4096-bit key five to eight.
const RSA_3072_KEYGEN_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const RSA_4096_KEYGEN_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// How long the answer to `request` may take.
fn patience(request: &Request) -> Duration {
    match request {
        Request::GenerateKey {
            kind: KeyKind::Rsa3072,
            ..
        } => RSA_3072_KEYGEN_TIMEOUT,
        Request::GenerateKey {
            kind: KeyKind::Rsa4096,
            ..
        } => RSA_4096_KEYGEN_TIMEOUT,
        Request::RsaPkcs1Sign { .. }
        | Request::RsaPssSign { .. }
        | Request::RsaOaepDecrypt { .. } => RSA_TIMEOUT,
        _ => TIMEOUT,
    }
}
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
    patience: Cell<Duration>,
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
            patience: Cell::new(TIMEOUT),
        })
    }
}

impl Read for &Serial {
    /// Waits for the device, up to the link's patience.
    ///
    /// The device needs no prompting. Firmware built without the USB serial
    /// fix in xous-core pull request 1032 would: it held bytes that arrived
    /// while the application was busy until more bytes followed.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut poll = libc::pollfd {
            fd: self.port.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let deadline = Instant::now() + self.patience.get();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let millis = left.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
            // SAFETY: the pointer is to one valid pollfd.
            match unsafe { libc::poll(&mut poll, 1, millis) } {
                0 if Instant::now() >= deadline => return Err(io::ErrorKind::TimedOut.into()),
                // Woken early; wait out the rest.
                0 => {}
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
        self.patience.set(RESET_TIMEOUT);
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

    let deadline = Instant::now() + serial.patience.get();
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
            let serial = Serial::open(path)?;
            // Start clean: end whatever login an earlier program left, and
            // get past anything stale in the stream.
            serial.patience.set(RESET_TIMEOUT);
            reset(&serial)?;
            serial.patience.set(TIMEOUT);
            Ok(Link::Serial(serial))
        }
    }
}

/// A request ready to send.
pub struct Encoded {
    body: Vec<u8>,
    /// How long its answer may take.
    patience: Duration,
}

/// Encodes a request. `None` means it is larger than one message may be, so
/// it cannot be sent at all.
pub fn encode(request: &Request) -> Option<Encoded> {
    let body = message::encode(request)
        .ok()
        .filter(|body| body.len() <= MAX_MESSAGE)?;
    Some(Encoded {
        body,
        patience: patience(request),
    })
}

/// Sends one encoded request and waits for its response, as long as that
/// kind of request may take. After an error the link is in an unknown state
/// and must be dropped.
pub fn call(mut link: &Link, request: &Encoded) -> io::Result<Response> {
    match link {
        Link::Socket(stream) => stream.set_read_timeout(Some(request.patience))?,
        Link::Serial(serial) => serial.patience.set(request.patience),
    }
    let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    write_message(&mut link, Direction::Request, id, &request.body)?;

    let reply = read_message(&mut BufReader::new(link))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "device closed the link"))?;
    if reply.direction != Direction::Response || reply.request_id != id {
        return Err(invalid("reply does not match the request"));
    }
    message::decode(&reply.body).map_err(|_| invalid("reply could not be decoded"))
}
