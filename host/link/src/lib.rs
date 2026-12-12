//! Reaching the device: over USB serial, or the emulator's Unix socket.
//!
//! Shared by the PKCS#11 module and the `baohsm` tool.

use std::cell::Cell;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::ops::Deref;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use baohsm_proto::frame::{Direction, MAX_MESSAGE, MAX_WIRE};
use baohsm_proto::message::{self, KeyKind, Request, Response};
use baohsm_proto::stdio::{read_message, write_message};
use zeroize::{Zeroize, Zeroizing};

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
    /// `$BAOHSM_DEVICE` names a serial device. Without it, `$BAOHSM_SOCKET`
    /// names the emulator's socket. With neither there is nowhere to look:
    /// no default place is tried, because whoever could create a socket
    /// there would be taken for the token and handed the PIN.
    pub fn from_env() -> Option<Self> {
        Self::from_values(
            std::env::var_os("BAOHSM_DEVICE"),
            std::env::var_os("BAOHSM_SOCKET"),
        )
    }

    fn from_values(device: Option<OsString>, socket: Option<OsString>) -> Option<Self> {
        let set = |value: Option<OsString>| value.filter(|path| !path.is_empty());
        match (set(device), set(socket)) {
            (Some(path), _) => Some(Self::Serial(path.into())),
            (None, Some(path)) => Some(Self::Socket(path.into())),
            (None, None) => None,
        }
    }
}

/// Where the device is and, if the operator said, which device it must be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub target: Target,
    /// The serial number the device must report, from `$BAOHSM_SERIAL`.
    pub serial: Option<String>,
}

impl Device {
    /// Reads `$BAOHSM_DEVICE` or `$BAOHSM_SOCKET`, and `$BAOHSM_SERIAL`.
    pub fn from_env() -> io::Result<Self> {
        let target = Target::from_env().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no device named: set BAOHSM_DEVICE to the serial device, \
                 or BAOHSM_SOCKET to an emulator's socket",
            )
        })?;
        let serial = std::env::var("BAOHSM_SERIAL")
            .ok()
            .filter(|serial| !serial.is_empty());
        Ok(Self { target, serial })
    }

    /// Connects, and checks the device's serial number if one is expected.
    /// Nothing but `Reset` and `Hello` is sent to a device that turns out
    /// to be another, so it is never shown a PIN.
    pub fn connect(&self) -> io::Result<Link> {
        let link = connect(&self.target)?;
        let Some(expected) = &self.serial else {
            return Ok(link);
        };
        let hello = encode(&Request::Hello).ok_or_else(|| invalid("request not encoded"))?;
        match call(&link, &hello)? {
            Response::Hello(info) if info.serial == *expected => Ok(link),
            Response::Hello(_) => Err(invalid(
                "the device's serial number is not the one BAOHSM_SERIAL names",
            )),
            _ => Err(invalid("the device did not say what it is")),
        }
    }
}

/// The link to the device. A login on the device lasts as long as this does.
///
/// A serial port is locked against other programs for as long as the link
/// is open.
pub struct Link {
    port: Port,
    /// When the exchange under way gives up. Reads and writes both stop
    /// here, however many of them the exchange takes.
    deadline: Cell<Instant>,
    /// The device has been told the link is over, or must not be told.
    released: Cell<bool>,
}

enum Port {
    Socket(UnixStream),
    Serial(File),
}

fn check(rv: libc::c_int) -> io::Result<()> {
    if rv == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Opens a serial port for this program alone, in raw mode.
fn open_serial(path: &PathBuf) -> io::Result<File> {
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
            Err(err) if err.raw_os_error() == Some(libc::EBUSY) && Instant::now() < deadline => {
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
    Ok(port)
}

impl Link {
    fn new(port: Port) -> Self {
        Self {
            port,
            deadline: Cell::new(Instant::now() + TIMEOUT),
            released: Cell::new(false),
        }
    }

    fn fd(&self) -> RawFd {
        match &self.port {
            Port::Socket(stream) => stream.as_raw_fd(),
            Port::Serial(port) => port.as_raw_fd(),
        }
    }

    /// Waits until the port can be read or written, up to the deadline of
    /// the exchange under way.
    ///
    /// The device needs no prompting. Firmware built without the USB serial
    /// fix in xous-core pull request 1032 would: it held bytes that arrived
    /// while the application was busy until more bytes followed.
    fn wait(&self, events: libc::c_short) -> io::Result<()> {
        let mut poll = libc::pollfd {
            fd: self.fd(),
            events,
            revents: 0,
        };
        loop {
            let left = self
                .deadline
                .get()
                .saturating_duration_since(Instant::now());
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

    /// Ends the link, telling a serial device so, and says whether the
    /// device took it. If it did not, the device may still be logged in.
    /// Dropping the link does the same without saying how it went.
    pub fn close(self) -> io::Result<()> {
        self.release()
    }

    /// Lets go of the link without a word to the device. For a process that
    /// inherited the link from the one that opened it and must not disturb
    /// what that one is doing.
    pub fn abandon(self) {
        self.released.set(true);
    }

    fn release(&self) -> io::Result<()> {
        if self.released.replace(true) {
            return Ok(());
        }
        match self.port {
            // The emulator sees its socket close.
            Port::Socket(_) => Ok(()),
            Port::Serial(_) => reset(self),
        }
    }
}

impl Drop for Link {
    /// The device cannot see a serial port close, so it is told: otherwise
    /// the login would be left for the next program to open the port.
    fn drop(&mut self) {
        let _ = self.release();
        // Linux keeps a terminal exclusive after the last close for as long
        // as the terminal itself lives, which for a pseudo-terminal is as
        // long as its other end is open. So exclusivity is given up here,
        // while the lock still keeps other programs that use this module out
        // until the port closes.
        if let Port::Serial(port) = &self.port {
            // SAFETY: the descriptor is open; the request takes no argument.
            unsafe { libc::ioctl(port.as_raw_fd(), libc::TIOCNXCL as _) };
        }
    }
}

impl Read for &Link {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            self.wait(libc::POLLIN)?;
            let read = match &self.port {
                Port::Socket(stream) => (&*stream).read(buf),
                Port::Serial(port) => (&*port).read(buf),
            };
            match read {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                read => return read,
            }
        }
    }
}

impl Write for &Link {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            self.wait(libc::POLLOUT)?;
            let written = match &self.port {
                Port::Socket(stream) => (&*stream).write(buf),
                Port::Serial(port) => (&*port).write(buf),
            };
            match written {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                written => return written,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads the link through a buffer that is zeroed when it is dropped: an
/// answer can carry what the device decrypted.
struct Reader<'a> {
    link: &'a Link,
    buffer: Zeroizing<Vec<u8>>,
    start: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    fn new(link: &'a Link) -> Self {
        Self {
            link,
            buffer: Zeroizing::new(vec![0; MAX_WIRE]),
            start: 0,
            end: 0,
        }
    }
}

impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let len = available.len().min(buf.len());
        buf[..len].copy_from_slice(&available[..len]);
        self.consume(len);
        Ok(len)
    }
}

impl BufRead for Reader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.start == self.end {
            let mut link = self.link;
            self.end = link.read(&mut self.buffer)?;
            self.start = 0;
        }
        Ok(&self.buffer[self.start..self.end])
    }

    fn consume(&mut self, amount: usize) {
        self.start = (self.start + amount).min(self.end);
    }
}

/// Sends `Reset` and reads until its answer arrives. Anything else that
/// comes first, such as the tail of an answer nobody read, is dropped.
fn reset(link: &Link) -> io::Result<()> {
    link.deadline.set(Instant::now() + RESET_TIMEOUT);
    let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let body = message::encode(&Request::Reset).map_err(|_| invalid("request not encoded"))?;
    let mut writer = link;
    // A frame ends at a zero byte. Sending one first closes off any partial
    // frame already on its way to the device, which then drops it.
    writer.write_all(&[0])?;
    write_message(&mut writer, Direction::Request, id, &body)?;

    let mut reader = Reader::new(link);
    // Reading stops with an error when the time is up.
    loop {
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
}

/// Connects to the device, whichever one is there. [`Device::connect`] also
/// checks which it is.
pub fn connect(target: &Target) -> io::Result<Link> {
    match target {
        Target::Socket(path) => {
            let stream = UnixStream::connect(path)?;
            // Reads and writes wait in `poll`, with a time limit.
            stream.set_nonblocking(true)?;
            Ok(Link::new(Port::Socket(stream)))
        }
        Target::Serial(path) => {
            let link = Link::new(Port::Serial(open_serial(path)?));
            // Start clean: end whatever login an earlier program left, and
            // get past anything stale in the stream. If that fails there is
            // no use in trying once more as the link is dropped.
            link.released.set(true);
            reset(&link)?;
            link.released.set(false);
            Ok(link)
        }
    }
}

/// A request that is zeroed when it is dropped, for one that carries a PIN,
/// a passphrase or data to encrypt.
pub struct Wiped(pub Request);

impl Deref for Wiped {
    type Target = Request;

    fn deref(&self) -> &Request {
        &self.0
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        match &mut self.0 {
            Request::InitToken { so_pin, .. } => so_pin.zeroize(),
            Request::InitPin { pin } | Request::Login { pin, .. } => pin.zeroize(),
            Request::SetPin { old, new } | Request::SetBackupPassphrase { old, new } => {
                old.zeroize();
                new.zeroize();
            }
            Request::RestoreFinish { passphrase } => passphrase.zeroize(),
            Request::AesGcmEncrypt { plaintext, .. } => plaintext.zeroize(),
            _ => {}
        }
    }
}

/// A request ready to send. It is zeroed when it is dropped.
pub struct Encoded {
    body: Zeroizing<Vec<u8>>,
    /// How long its answer may take.
    patience: Duration,
}

/// Encodes a request. `None` means it is larger than one message may be, so
/// it cannot be sent at all.
pub fn encode(request: &Request) -> Option<Encoded> {
    let body = message::encode_secret(request, MAX_MESSAGE).ok()?;
    Some(Encoded {
        body,
        patience: patience(request),
    })
}

/// Sends one encoded request and waits for its response, as long as that
/// kind of request may take from start to finish. After an error the link
/// is in an unknown state and must be dropped.
pub fn call(link: &Link, request: &Encoded) -> io::Result<Response> {
    exchange(link, &request.body, request.patience)
}

fn exchange(link: &Link, body: &[u8], patience: Duration) -> io::Result<Response> {
    // One limit for the whole exchange. A limit on each read alone would let
    // a device that keeps sending, a byte at a time, hold the caller for
    // ever.
    link.deadline.set(Instant::now() + patience);
    let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let mut writer = link;
    write_message(&mut writer, Direction::Request, id, body)?;

    let mut reply = read_message(&mut Reader::new(link))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "device closed the link"))?;
    let response = if reply.direction != Direction::Response || reply.request_id != id {
        Err(invalid("reply does not match the request"))
    } else {
        message::decode(&reply.body).map_err(|_| invalid("reply could not be decoded"))
    };
    // The answer can be what the device decrypted.
    reply.body.zeroize();
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_device_has_to_be_named() {
        let value = |text: &str| Some(OsString::from(text));
        assert_eq!(
            Target::from_values(value("/dev/ttyACM0"), value("/run/emu.sock")),
            Some(Target::Serial("/dev/ttyACM0".into()))
        );
        assert_eq!(
            Target::from_values(None, value("/run/emu.sock")),
            Some(Target::Socket("/run/emu.sock".into()))
        );
        // With neither, or with both empty, no default place is tried.
        assert_eq!(Target::from_values(None, None), None);
        assert_eq!(Target::from_values(value(""), value("")), None);
        assert_eq!(
            Target::from_values(value(""), value("/run/emu.sock")),
            Some(Target::Socket("/run/emu.sock".into()))
        );
    }

    /// A link to a peer in this process.
    fn pair() -> (Link, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        (Link::new(Port::Socket(ours)), theirs)
    }

    #[test]
    fn a_peer_that_keeps_sending_does_not_hold_the_caller() {
        let (link, mut peer) = pair();
        // Bare delimiters are skipped, so each read succeeds and no single
        // read ever times out.
        let noise = thread::spawn(move || {
            while peer.write_all(&[0]).is_ok() {
                thread::sleep(Duration::from_millis(10));
            }
        });
        let body = message::encode(&Request::Hello).unwrap();
        let started = Instant::now();
        let err = exchange(&link, &body, Duration::from_millis(300)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(link);
        noise.join().unwrap();
    }

    #[test]
    fn a_peer_that_stops_reading_does_not_hold_the_caller() {
        let (link, _peer) = pair();
        // Far more than the socket takes without a reader.
        let flood = vec![0x55u8; 8 * 1024 * 1024];
        link.deadline
            .set(Instant::now() + Duration::from_millis(300));
        let mut writer = &link;
        let err = writer.write_all(&flood).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    #[cfg_attr(miri, ignore = "a deadline in real time, which Miri is too slow for")]
    fn an_answer_gets_through_the_wiping_reader() {
        let (link, peer) = pair();
        let answer = thread::spawn(move || {
            let request = read_message(&mut io::BufReader::new(&peer))
                .unwrap()
                .unwrap();
            // Long enough to span frames and several fills of the buffer.
            let body = message::encode(&Response::Data(vec![7; 5000])).unwrap();
            write_message(&mut &peer, Direction::Response, request.request_id, &body).unwrap();
        });
        let hello = encode(&Request::Hello).unwrap();
        assert_eq!(call(&link, &hello).unwrap(), Response::Data(vec![7; 5000]));
        answer.join().unwrap();
    }

    #[test]
    fn a_wiped_request_is_the_request() {
        let login = Wiped(Request::Login {
            role: message::Role::User,
            pin: b"123456".to_vec(),
        });
        assert!(encode(&login).is_some());
    }
}
