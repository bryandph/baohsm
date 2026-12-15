//! Reaching the device: over USB serial, or the emulator's Unix socket or,
//! on Windows, named pipe.
//!
//! Shared by the PKCS#11 module and the `baohsm` tool.

use std::cell::Cell;
use std::ffi::OsString;
use std::io::{self, BufRead, Read, Write};
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use baohsm_proto::frame::{Direction, MAX_MESSAGE, MAX_WIRE};
use baohsm_proto::message::{self, KeyKind, Request, Response};
use baohsm_proto::stdio::{read_message, write_message};
use zeroize::{Zeroize, Zeroizing};

#[cfg(unix)]
mod unix;
#[cfg(all(unix, test))]
use unix::Peer;
#[cfg(unix)]
use unix::Port;
#[cfg(windows)]
mod windows;
#[cfg(all(windows, test))]
use windows::Peer;
#[cfg(windows)]
use windows::Port;

static NEXT_REQUEST_ID: AtomicU16 = AtomicU16::new(1);

/// How long to wait for the device before giving up, unless the request
/// needs longer.
const TIMEOUT: Duration = Duration::from_secs(10);
/// An RSA signature or decryption takes up to 3 s on the chip.
const RSA_TIMEOUT: Duration = Duration::from_secs(30);
/// RSA key generation searches for primes, so its time varies. With the
/// public-key engine a 3072-bit key takes about 6 s and a 4096-bit key about
/// 14 s; in software, up to 80 s and 8 minutes. The timeouts cover the slow path.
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
    /// A serial device, such as `/dev/cu.usbmodem…`, `/dev/ttyACM0` or
    /// `COM5`.
    Serial(PathBuf),
    /// The emulator's Unix socket or, on Windows, its named pipe, such as
    /// `\\.\pipe\baohsm-emu`.
    Socket(PathBuf),
}

impl Target {
    /// `$BAOHSM_DEVICE` names a serial device. Without it, `$BAOHSM_SOCKET`
    /// names the emulator's socket. With neither there is nowhere to look:
    /// no default place is tried, because whoever could create a socket
    /// there would be taken for the token and handed the PIN.
    pub fn from_env() -> Option<Self> {
        // Never use caller-controlled device paths in a privileged process.
        #[cfg(unix)]
        if unix::privileged() {
            return None;
        }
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
        let serial = std::env::var_os("BAOHSM_SERIAL")
            .filter(|serial| !serial.is_empty())
            .map(|serial| {
                serial
                    .into_string()
                    .map_err(|_| invalid("BAOHSM_SERIAL is not UTF-8"))
            })
            .transpose()?;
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

impl Link {
    fn new(port: Port) -> Self {
        Self {
            port,
            deadline: Cell::new(Instant::now() + TIMEOUT),
            released: Cell::new(false),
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
        #[cfg(unix)]
        {
            let mut inherited = self;
            inherited.port.abandon();
        }
    }

    fn release(&self) -> io::Result<()> {
        if self.released.replace(true) {
            return Ok(());
        }
        if self.port.is_serial() {
            reset(self)
        } else {
            // The emulator sees its socket close.
            Ok(())
        }
    }
}

impl Drop for Link {
    /// The device cannot see a serial port close, so it is told: otherwise
    /// the login would be left for the next program to open the port.
    fn drop(&mut self) {
        let _ = self.release();
    }
}

impl Read for &Link {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.port.read(buf, self.deadline.get())
    }
}

impl Write for &Link {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.port.write(buf, self.deadline.get())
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
        Target::Socket(path) => Ok(Link::new(Port::connect_socket(path)?)),
        Target::Serial(path) => {
            let link = Link::new(Port::open_serial(path)?);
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
    use std::thread;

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
    fn pair() -> (Link, Peer) {
        let (ours, theirs) = Port::pair();
        (Link::new(ours), theirs)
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
