//! The baohsm device logic served on a Unix socket or a pseudo-terminal.
//!
//! This is a development tool. It keeps nothing secret and reports itself as
//! a developer device.

pub mod pty;

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::os::unix::net::{UnixListener, UnixStream};

use baohsm_core::{Hsm, KeyStore, MemoryKeyStore, Platform, PlatformError};
use baohsm_proto::frame::Direction;
use baohsm_proto::stdio::{read_message, write_message};

/// Serial number the emulator reports.
pub const SERIAL: &str = "EMU00001";
/// Model the emulator reports.
pub const MODEL: &str = "emulator";

/// A workstation standing in for the chip.
pub struct EmuPlatform {
    urandom: File,
}

impl EmuPlatform {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            urandom: File::open("/dev/urandom")?,
        })
    }
}

impl Platform for EmuPlatform {
    fn model(&self) -> &str {
        MODEL
    }

    fn serial(&self) -> String {
        SERIAL.into()
    }

    fn is_developer(&self) -> bool {
        true
    }

    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), PlatformError> {
        self.urandom.read_exact(buf).map_err(|_| PlatformError)
    }
}

/// An emulated device with empty storage. Its state lasts as long as the
/// process.
pub fn new_hsm() -> io::Result<Hsm<EmuPlatform, MemoryKeyStore>> {
    Ok(Hsm::new(EmuPlatform::new()?, MemoryKeyStore::new()))
}

/// Answers requests on one connection until the peer closes it. Closing the
/// connection ends any login, as unplugging the device would.
pub fn serve_connection<P: Platform, K: KeyStore>(
    stream: UnixStream,
    hsm: &mut Hsm<P, K>,
) -> io::Result<()> {
    let result = answer(stream, hsm);
    hsm.link_closed();
    result
}

fn answer<P: Platform, K: KeyStore>(stream: UnixStream, hsm: &mut Hsm<P, K>) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    while let Some(message) = read_message(&mut reader)? {
        if message.direction != Direction::Request {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a request",
            ));
        }
        let reply = hsm.handle_bytes(&message.body);
        write_message(&mut writer, Direction::Response, message.request_id, &reply)?;
    }
    Ok(())
}

/// Serves connections one at a time, forever. The device handles one request
/// at a time, so the emulator does too. A failed connection is logged and the
/// next one is served.
pub fn serve<P: Platform, K: KeyStore>(
    listener: &UnixListener,
    hsm: &mut Hsm<P, K>,
) -> io::Result<()> {
    for stream in listener.incoming() {
        if let Err(err) = serve_connection(stream?, hsm) {
            eprintln!("baohsm-emu: connection ended with an error: {err}");
        }
    }
    Ok(())
}
