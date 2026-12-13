//! The baohsm device logic served on a Unix socket or a pseudo-terminal, or
//! on Windows a named pipe.
//!
//! This is a development tool. It keeps nothing secret and reports itself as
//! a developer device.

#[cfg(unix)]
pub mod pty;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::io::{self, BufReader};
use std::path::PathBuf;

use baohsm_core::{Hsm, KeyStore, MemoryKeyStore, Platform, PlatformError};
use baohsm_proto::frame::Direction;
use baohsm_proto::stdio::{read_message, write_message};

#[cfg(unix)]
pub use unix::{Connection, Listener};
#[cfg(windows)]
pub use windows::{Connection, Listener};

/// Serial number the emulator reports.
pub const SERIAL: &str = "EMU00001";
/// Model the emulator reports.
pub const MODEL: &str = "emulator";

/// A workstation standing in for the chip.
pub struct EmuPlatform {
    _private: (),
}

impl EmuPlatform {
    pub fn new() -> io::Result<Self> {
        Ok(Self { _private: () })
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
        getrandom::fill(buf).map_err(|_| PlatformError)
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
    stream: Connection,
    hsm: &mut Hsm<P, K>,
) -> io::Result<()> {
    let result = answer(stream, hsm);
    hsm.link_closed();
    result
}

fn answer<P: Platform, K: KeyStore>(stream: Connection, hsm: &mut Hsm<P, K>) -> io::Result<()> {
    let mut reader = BufReader::new(&stream);
    let mut writer = &stream;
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
pub fn serve<P: Platform, K: KeyStore>(listener: &Listener, hsm: &mut Hsm<P, K>) -> io::Result<()> {
    loop {
        if let Err(err) = serve_connection(listener.accept()?, hsm) {
            eprintln!("baohsm-emu: connection ended with an error: {err}");
        }
    }
}

/// A place for an emulator only this process uses, named after `name`: a
/// socket in the temporary directory, or on Windows a named pipe. For tests.
pub fn scratch_path(name: &str) -> PathBuf {
    let unique = format!("baohsm-{}-{name}", std::process::id());
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\{unique}"))
    } else {
        std::env::temp_dir().join(format!("{unique}.sock"))
    }
}
