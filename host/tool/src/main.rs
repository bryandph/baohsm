//! `baohsm`: what the token offers outside PKCS#11.
//!
//! ```text
//! baohsm backup-passphrase   set or change the passphrase backups are sealed under
//! baohsm backup FILE         write a backup of every key to FILE
//! baohsm restore FILE        put the keys in FILE onto a newly initialised token
//! ```
//!
//! Every command needs the security officer PIN. PINs and passphrases are
//! read from the terminal without echo, or a line each from standard input
//! when it is not a terminal. The device is found as the PKCS#11 module
//! finds it, through `BAOHSM_DEVICE` or `BAOHSM_SOCKET`.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;

use baohsm_link::{self as transport, Link, Target};
use baohsm_proto::message::{BACKUP_CHUNK_LEN, ErrorCode, Request, Response, Role};

const USAGE: &str = "usage: baohsm backup-passphrase | backup FILE | restore FILE";

enum Failure {
    Usage,
    Io(io::Error),
    Device(ErrorCode),
    Unexpected(Response),
}

impl From<io::Error> for Failure {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

fn explain(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::PinIncorrect => "the officer PIN is wrong",
        ErrorCode::PinLocked => "the officer PIN is locked",
        ErrorCode::PinLength => "a PIN or passphrase is too short or too long",
        ErrorCode::TokenNotInitialized => "the token is not initialised",
        ErrorCode::NoBackupPassphrase => "no backup passphrase is set; run backup-passphrase",
        ErrorCode::PassphraseIncorrect => {
            "the passphrase is wrong, or the file is damaged or not a backup"
        }
        ErrorCode::TokenNotEmpty => {
            "the token has had keys made on it; restore needs a newly initialised token"
        }
        ErrorCode::StorageFull => "the token has no room for the keys",
        ErrorCode::InvalidArgument => "the device refused the request as malformed",
        ErrorCode::AnotherRoleLoggedIn | ErrorCode::AlreadyLoggedIn => {
            "another program is logged in to the token"
        }
        _ => "the device reported an error",
    }
}

/// Reads one secret, without echo when it comes from a terminal.
fn secret(prompt: &str, input: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut line = String::new();
    if io::stdin().is_terminal() {
        let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
        write!(tty, "{prompt}: ")?;
        tty.flush()?;
        let _echo = EchoOff::new(&tty)?;
        io::BufReader::new(&tty).read_line(&mut line)?;
        writeln!(tty)?;
    } else {
        input.read_line(&mut line)?;
    }
    let trimmed = line.trim_end_matches(['\n', '\r']).as_bytes().to_vec();
    Ok(trimmed)
}

/// Turns terminal echo off until dropped.
struct EchoOff {
    fd: i32,
    saved: libc::termios,
}

impl EchoOff {
    fn new(tty: &File) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        let fd = tty.as_raw_fd();
        let mut saved = unsafe { std::mem::zeroed::<libc::termios>() };
        // SAFETY: `fd` is an open terminal and `saved` is a valid termios.
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        // SAFETY: as above.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, saved })
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: restores the settings read in `new` on the same terminal.
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved) };
    }
}

struct Device(Link);

impl Device {
    fn call(&self, request: &Request) -> Result<Response, Failure> {
        let body = transport::encode(request)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "request too large"))?;
        match transport::call(&self.0, &body)? {
            Response::Error(code) => Err(Failure::Device(code)),
            response => Ok(response),
        }
    }

    fn expect_ok(&self, request: &Request) -> Result<(), Failure> {
        match self.call(request)? {
            Response::Ok => Ok(()),
            other => Err(Failure::Unexpected(other)),
        }
    }

    /// Connects and logs the officer in.
    fn officer(input: &mut impl BufRead) -> Result<Self, Failure> {
        let device = Self(transport::connect(&Target::from_env())?);
        let pin = secret("Security officer PIN", input)?;
        device.expect_ok(&Request::Login {
            role: Role::SecurityOfficer,
            pin,
        })?;
        Ok(device)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // The login would otherwise outlast the program on a serial port.
        let _ = self.call(&Request::Logout);
    }
}

fn set_passphrase(input: &mut impl BufRead) -> Result<(), Failure> {
    let device = Device::officer(input)?;
    let old = secret("Current backup passphrase (empty if none)", input)?;
    let new = secret("New backup passphrase", input)?;
    if secret("New backup passphrase again", input)? != new {
        eprintln!("baohsm: the passphrases differ");
        return Err(Failure::Usage);
    }
    device.expect_ok(&Request::SetBackupPassphrase { old, new })?;
    eprintln!("baohsm: backup passphrase set");
    Ok(())
}

fn backup(path: &str, input: &mut impl BufRead) -> Result<(), Failure> {
    // Refuse to overwrite before asking the device for anything.
    if std::path::Path::new(path).exists() {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
    }
    let device = Device::officer(input)?;
    let mut blob = Vec::new();
    loop {
        let offset = u32::try_from(blob.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "backup too large"))?;
        let chunk = match device.call(&Request::BackupRead { offset })? {
            Response::Data(chunk) => chunk,
            other => return Err(Failure::Unexpected(other)),
        };
        let last = chunk.len() < BACKUP_CHUNK_LEN;
        blob.extend_from_slice(&chunk);
        if last {
            break;
        }
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&blob)?;
    file.sync_all()?;
    eprintln!("baohsm: wrote {} bytes to {path}", blob.len());
    Ok(())
}

fn restore(path: &str, input: &mut impl BufRead) -> Result<(), Failure> {
    let mut blob = Vec::new();
    File::open(path)?.read_to_end(&mut blob)?;
    let device = Device::officer(input)?;
    let passphrase = secret("Backup passphrase", input)?;
    // An empty file still starts a restore, which the device then refuses.
    let chunks: Vec<&[u8]> = if blob.is_empty() {
        vec![&[]]
    } else {
        blob.chunks(BACKUP_CHUNK_LEN).collect()
    };
    for (i, chunk) in chunks.into_iter().enumerate() {
        device.expect_ok(&Request::RestoreWrite {
            offset: (i * BACKUP_CHUNK_LEN) as u32,
            data: chunk.to_vec(),
        })?;
    }
    device.expect_ok(&Request::RestoreFinish { passphrase })?;
    eprintln!("baohsm: restored the keys from {path}");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut input = io::stdin().lock();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["backup-passphrase"] => set_passphrase(&mut input),
        ["backup", path] => backup(path, &mut input),
        ["restore", path] => restore(path, &mut input),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            match failure {
                Failure::Usage => {}
                Failure::Io(err) => eprintln!("baohsm: {err}"),
                Failure::Device(code) => eprintln!("baohsm: {} ({code:?})", explain(code)),
                Failure::Unexpected(response) => {
                    eprintln!("baohsm: unexpected answer from the device: {response:?}")
                }
            }
            ExitCode::FAILURE
        }
    }
}
