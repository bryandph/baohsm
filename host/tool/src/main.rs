//! `baohsm`: what the token offers outside PKCS#11.
//!
//! ```text
//! baohsm backup-passphrase   set or change the passphrase backups are sealed under
//! baohsm backup FILE         write a backup of every key to FILE
//! baohsm restore FILE        put the keys in FILE onto a newly initialised token
//! baohsm collateral          show the chip's evidence of keyed collateral
//! ```
//!
//! Every command but `collateral` needs the security officer PIN. PINs and passphrases are
//! read from the terminal without echo, or a line each from standard input
//! when it is not a terminal. The device is found as the PKCS#11 module
//! finds it, through `BAOHSM_DEVICE` or `BAOHSM_SOCKET`, and checked
//! against `BAOHSM_SERIAL` if that is set.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::process::ExitCode;

use baohsm_link::{self as transport, Link, Wiped};
use baohsm_proto::message::{
    BACKUP_CHUNK_LEN, CollateralState, ErrorCode, MAX_BACKUP_LEN, MAX_PASSPHRASE_LEN, MAX_PIN_LEN,
    Request, Response, Role,
};
use zeroize::Zeroizing;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as terminal;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as terminal;

const USAGE: &str = "usage: baohsm backup-passphrase | backup FILE | restore FILE | collateral";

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
        ErrorCode::Unsupported => "the device cannot answer this; the emulator has no collateral",
        ErrorCode::InvalidArgument => "the device refused the request as malformed",
        ErrorCode::AnotherRoleLoggedIn | ErrorCode::AlreadyLoggedIn => {
            "another program is logged in to the token"
        }
        _ => "the device reported an error",
    }
}

/// Reads one secret of at most `max` bytes, without echo when it comes from
/// a terminal. It is zeroed when it is dropped.
fn secret(prompt: &str, input: &mut impl BufRead, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    if io::stdin().is_terminal() {
        terminal::secret(prompt, max)
    } else {
        // Standard input keeps its own buffer, which cannot be zeroed from
        // here.
        secret_line(input, max)
    }
}

/// Reads up to the end of a line, a byte at a time, into a buffer that is
/// never moved and is zeroed when dropped, so no copy of the secret is left
/// behind. Drain an overlong line before restoring terminal echo.
fn secret_line(input: &mut impl Read, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    // Room for the longest secret and a carriage return after it.
    let mut line = Zeroizing::new(Vec::with_capacity(max + 1));
    let mut overflow = false;
    let mut byte = Zeroizing::new([0u8]);
    loop {
        match input.read(&mut *byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if line.len() > max => overflow = true,
            Ok(_) => line.push(byte[0]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if overflow || line.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a PIN or passphrase here is at most {max} bytes"),
        ));
    }
    Ok(line)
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
        let device = Self(transport::Device::from_env()?.connect()?);
        let mut pin = secret("Security officer PIN", input, MAX_PIN_LEN)?;
        // The PIN is moved into the request, not copied, and zeroed with it.
        device.expect_ok(&Wiped(Request::Login {
            role: Role::SecurityOfficer,
            pin: std::mem::take(&mut *pin),
        }))?;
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
    let max = MAX_PASSPHRASE_LEN;
    let mut old = secret("Current backup passphrase (empty if none)", input, max)?;
    let mut new = secret("New backup passphrase", input, max)?;
    if secret("New backup passphrase again", input, max)? != new {
        eprintln!("baohsm: the passphrases differ");
        return Err(Failure::Usage);
    }
    device.expect_ok(&Wiped(Request::SetBackupPassphrase {
        old: std::mem::take(&mut *old),
        new: std::mem::take(&mut *new),
    }))?;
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
        // The device takes back no backup longer than this, so it makes
        // none; one that goes on past it is not a backup.
        if blob.len() > MAX_BACKUP_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the device sent more than a backup can hold",
            )
            .into());
        }
        if last {
            break;
        }
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // On Windows the file takes the access its folder gives, which in the
    // user's own folders is the user's alone.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    if let Err(err) = file.write_all(&blob).and_then(|()| file.sync_all()) {
        drop(file);
        if let Err(cleanup) = std::fs::remove_file(path) {
            eprintln!("could not remove incomplete backup: {cleanup}");
        }
        return Err(err.into());
    }
    eprintln!("baohsm: wrote {} bytes to {path}", blob.len());
    Ok(())
}

fn restore(path: &str, input: &mut impl BufRead) -> Result<(), Failure> {
    let mut blob = Vec::new();
    File::open(path)?
        .take(MAX_BACKUP_LEN as u64 + 1)
        .read_to_end(&mut blob)?;
    if blob.len() > MAX_BACKUP_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "backup too large").into());
    }
    let device = Device::officer(input)?;
    let mut passphrase = secret("Backup passphrase", input, MAX_PASSPHRASE_LEN)?;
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
    device.expect_ok(&Wiped(Request::RestoreFinish {
        passphrase: std::mem::take(&mut *passphrase),
    }))?;
    eprintln!("baohsm: restored the keys from {path}");
    Ok(())
}

/// Prints what the chip shows about its collateral, one `name value` pair a
/// line, for a person or a script to read. Needs no PIN.
fn collateral() -> Result<(), Failure> {
    let device = Device(transport::Device::from_env()?.connect()?);
    let hello = match device.call(&Request::Hello)? {
        Response::Hello(hello) => hello,
        other => return Err(Failure::Unexpected(other)),
    };
    let info = match device.call(&Request::Collateral)? {
        Response::Collateral(info) => info,
        other => return Err(Failure::Unexpected(other)),
    };
    let state = match info.secret {
        CollateralState::Keyed => "keyed",
        CollateralState::Erased => "erased",
        CollateralState::Mixed => "mixed",
    };
    let public: String = info.public.iter().map(|b| format!("{b:02x}")).collect();
    println!("serial {}", hello.serial.escape_default());
    println!("developer {}", if hello.developer { "yes" } else { "no" });
    println!("oem-mode {}", info.oem_mode);
    println!("secret-slots {state}");
    println!("public-slot {public}");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut input = io::stdin().lock();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["backup-passphrase"] => set_passphrase(&mut input),
        ["backup", path] => backup(path, &mut input),
        ["restore", path] => restore(path, &mut input),
        ["collateral"] => collateral(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlong_secrets_leave_only_the_next_line() {
        let mut input = &b"abcd\rnot-a-command\n123\r\n"[..];
        assert_eq!(
            secret_line(&mut input, 3).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(secret_line(&mut input, 3).unwrap().as_slice(), b"123");
    }
}
