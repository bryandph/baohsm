use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;

use baohsm_emu::pty::{self, Pty};
use baohsm_emu::{new_hsm, serve};

/// `baohsm-emu [socket-path]` serves on a Unix socket: the one named, or
/// else the one `$BAOHSM_SOCKET` names, which is where the host module looks
/// too. There is no default place, so that the module is never pointed at a
/// socket somebody else could have made. `baohsm-emu --pty` serves on a
/// pseudo-terminal, as a serial device would, and prints its path.
fn main() -> io::Result<()> {
    let argument = std::env::args_os().nth(1);
    eprintln!("baohsm-emu: this emulator keeps nothing secret");
    let mut hsm = new_hsm()?;

    if argument.as_deref() == Some("--pty".as_ref()) {
        let pty = Pty::open()?;
        eprintln!("baohsm-emu: serial device at {}", pty.path().display());
        // The path alone on standard output, for scripts.
        println!("{}", pty.path().display());
        return pty::serve(pty.device_end()?, &mut hsm);
    }

    let Some(path) = argument
        .or_else(|| std::env::var_os("BAOHSM_SOCKET"))
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
    else {
        eprintln!("usage: baohsm-emu SOCKET-PATH | --pty    (or set BAOHSM_SOCKET)");
        std::process::exit(2);
    };
    // A socket file left by an earlier run would make bind fail.
    match fs::remove_file(&path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    eprintln!("baohsm-emu: listening on {}", path.display());
    serve(&listener, &mut hsm)
}
