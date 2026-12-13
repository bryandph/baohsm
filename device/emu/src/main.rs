use std::io;
use std::path::PathBuf;

use baohsm_emu::{Listener, new_hsm, serve};

/// `baohsm-emu [socket-path]` serves on a Unix socket, or on Windows a named
/// pipe such as `\\.\pipe\baohsm-emu`: the one named, or else the one
/// `$BAOHSM_SOCKET` names, which is where the host module looks too. There
/// is no default place, so that the module is never pointed at a socket
/// somebody else could have made. On Unix, `baohsm-emu --pty` serves on a
/// pseudo-terminal, as a serial device would, and prints its path.
fn main() -> io::Result<()> {
    let argument = std::env::args_os().nth(1);
    eprintln!("baohsm-emu: this emulator keeps nothing secret");
    let mut hsm = new_hsm()?;

    #[cfg(unix)]
    if argument.as_deref() == Some("--pty".as_ref()) {
        use baohsm_emu::pty::{self, Pty};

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
    let listener = Listener::bind(&path)?;
    eprintln!("baohsm-emu: listening on {}", path.display());
    serve(&listener, &mut hsm)
}
