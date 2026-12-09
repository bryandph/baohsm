use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;

use baohsm_core::Hsm;
use baohsm_emu::{EmuPlatform, serve};
use baohsm_proto::stdio::default_socket_path;

fn main() -> io::Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);

    // A socket file left by an earlier run would make bind fail.
    match fs::remove_file(&path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

    eprintln!("baohsm-emu: listening on {}", path.display());
    eprintln!("baohsm-emu: this emulator keeps nothing secret");

    let mut hsm = Hsm::new(EmuPlatform::new()?);
    serve(&listener, &mut hsm)
}
