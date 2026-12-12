//! Takes a backup from one emulated token with the `baohsm` tool and
//! restores it onto another.

use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;

use baohsm_emu::{SERIAL, new_hsm, serve};
use baohsm_link::{self as transport, Device, Link, Target};
use baohsm_proto::message::{KeyKind, ObjectInfo, Request, Response, Role, Usage};

const PASSPHRASE: &str = "correct horse battery staple";

fn emulator(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("baohsm-{}-{name}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        let mut hsm = new_hsm().unwrap();
        serve(&listener, &mut hsm).unwrap();
    });
    path
}

fn call(link: &Link, request: Request) -> Response {
    transport::call(link, &transport::encode(&request).unwrap()).unwrap()
}

/// Initialises the token behind `socket` with both PINs.
fn set_up(socket: &Path, so_pin: &[u8], user_pin: &[u8]) -> Link {
    let link = connect(socket);
    let init = Request::InitToken {
        so_pin: so_pin.to_vec(),
        label: "backup test".into(),
    };
    assert_eq!(call(&link, init), Response::Ok);
    let login = Request::Login {
        role: Role::SecurityOfficer,
        pin: so_pin.to_vec(),
    };
    assert_eq!(call(&link, login), Response::Ok);
    let set = Request::InitPin {
        pin: user_pin.to_vec(),
    };
    assert_eq!(call(&link, set), Response::Ok);
    assert_eq!(call(&link, Request::Logout), Response::Ok);
    link
}

/// The emulator serves one connection at a time, so each step connects
/// afresh.
fn connect(socket: &Path) -> Link {
    transport::connect(&Target::Socket(socket.into())).unwrap()
}

fn user_keys(socket: &Path, pin: &[u8]) -> Vec<ObjectInfo> {
    let link = &connect(socket);
    let login = Request::Login {
        role: Role::User,
        pin: pin.to_vec(),
    };
    assert_eq!(call(link, login), Response::Ok);
    let Response::ObjectHandles(handles) = call(link, Request::ListObjects) else {
        panic!("expected handles");
    };
    let keys = handles
        .into_iter()
        .map(|handle| match call(link, Request::GetObject { handle }) {
            Response::Object(info) => info,
            other => panic!("expected an object, got {other:?}"),
        })
        .collect();
    assert_eq!(call(link, Request::Logout), Response::Ok);
    keys
}

fn tool(socket: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_baohsm"))
        .args(args)
        .env_remove("BAOHSM_DEVICE")
        .env("BAOHSM_SOCKET", socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_backup_moves_keys_between_tokens() {
    let first = emulator("backup-first");
    let second = emulator("backup-second");
    let link = set_up(&first, b"first-officer", b"first-user");
    let login = Request::Login {
        role: Role::User,
        pin: b"first-user".to_vec(),
    };
    assert_eq!(call(&link, login), Response::Ok);
    for (kind, label) in [(KeyKind::Aes256, "seal"), (KeyKind::EcP384, "ca")] {
        let usage = match kind {
            KeyKind::Aes256 => Usage {
                encrypt: true,
                decrypt: true,
                ..Usage::default()
            },
            _ => Usage {
                sign: true,
                ..Usage::default()
            },
        };
        let generate = Request::GenerateKey {
            kind,
            label: label.into(),
            key_id: vec![7],
            usage,
        };
        assert!(matches!(call(&link, generate), Response::Object(_)));
    }
    assert_eq!(call(&link, Request::Logout), Response::Ok);
    drop(link);
    let keys = user_keys(&first, b"first-user");

    let file = std::env::temp_dir().join(format!("baohsm-{}.backup", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let file_arg = file.to_str().unwrap();

    // Without a passphrase there is no backup, and no file.
    let out = tool(&first, &["backup", file_arg], "first-officer\n");
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("no backup passphrase"),
        "{}",
        stderr(&out)
    );
    assert!(!file.exists());

    let input = format!("first-officer\n\n{PASSPHRASE}\n{PASSPHRASE}\n");
    let out = tool(&first, &["backup-passphrase"], &input);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = tool(&first, &["backup", file_arg], "first-officer\n");
    assert!(out.status.success(), "{}", stderr(&out));
    // A backup never overwrites a file.
    let out = tool(&first, &["backup", file_arg], "first-officer\n");
    assert!(!out.status.success());

    drop(set_up(&second, b"second-officer", b"second-user"));
    let out = tool(
        &second,
        &["restore", file_arg],
        "second-officer\nnot the passphrase\n",
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("passphrase is wrong"),
        "{}",
        stderr(&out)
    );
    let input = format!("second-officer\n{PASSPHRASE}\n");
    let out = tool(&second, &["restore", file_arg], &input);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(user_keys(&second, b"second-user"), keys);

    let out = tool(&second, &["restore", file_arg], &input);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("newly initialised"),
        "{}",
        stderr(&out)
    );
    let _ = std::fs::remove_file(&file);
}

#[test]
fn the_device_has_to_be_named() {
    // With neither variable set the tool looks nowhere, least of all in a
    // directory anyone can write to.
    let out = Command::new(env!("CARGO_BIN_EXE_baohsm"))
        .args(["backup-passphrase"])
        .env_remove("BAOHSM_DEVICE")
        .env_remove("BAOHSM_SOCKET")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("set BAOHSM_DEVICE"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_device_with_another_serial_number_is_refused() {
    let socket = emulator("serial-number");
    let device = |serial: &str| Device {
        target: Target::Socket(socket.clone()),
        serial: Some(serial.into()),
    };
    assert!(device("not this one").connect().is_err());
    let link = device(SERIAL).connect().unwrap();
    assert!(matches!(call(&link, Request::Hello), Response::Hello(_)));
    drop(link);

    // The tool reads the expected number from the environment, and gives up
    // before it sends the PIN: the token is not even initialised, which a
    // login would have said.
    let out = Command::new(env!("CARGO_BIN_EXE_baohsm"))
        .args(["backup-passphrase"])
        .env_remove("BAOHSM_DEVICE")
        .env("BAOHSM_SOCKET", &socket)
        .env("BAOHSM_SERIAL", "not this one")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("BAOHSM_SERIAL"), "{}", stderr(&out));
}

#[test]
fn a_pin_too_long_to_be_one_is_not_sent() {
    let socket = emulator("long-pin");
    let out = tool(
        &socket,
        &["backup-passphrase"],
        &format!("{}\n", "1".repeat(65)),
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("at most 64 bytes"),
        "{}",
        stderr(&out)
    );
}
