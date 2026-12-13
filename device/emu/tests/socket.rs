use std::thread;

use baohsm_emu::{Listener, MODEL, SERIAL, new_hsm, scratch_path, serve};
use baohsm_link::{Link, Target};
use baohsm_proto::message::{ErrorCode, Request, Response, Role};

fn connect(target: &Target) -> Link {
    baohsm_link::connect(target).unwrap()
}

fn call(link: &Link, request: &Request) -> Response {
    baohsm_link::call(link, &baohsm_link::encode(request).unwrap()).unwrap()
}

#[test]
fn answers_over_a_socket() {
    let path = scratch_path("answers");
    let listener = Listener::bind(&path).unwrap();
    let target = Target::Socket(path.clone());
    thread::spawn(move || {
        let mut hsm = new_hsm().unwrap();
        serve(&listener, &mut hsm).unwrap();
    });

    let stream = connect(&target);
    let Response::Hello(info) = call(&stream, &Request::Hello) else {
        panic!("expected a hello response");
    };
    assert_eq!(info.model, MODEL);
    assert_eq!(info.serial, SERIAL);
    assert!(info.developer);

    // Several requests on one connection, and two draws that differ.
    let Response::Random(first) = call(&stream, &Request::GetRandom { len: 32 }) else {
        panic!("expected random bytes");
    };
    let Response::Random(second) = call(&stream, &Request::GetRandom { len: 32 }) else {
        panic!("expected random bytes");
    };
    assert_eq!(first.len(), 32);
    assert_ne!(first, second);

    // Log in, then drop the connection.
    let init = Request::InitToken {
        so_pin: b"so-secret".to_vec(),
        label: "emu".into(),
    };
    assert_eq!(call(&stream, &init), Response::Ok);
    let login = Request::Login {
        role: Role::SecurityOfficer,
        pin: b"so-secret".to_vec(),
    };
    assert_eq!(call(&stream, &login), Response::Ok);
    drop(stream);

    // A second connection is served after the first closes. The token state
    // is still there; the login is not.
    let stream = connect(&target);
    let Response::Status(status) = call(&stream, &Request::Status) else {
        panic!("expected status");
    };
    assert!(status.initialized);
    assert_eq!(status.label, "emu");
    assert_eq!(status.login, None);
    assert_eq!(
        call(&stream, &Request::Logout),
        Response::Error(ErrorCode::NotLoggedIn)
    );
    let _ = std::fs::remove_file(&path);
}

/// Pipe names are global on Windows: a name somebody else holds is refused,
/// not joined.
#[test]
#[cfg(windows)]
fn a_pipe_name_that_is_taken_is_refused() {
    let path = scratch_path("taken");
    let _first = Listener::bind(&path).unwrap();
    let err = Listener::bind(&path).err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
}
