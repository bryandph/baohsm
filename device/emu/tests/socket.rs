use std::io::BufReader;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::thread;

use baohsm_emu::{MODEL, SERIAL, new_hsm, serve};
use baohsm_proto::frame::Direction;
use baohsm_proto::message::{self, ErrorCode, Request, Response, Role};
use baohsm_proto::stdio::{read_message, write_message};

fn socket_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("baohsm-{}-{name}.sock", std::process::id()))
}

fn call(stream: &UnixStream, id: u16, request: &Request) -> Response {
    let mut writer = stream;
    write_message(
        &mut writer,
        Direction::Request,
        id,
        &message::encode(request).unwrap(),
    )
    .unwrap();
    let reply = read_message(&mut BufReader::new(stream)).unwrap().unwrap();
    assert_eq!(reply.direction, Direction::Response);
    assert_eq!(reply.request_id, id);
    message::decode(&reply.body).unwrap()
}

#[test]
fn answers_over_a_socket() {
    let path = socket_path("answers");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        let mut hsm = new_hsm().unwrap();
        serve(&listener, &mut hsm).unwrap();
    });

    let stream = UnixStream::connect(&path).unwrap();
    let Response::Hello(info) = call(&stream, 1, &Request::Hello) else {
        panic!("expected a hello response");
    };
    assert_eq!(info.model, MODEL);
    assert_eq!(info.serial, SERIAL);
    assert!(info.developer);

    // Several requests on one connection, and two draws that differ.
    let Response::Random(first) = call(&stream, 2, &Request::GetRandom { len: 32 }) else {
        panic!("expected random bytes");
    };
    let Response::Random(second) = call(&stream, 3, &Request::GetRandom { len: 32 }) else {
        panic!("expected random bytes");
    };
    assert_eq!(first.len(), 32);
    assert_ne!(first, second);

    // Log in, then drop the connection.
    let init = Request::InitToken {
        so_pin: b"so-secret".to_vec(),
        label: "emu".into(),
    };
    assert_eq!(call(&stream, 4, &init), Response::Ok);
    let login = Request::Login {
        role: Role::SecurityOfficer,
        pin: b"so-secret".to_vec(),
    };
    assert_eq!(call(&stream, 5, &login), Response::Ok);
    drop(stream);

    // A second connection is served after the first closes. The token state
    // is still there; the login is not.
    let stream = UnixStream::connect(&path).unwrap();
    let Response::Status(status) = call(&stream, 6, &Request::Status) else {
        panic!("expected status");
    };
    assert!(status.initialized);
    assert_eq!(status.label, "emu");
    assert_eq!(status.login, None);
    assert_eq!(
        call(&stream, 7, &Request::Logout),
        Response::Error(ErrorCode::NotLoggedIn)
    );
    let _ = std::fs::remove_file(&path);
}
