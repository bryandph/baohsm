//! The module over a serial port: the emulator on a pseudo-terminal.
//!
//! One test function, because the module holds process-wide state and the
//! device path comes from the environment.
//!
//! Unix only: the emulator has no pseudo-terminal on Windows.

#![cfg(unix)]

use std::fs::{File, OpenOptions};
use std::io::{BufReader, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::ptr;
use std::thread;

use baohsm_emu::new_hsm;
use baohsm_emu::pty::{self, Pty};
use baohsm_pkcs11::{C_GetFunctionList, SLOT_ID};
use baohsm_proto::frame::Direction;
use baohsm_proto::message::{self, Request, Response, Role};
use baohsm_proto::stdio::{read_message, write_message};
use cryptoki_sys::*;

const SO_PIN: &[u8] = b"so-secret";
const USER_PIN: &[u8] = b"123456";

/// Talks to the device directly, as another program on the port would.
fn raw(path: &Path, request: &Request) -> Response {
    let port = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let body = message::encode(request).unwrap();
    write_message(&mut &port, Direction::Request, 9000, &body).unwrap();
    let reply = read_message(&mut BufReader::new(&port)).unwrap().unwrap();
    assert_eq!(reply.request_id, 9000);
    message::decode(&reply.body).unwrap()
}

fn logged_in(path: &Path) -> Option<Role> {
    match raw(path, &Request::Status) {
        Response::Status(status) => status.login,
        other => panic!("expected a status, got {other:?}"),
    }
}

/// Whether another program could take the port now. While the module has
/// it, the port cannot even be opened.
fn port_is_free(path: &Path) -> bool {
    let port = match File::open(path) {
        Ok(port) => port,
        Err(err) if err.raw_os_error() == Some(libc::EBUSY) => return false,
        Err(err) => panic!("opening the port: {err}"),
    };
    // SAFETY: the descriptor is open. The lock goes when `port` is dropped.
    unsafe { libc::flock(port.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

#[test]
fn drives_the_token_over_a_serial_port() {
    let pty = Pty::open().unwrap();
    let path = pty.path().to_owned();
    let device_end = pty.device_end().unwrap();
    thread::spawn(move || {
        let mut hsm = new_hsm().unwrap();
        pty::serve(device_end, &mut hsm).unwrap();
    });
    // SAFETY: nothing else in this process reads the environment yet.
    #[allow(unused_unsafe)]
    unsafe {
        std::env::set_var("BAOHSM_DEVICE", &path)
    };

    let mut list = ptr::null_mut();
    assert_eq!(unsafe { C_GetFunctionList(&mut list) }, CKR_OK);
    let list = unsafe { &*list };
    assert_eq!(
        unsafe { list.C_Initialize.unwrap()(ptr::null_mut()) },
        CKR_OK
    );

    // The first half of a frame that was never finished must not spoil what
    // the module sends next.
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all(b"\x07half a frame")
        .unwrap();

    let mut label = [b' '; 32];
    label[..6].copy_from_slice(b"serial");
    let rv = unsafe {
        list.C_InitToken.unwrap()(
            SLOT_ID,
            SO_PIN.as_ptr().cast_mut(),
            SO_PIN.len() as CK_ULONG,
            label.as_mut_ptr(),
        )
    };
    assert_eq!(rv, CKR_OK);
    // With no session open the module lets go of the port.
    assert!(port_is_free(&path));

    let open = || {
        let mut session = 0;
        let flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
        let rv = unsafe {
            list.C_OpenSession.unwrap()(SLOT_ID, flags, ptr::null_mut(), None, &mut session)
        };
        assert_eq!(rv, CKR_OK);
        session
    };
    let login = |session, user, pin: &[u8]| unsafe {
        list.C_Login.unwrap()(
            session,
            user,
            pin.as_ptr().cast_mut(),
            pin.len() as CK_ULONG,
        )
    };
    let close = |session| unsafe { list.C_CloseSession.unwrap()(session) };

    let session = open();
    assert_eq!(login(session, CKU_SO, SO_PIN), CKR_OK);
    // While it is logged in the port is the module's alone.
    assert!(!port_is_free(&path));
    // Not only by the lock, which a program need not ask for: nobody but
    // root can open the port at all. A pseudo-terminal stands in for the
    // port here, and only Linux makes one of those exclusive; macOS does so
    // for real serial devices alone.
    // SAFETY: takes no arguments and cannot fail.
    if cfg!(target_os = "linux") && unsafe { libc::geteuid() } != 0 {
        let busy = File::open(&path).unwrap_err();
        assert_eq!(busy.raw_os_error(), Some(libc::EBUSY));
    }
    let rv = unsafe {
        list.C_InitPIN.unwrap()(
            session,
            USER_PIN.as_ptr().cast_mut(),
            USER_PIN.len() as CK_ULONG,
        )
    };
    assert_eq!(rv, CKR_OK);
    assert_eq!(unsafe { list.C_Logout.unwrap()(session) }, CKR_OK);
    assert_eq!(login(session, CKU_USER, USER_PIN), CKR_OK);

    // A key pair and a signature long enough to need many frames each way.
    let set = CKP_ML_DSA_87.to_ne_bytes();
    let (mut yes, mut id) = ([CK_TRUE], [7u8]);
    let attr = |kind, value: &mut [u8]| CK_ATTRIBUTE {
        type_: kind,
        pValue: value.as_mut_ptr().cast(),
        ulValueLen: value.len() as CK_ULONG,
    };
    let mut set_value = set;
    let mut public_template = [
        attr(CKA_PARAMETER_SET, &mut set_value),
        attr(CKA_ID, &mut id),
    ];
    let mut private_template = [attr(CKA_TOKEN, &mut yes)];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ML_DSA_KEY_PAIR_GEN,
        pParameter: ptr::null_mut(),
        ulParameterLen: 0,
    };
    let (mut public, mut private) = (0, 0);
    let rv = unsafe {
        list.C_GenerateKeyPair.unwrap()(
            session,
            &mut mechanism,
            public_template.as_mut_ptr(),
            2,
            private_template.as_mut_ptr(),
            1,
            &mut public,
            &mut private,
        )
    };
    assert_eq!(rv, CKR_OK);
    let mut key = vec![0u8; 2592];
    let mut value = attr(CKA_VALUE, &mut key);
    let rv = unsafe { list.C_GetAttributeValue.unwrap()(session, public, &mut value, 1) };
    assert_eq!((rv, value.ulValueLen), (CKR_OK, 2592));

    let mut message: Vec<u8> = (0..50_000u32).map(|i| (i % 249) as u8).collect();
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ML_DSA,
        pParameter: ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        unsafe { list.C_SignInit.unwrap()(session, &mut mechanism, private) },
        CKR_OK
    );
    let mut signature = vec![0u8; 4627];
    let mut len = signature.len() as CK_ULONG;
    let rv = unsafe {
        list.C_Sign.unwrap()(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut len,
        )
    };
    assert_eq!((rv, len), (CKR_OK, 4627));
    {
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
        let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(key.as_slice()).unwrap();
        let verifying = VerifyingKey::<MlDsa87>::decode(&encoded);
        let encoded = EncodedSignature::<MlDsa87>::try_from(signature.as_slice()).unwrap();
        let signature = Signature::<MlDsa87>::decode(&encoded).unwrap();
        assert!(verifying.verify_with_context(&message, b"", &signature));
    }

    // Closing the last session gives up the port. The device cannot see
    // that, so the module tells it, and the login ends.
    assert_eq!(close(session), CKR_OK);
    assert!(port_is_free(&path));
    assert_eq!(logged_in(&path), None);

    // A program that died without saying so leaves the device logged in.
    let stale = Request::Login {
        role: Role::User,
        pin: USER_PIN.to_vec(),
    };
    assert_eq!(raw(&path, &stale), Response::Ok);
    assert_eq!(logged_in(&path), Some(Role::User));
    // The module starts clean all the same: its own login is not refused as
    // a second one, and the key made earlier is still there.
    let session = open();
    assert_eq!(login(session, CKU_USER, USER_PIN), CKR_OK);
    assert_eq!(
        unsafe { list.C_FindObjectsInit.unwrap()(session, ptr::null_mut(), 0) },
        CKR_OK
    );
    let (mut found, mut count) = ([0; 4], 0);
    let rv = unsafe { list.C_FindObjects.unwrap()(session, found.as_mut_ptr(), 4, &mut count) };
    assert_eq!((rv, count), (CKR_OK, 2));
    assert_eq!(unsafe { list.C_FindObjectsFinal.unwrap()(session) }, CKR_OK);

    // Finalising with a session still open ends the login as well.
    assert_eq!(unsafe { list.C_Finalize.unwrap()(ptr::null_mut()) }, CKR_OK);
    assert!(port_is_free(&path));
    assert_eq!(logged_in(&path), None);
}
