//! The token record as storage gives it back. The input either overwrites
//! the slots the record lives in with any bytes, or is stored as the
//! record's contents, so that decoding what is inside is reached. The token
//! then starts on it, answers its status, and takes logins and the
//! requests that read and change the record. Nothing panics, every answer
//! is a response, and once the token is initialised again it answers its
//! status.
#![no_main]

use baohsm_core::fuzzing::{KEY_SLOTS_FROM, save_token_record};
use baohsm_core::{Hsm, KeyStore};
use baohsm_fuzz::{PASSPHRASE, Repeatable, SO_PIN, USER_PIN, send, storage, user_keys};
use baohsm_proto::message::{Request, Response, Role};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut keystore = storage();
    if mode & 1 == 0 {
        for (slot, chunk) in rest.chunks(32).take(KEY_SLOTS_FROM).enumerate() {
            let mut bytes = [0u8; 32];
            bytes[..chunk.len()].copy_from_slice(chunk);
            keystore.write_slot(slot, &bytes).unwrap();
        }
    } else {
        let Some((sequence, record)) = rest.split_first_chunk::<4>() else {
            return;
        };
        if !save_token_record(&mut keystore, u32::from_le_bytes(*sequence), record) {
            return;
        }
    }

    // Storage that reads as damaged answers with an error; the token can
    // be initialised again.
    let mut hsm = Hsm::new(Repeatable(4), keystore);
    send(&mut hsm, Request::Status);
    user_keys(&mut hsm);
    let pin = |role, pin: &[u8]| Request::Login {
        role,
        pin: pin.to_vec(),
    };
    send(&mut hsm, pin(Role::User, b"wrong-pin"));
    if send(&mut hsm, pin(Role::SecurityOfficer, SO_PIN)) == Response::Ok {
        send(
            &mut hsm,
            Request::InitPin {
                pin: USER_PIN.to_vec(),
            },
        );
        send(
            &mut hsm,
            Request::SetBackupPassphrase {
                old: PASSPHRASE.to_vec(),
                new: b"the second passphrase".to_vec(),
            },
        );
        send(&mut hsm, Request::Logout);
    }
    let again = send(
        &mut hsm,
        Request::InitToken {
            so_pin: SO_PIN.to_vec(),
            label: "again".into(),
        },
    );
    if again == Response::Ok {
        let status = send(&mut hsm, Request::Status);
        assert!(
            matches!(status, Response::Status(_)),
            "after initialising again: {status:?}"
        );
    }
});
