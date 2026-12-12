//! A backup sent to a token that is ready to take one: any bytes, or any
//! contents sealed as a backup is, under the right passphrase or another.
//! Nothing panics, every answer is a response, the Argon2id work stays
//! within what a backup may ask for, and after a restore every key is
//! listed once, can be read, and a key made next takes a new handle.
//!
//! The first byte chooses: bit 0 clear sends the rest as the backup; set,
//! the next two bytes are the cost and the rest is sealed. Bit 1 sends the
//! wrong passphrase.
#![no_main]

use baohsm_core::Hsm;
use baohsm_core::fuzzing::{MAX_BACKUP_WORK, seal_backup, take_work};
use baohsm_fuzz::{PASSPHRASE, Repeatable, SO_PIN, USER_PIN, emptied, send, user_keys};
use baohsm_proto::message::{BACKUP_CHUNK_LEN, KeyKind, Request, Response, Role, Usage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let blob = if mode & 1 == 0 {
        rest.to_vec()
    } else {
        let Some(([memory, passes], plain)) = rest.split_first_chunk::<2>() else {
            return;
        };
        let memory = 8 + u32::from(memory % 8) * 8;
        let passes = 1 + u32::from(passes % 2);
        let Ok(blob) = seal_backup(PASSPHRASE, memory, passes, [1; 16], [2; 12], plain) else {
            return;
        };
        blob
    };
    let passphrase = if mode & 2 == 0 {
        PASSPHRASE.to_vec()
    } else {
        b"not the passphrase at all".to_vec()
    };

    let mut hsm = Hsm::new(Repeatable(5), emptied());
    let officer = Request::Login {
        role: Role::SecurityOfficer,
        pin: SO_PIN.to_vec(),
    };
    assert_eq!(send(&mut hsm, officer), Response::Ok);
    for (n, chunk) in blob.chunks(BACKUP_CHUNK_LEN).enumerate() {
        let request = Request::RestoreWrite {
            offset: (n * BACKUP_CHUNK_LEN) as u32,
            data: chunk.to_vec(),
        };
        send(&mut hsm, request);
    }
    take_work();
    let restored = send(&mut hsm, Request::RestoreFinish { passphrase });
    let work = take_work();
    assert!(
        work <= MAX_BACKUP_WORK,
        "a backup made the token do {work} KiB-passes of Argon2id"
    );
    send(&mut hsm, Request::Logout);

    let Some(handles) = user_keys(&mut hsm) else {
        panic!("the user PIN no longer opens after {restored:?}");
    };
    if restored == Response::Ok {
        let user = Request::Login {
            role: Role::User,
            pin: USER_PIN.to_vec(),
        };
        assert_eq!(send(&mut hsm, user), Response::Ok);
        let made = send(
            &mut hsm,
            Request::GenerateKey {
                kind: KeyKind::Ed25519,
                label: "next".into(),
                key_id: Vec::new(),
                usage: Usage {
                    sign: true,
                    ..Usage::default()
                },
            },
        );
        if let Response::Object(info) = made {
            assert!(
                handles.iter().all(|&h| h < info.handle),
                "a new key took handle {} with {handles:?} there",
                info.handle
            );
        }
    } else {
        assert!(
            handles.is_empty(),
            "a refused restore left keys {handles:?}"
        );
    }
});
