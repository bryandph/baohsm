//! Writes the seed corpus: `cargo run --example seeds` in `fuzz/`.
//!
//! The seeds are requests of every kind, frames carrying them, messages of
//! awkward lengths, and request sequences that log in and use each key of
//! the fuzz token, so the fuzzer starts deep in the code.

use std::fs;
use std::path::Path;

use baohsm_core::fuzzing::{KEY_SLOTS_FROM, backup_contents, token_record};
use baohsm_core::{Hsm, KeyStore};
use baohsm_fuzz::{PASSPHRASE, Repeatable, SO_PIN, USER_PIN, send, storage};
use baohsm_proto::frame::{Direction, fragment};
use baohsm_proto::message::{self, HashAlg, KeyKind, Request, Role, Usage};

fn requests() -> Vec<Request> {
    let usage = Usage {
        sign: true,
        verify: true,
        ..Usage::default()
    };
    vec![
        Request::Hello,
        Request::Status,
        Request::GetRandom { len: 32 },
        Request::InitToken {
            so_pin: SO_PIN.to_vec(),
            label: "fuzz".into(),
        },
        Request::InitPin {
            pin: USER_PIN.to_vec(),
        },
        Request::SetPin {
            old: USER_PIN.to_vec(),
            new: b"654321".to_vec(),
        },
        Request::Login {
            role: Role::User,
            pin: USER_PIN.to_vec(),
        },
        Request::Login {
            role: Role::SecurityOfficer,
            pin: SO_PIN.to_vec(),
        },
        Request::Logout,
        Request::GenerateKey {
            kind: KeyKind::Ed25519,
            label: "new".into(),
            key_id: vec![2],
            usage,
        },
        Request::ListObjects,
        Request::GetObject { handle: 1 },
        Request::DestroyObject { handle: 3 },
        Request::AesGcmEncrypt {
            handle: 6,
            nonce: vec![0; 12],
            aad: b"aad".to_vec(),
            plaintext: b"plaintext".to_vec(),
        },
        Request::AesGcmDecrypt {
            handle: 6,
            nonce: vec![0; 12],
            aad: Vec::new(),
            ciphertext: vec![0; 32],
        },
        Request::EcdsaSign {
            handle: 1,
            digest: vec![7; 48],
        },
        Request::EcdsaSign {
            handle: 2,
            digest: vec![7; 64],
        },
        Request::Ed25519Sign {
            handle: 3,
            message: b"message".to_vec(),
        },
        Request::MlDsaSign {
            handle: 4,
            context: Vec::new(),
            message: b"message".to_vec(),
        },
        Request::MlDsaSignMu {
            handle: 5,
            mu: vec![1; 64],
        },
        Request::MlDsaSignInit {
            handle: 4,
            context: b"ctx".to_vec(),
        },
        Request::MlDsaSignUpdate {
            data: b"part".to_vec(),
        },
        Request::MlDsaSignFinal,
        Request::Reset,
        Request::SetBackupPassphrase {
            old: PASSPHRASE.to_vec(),
            new: b"the second passphrase".to_vec(),
        },
        Request::BackupRead { offset: 0 },
        Request::RestoreWrite {
            offset: 0,
            data: b"BAOHSMBK".to_vec(),
        },
        Request::RestoreFinish {
            passphrase: PASSPHRASE.to_vec(),
        },
        Request::RsaPkcs1Sign {
            handle: 1,
            data: vec![1; 32],
        },
        Request::RsaPssSign {
            handle: 1,
            hash: HashAlg::Sha256,
            salt_len: 32,
            digest: vec![1; 32],
        },
        Request::RsaOaepDecrypt {
            handle: 1,
            hash: HashAlg::Sha1,
            label: Vec::new(),
            ciphertext: vec![1; 384],
        },
        Request::Collateral,
    ]
}

fn login(role: Role, pin: &[u8]) -> Request {
    Request::Login {
        role,
        pin: pin.to_vec(),
    }
}

/// Sequences for the `handle` target.
fn sessions() -> Vec<(&'static str, Vec<Request>)> {
    let all = requests();
    let pick = |names: &[usize]| names.iter().map(|&i| all[i].clone()).collect::<Vec<_>>();
    let user = |mut rest: Vec<Request>| {
        rest.insert(0, login(Role::User, USER_PIN));
        rest
    };
    let officer = |mut rest: Vec<Request>| {
        rest.insert(0, login(Role::SecurityOfficer, SO_PIN));
        rest
    };
    vec![
        ("keys", user(pick(&[10, 11, 9, 12, 10]))),
        ("aes", user(pick(&[13, 14]))),
        ("signatures", user(pick(&[15, 16, 17, 18, 19]))),
        ("in-parts", user(pick(&[20, 21, 21, 22]))),
        ("rsa", user(pick(&[28, 29, 30]))),
        ("pins", user(pick(&[5, 8]))),
        ("backup", officer(pick(&[25, 25, 24, 26, 27, 23]))),
        ("officer", officer(pick(&[4, 3]))),
        ("anonymous", pick(&[0, 1, 2, 31, 6, 8])),
    ]
}

fn write(dir: &Path, name: &str, bytes: &[u8]) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(name), bytes).unwrap();
}

fn main() {
    let seeds = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds");
    let _ = fs::remove_dir_all(&seeds);

    for (n, request) in requests().iter().enumerate() {
        let body = message::encode(request).unwrap();
        write(&seeds.join("request"), &format!("{n:02}"), &body);
        let frame = &fragment(Direction::Request, n as u16, &body).unwrap()[0];
        write(
            &seeds.join("frame"),
            &format!("{n:02}"),
            &frame.to_wire().unwrap(),
        );
    }

    // COBS splits at 254 bytes, frames at 768, messages stop at 16 KiB.
    for len in [0, 1, 253, 254, 255, 508, 767, 768, 769, 2000, 16 * 1024 + 1] {
        let data: Vec<u8> = (0..len).map(|i| (i % 7) as u8).collect();
        write(&seeds.join("round_trip"), &format!("zeros-{len}"), &data);
        let data: Vec<u8> = (0..len).map(|i| (i % 255) as u8 + 1).collect();
        write(&seeds.join("round_trip"), &format!("nonzero-{len}"), &data);
    }

    // Arbitrary pieces: whatever bytes; a few sizes are enough to start.
    for (name, bytes) in [
        ("short", vec![0u8; 16]),
        ("long", (0..=255u8).cycle().take(4096).collect::<Vec<_>>()),
    ] {
        write(&seeds.join("reassembler"), name, &bytes);
    }

    for (name, session) in sessions() {
        let mut bytes = Vec::new();
        for request in session {
            let body = message::encode(&request).unwrap();
            bytes.push(2);
            bytes.extend_from_slice(&(body.len() as u16).to_le_bytes());
            bytes.extend_from_slice(&body);
        }
        // Then close the link and restart, and see the token still answer.
        bytes.extend_from_slice(&[1, 0]);
        write(&seeds.join("handle"), name, &bytes);
    }

    // The token record of the fuzz token, as contents and as slots.
    let mut keystore = storage();
    let (sequence, record) = token_record(&mut keystore).expect("a token record");
    let mut bytes = vec![1];
    bytes.extend_from_slice(&sequence.to_le_bytes());
    bytes.extend_from_slice(&record);
    write(&seeds.join("token_record"), "contents", &bytes);
    let mut bytes = vec![0];
    for slot in 0..KEY_SLOTS_FROM {
        bytes.extend_from_slice(&keystore.read_slot(slot).unwrap());
    }
    write(&seeds.join("token_record"), "slots", &bytes);

    // Structured input: a few sizes of bytes to start from.
    for (name, len) in [("short", 64), ("long", 2048)] {
        let bytes: Vec<u8> = (0..len).map(|i| (i * 37 % 251) as u8).collect();
        write(&seeds.join("objects"), name, &bytes);
    }

    // A backup of the fuzz token, as the device writes it.
    let mut hsm = Hsm::new(Repeatable(9), storage());
    send(
        &mut hsm,
        Request::Login {
            role: Role::SecurityOfficer,
            pin: SO_PIN.to_vec(),
        },
    );
    let baohsm_proto::message::Response::Data(blob) =
        send(&mut hsm, Request::BackupRead { offset: 0 })
    else {
        panic!("no backup");
    };
    let mut bytes = vec![0];
    bytes.extend_from_slice(&blob);
    write(&seeds.join("restore"), "real", &bytes);
    // Contents sealed at a low cost: keys that fit, a handle twice, and a
    // handle past the last one given out.
    let sign = Usage {
        sign: true,
        ..Usage::default()
    };
    let ed = [5u8; 32];
    for (name, last, keys) in [
        (
            "keys",
            3,
            vec![
                (1, KeyKind::Ed25519, sign, &ed[..]),
                (3, KeyKind::Ed25519, sign, &ed[..]),
            ],
        ),
        (
            "twice",
            3,
            vec![
                (2, KeyKind::Ed25519, sign, &ed[..]),
                (2, KeyKind::Ed25519, sign, &ed[..]),
            ],
        ),
        ("past", 1, vec![(2, KeyKind::Ed25519, sign, &ed[..])]),
    ] {
        for (mode, suffix) in [(1u8, ""), (3, "-wrong")] {
            let mut bytes = vec![mode, 0, 0];
            bytes.extend_from_slice(&backup_contents(last, &keys));
            write(&seeds.join("restore"), &format!("{name}{suffix}"), &bytes);
        }
    }
}
