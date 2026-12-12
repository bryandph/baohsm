//! What the fuzz targets share: a token to send requests to.

use baohsm_core::{Hsm, MemoryKeyStore, Platform, PlatformError};
use baohsm_proto::message::{self, KeyKind, Request, Response, Role, Usage};

/// The officer's PIN on [`token`].
pub const SO_PIN: &[u8] = b"so-secret";
/// The user's PIN on [`token`].
pub const USER_PIN: &[u8] = b"123456";
/// The backup passphrase on [`token`].
pub const PASSPHRASE: &[u8] = b"the first passphrase";

/// A platform whose randomness repeats from run to run, so that whatever a
/// target finds can be found again.
pub struct Repeatable(pub u64);

impl Platform for Repeatable {
    fn model(&self) -> &str {
        "fuzz"
    }
    fn serial(&self) -> String {
        "F0000001".into()
    }
    fn is_developer(&self) -> bool {
        true
    }
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), PlatformError> {
        // splitmix64
        for chunk in buf.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

pub type Token = Hsm<Repeatable, MemoryKeyStore>;

fn ok(hsm: &mut Token, request: Request) -> Response {
    let shown = format!("{request:?}");
    let response = hsm.handle(request);
    assert!(
        matches!(response, Response::Ok | Response::Object(_)),
        "{shown}: {response:?}"
    );
    response
}

/// Storage of a token with both PINs, a backup passphrase, and a key of each
/// kind but RSA: handles 1 to 6. Made once; each input starts from a copy.
pub fn storage() -> MemoryKeyStore {
    use std::sync::OnceLock;
    static MADE: OnceLock<MemoryKeyStore> = OnceLock::new();
    MADE.get_or_init(|| {
        let mut hsm = Hsm::new(Repeatable(0), MemoryKeyStore::new());
        let login = |role, pin: &[u8]| Request::Login {
            role,
            pin: pin.to_vec(),
        };
        ok(
            &mut hsm,
            Request::InitToken {
                so_pin: SO_PIN.to_vec(),
                label: "fuzz".into(),
            },
        );
        ok(&mut hsm, login(Role::SecurityOfficer, SO_PIN));
        ok(
            &mut hsm,
            Request::InitPin {
                pin: USER_PIN.to_vec(),
            },
        );
        ok(
            &mut hsm,
            Request::SetBackupPassphrase {
                old: Vec::new(),
                new: PASSPHRASE.to_vec(),
            },
        );
        ok(&mut hsm, Request::Logout);
        ok(&mut hsm, login(Role::User, USER_PIN));
        let sign = Usage {
            sign: true,
            verify: true,
            ..Usage::default()
        };
        let seal = Usage {
            encrypt: true,
            decrypt: true,
            wrap: true,
            unwrap: true,
            ..Usage::default()
        };
        for (kind, usage) in [
            (KeyKind::EcP384, sign),
            (KeyKind::EcP521, sign),
            (KeyKind::Ed25519, sign),
            (KeyKind::MlDsa44, sign),
            (KeyKind::MlDsa87, sign),
            (KeyKind::Aes256, seal),
        ] {
            ok(
                &mut hsm,
                Request::GenerateKey {
                    kind,
                    label: "fuzz".into(),
                    key_id: vec![1],
                    usage,
                },
            );
        }
        ok(&mut hsm, Request::Logout);
        hsm.into_keystore()
    })
    .clone()
}

/// Storage of a token initialised again after [`storage`]'s keys were
/// backed up: both PINs and the backup passphrase set, no keys, ready to
/// take a restore.
pub fn emptied() -> MemoryKeyStore {
    use std::sync::OnceLock;
    static MADE: OnceLock<MemoryKeyStore> = OnceLock::new();
    MADE.get_or_init(|| {
        let mut hsm = Hsm::new(Repeatable(3), MemoryKeyStore::new());
        ok(
            &mut hsm,
            Request::InitToken {
                so_pin: SO_PIN.to_vec(),
                label: "emptied".into(),
            },
        );
        ok(
            &mut hsm,
            Request::Login {
                role: Role::SecurityOfficer,
                pin: SO_PIN.to_vec(),
            },
        );
        ok(
            &mut hsm,
            Request::InitPin {
                pin: USER_PIN.to_vec(),
            },
        );
        ok(
            &mut hsm,
            Request::SetBackupPassphrase {
                old: Vec::new(),
                new: PASSPHRASE.to_vec(),
            },
        );
        ok(&mut hsm, Request::Logout);
        hsm.into_keystore()
    })
    .clone()
}

/// The answer to a request, which must be a response.
pub fn send(hsm: &mut Token, request: Request) -> Response {
    let body = message::encode(&request).expect("encodes");
    let reply = hsm.handle_bytes(&body);
    message::decode::<Response>(&reply).expect("every answer is a response")
}

/// The user's keys, which must each be listed once and readable.
pub fn user_keys(hsm: &mut Token) -> Option<Vec<u32>> {
    let login = Request::Login {
        role: Role::User,
        pin: USER_PIN.to_vec(),
    };
    if send(hsm, login) != Response::Ok {
        return None;
    }
    let Response::ObjectHandles(handles) = send(hsm, Request::ListObjects) else {
        panic!("no list of keys");
    };
    let mut seen = handles.clone();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(
        seen.len(),
        handles.len(),
        "a key is listed twice: {handles:?}"
    );
    for &handle in &handles {
        let got = send(hsm, Request::GetObject { handle });
        assert!(matches!(got, Response::Object(_)), "key {handle}: {got:?}");
    }
    send(hsm, Request::Logout);
    Some(handles)
}

/// A token on a copy of [`storage`], nobody logged in.
pub fn token() -> Token {
    Hsm::new(Repeatable(1), storage())
}

/// Whether a request would take too long to be worth fuzzing: making an RSA
/// key takes most of a second. The tests cover it.
pub fn slow(body: &[u8]) -> bool {
    matches!(
        message::decode::<Request>(body),
        Ok(Request::GenerateKey { kind, .. }) if kind.rsa_bits().is_some()
    )
}
