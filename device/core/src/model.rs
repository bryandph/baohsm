//! A model of the token, run against [`Hsm::handle`].
//!
//! The model says, for every request, what the token must answer and how its
//! state changes: the PINs and the attempts each has used, who is logged in,
//! the keys and their handles, a message being signed in parts, a backup on
//! its way out or in, and the backup passphrase. proptest sends random
//! sequences of requests to the model and to a token, starting from a blank
//! token, a ready one, or one with keys, and every answer must agree, as must
//! the token's status after every step.
//!
//! Signatures and ciphertexts are not predicted, only that there is one; the
//! test vectors check their values. What a decryption gives back is checked
//! against what was encrypted.
//!
//! `PROPTEST_CASES` sets the number of sequences; 64 by default.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use baohsm_proto::message::{
    BACKUP_CHUNK_LEN, ErrorCode, KeyFamily, KeyKind, MAX_KEY_ID_LEN, MAX_LABEL_LEN,
    MAX_ML_DSA_CONTEXT_LEN, MAX_OBJECT_LABEL_LEN, MAX_PASSPHRASE_LEN, MAX_PIN_LEN, MAX_RANDOM,
    MIN_PASSPHRASE_LEN, MIN_PIN_LEN, ML_DSA_MU_LEN, Request, Response, Role, StatusInfo, Usage,
};
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::Config;
use proptest_state_machine::{ReferenceStateMachine, StateMachineTest, prop_state_machine};

use crate::Hsm;
use crate::objects::usage_fits;
use crate::platform::{KeyStore, MemoryKeyStore};
use crate::tests::{TestPlatform, platform};
use crate::token::max_tries;
use crate::tries;

const PINS: [&[u8]; 3] = [b"first-pin", b"second-pin", b"third-pin"];
const SHORT_PIN: &[u8] = b"12345";
const WRONG_PIN: &[u8] = b"never-a-pin";
const PASSPHRASES: [&[u8]; 2] = [b"the first passphrase", b"the second passphrase"];
const SHORT_PASSPHRASE: &[u8] = b"too short";
const KINDS: [KeyKind; 8] = [
    KeyKind::EcP384,
    KeyKind::EcP521,
    KeyKind::Ed25519,
    KeyKind::MlDsa44,
    KeyKind::MlDsa65,
    KeyKind::MlDsa87,
    KeyKind::Aes256,
    KeyKind::RetiredEcP256,
];
const SIGN: Usage = Usage {
    encrypt: false,
    decrypt: false,
    sign: true,
    verify: true,
    wrap: false,
    unwrap: false,
};
const SEAL: Usage = Usage {
    encrypt: true,
    decrypt: true,
    sign: false,
    verify: false,
    wrap: false,
    unwrap: false,
};
const DECRYPT_ONLY: Usage = Usage {
    encrypt: false,
    decrypt: true,
    sign: false,
    verify: false,
    wrap: false,
    unwrap: false,
};
const NONE: Usage = Usage {
    encrypt: false,
    decrypt: false,
    sign: false,
    verify: false,
    wrap: false,
    unwrap: false,
};

/// What a sequence starts from.
#[derive(Clone, Copy, Debug)]
enum Start {
    Blank,
    /// Both PINs set: the officer's is `PINS[0]`, the user's `PINS[1]`.
    Ready,
    /// As `Ready`, with a key of four kinds and a backup passphrase.
    WithKeys,
}

/// One step of a sequence.
#[derive(Clone, Debug)]
enum Step {
    Send(Request),
    /// Power off and on. Storage stays; nothing else does.
    Restart,
    /// The host goes away: the login ends, and with it whatever was under
    /// way.
    LinkClosed,
    /// Raise the user's newest counter far enough to lock the user's PIN,
    /// as wear towards the counter's limit would.
    WearUser,
    /// Read a whole backup out, as `baohsm backup` does.
    Export,
    /// Send the last backup read back in, and finish with a passphrase:
    /// one of `PASSPHRASES`, or a short one past the end.
    Import(usize),
    /// Decrypt what was last encrypted.
    DecryptLast,
    /// Steps that tend to go together, such as signing in parts or
    /// restoring onto a token just initialised.
    Several(Vec<Step>),
}

#[derive(Clone, Debug)]
struct Pin {
    pin: Vec<u8>,
    used: u32,
}

#[derive(Clone, Debug, PartialEq)]
struct Key {
    kind: KeyKind,
    label: String,
    key_id: Vec<u8>,
    usage: Usage,
}

/// What a backup read out holds.
#[derive(Clone, Debug)]
struct Backup {
    keys: BTreeMap<u32, Key>,
    last_handle: u32,
    passphrase: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Transfer {
    None,
    Export,
    Import,
}

/// The token as the model sees it.
#[derive(Clone, Debug)]
struct Model {
    label: String,
    so: Option<Pin>,
    user: Option<Pin>,
    login: Option<Role>,
    keys: BTreeMap<u32, Key>,
    last_handle: u32,
    /// The key of a message being signed in parts.
    signing: Option<u32>,
    transfer: Transfer,
    passphrase: Option<Vec<u8>>,
    /// The last backup read out. It is the host's file, so it outlives
    /// whatever happens to the token.
    exported: Option<Backup>,
    /// The key and plaintext of the last encryption.
    sealed: Option<(u32, Vec<u8>)>,
}

/// What an answer must be.
#[derive(Debug, PartialEq)]
enum Expect {
    Ok,
    Error(ErrorCode),
    /// Some data, not predicted.
    Data,
    /// This data.
    Plain(Vec<u8>),
    Object(u32, Key),
    Handles(Vec<u32>),
    Status(StatusInfo),
    Hello,
    Random(usize),
}

fn pin_length(pin: &[u8]) -> Result<(), ErrorCode> {
    if (MIN_PIN_LEN..=MAX_PIN_LEN).contains(&pin.len()) {
        Ok(())
    } else {
        Err(ErrorCode::PinLength)
    }
}

fn passphrase_length(passphrase: &[u8]) -> Result<(), ErrorCode> {
    if (MIN_PASSPHRASE_LEN..=MAX_PASSPHRASE_LEN).contains(&passphrase.len()) {
        Ok(())
    } else {
        Err(ErrorCode::PinLength)
    }
}

impl Model {
    fn new() -> Self {
        Self {
            label: String::new(),
            so: None,
            user: None,
            login: None,
            keys: BTreeMap::new(),
            last_handle: 0,
            signing: None,
            transfer: Transfer::None,
            passphrase: None,
            exported: None,
            sealed: None,
        }
    }

    fn end_login(&mut self) {
        self.login = None;
        self.signing = None;
        self.transfer = Transfer::None;
    }

    fn pin_mut(&mut self, role: Role) -> &mut Option<Pin> {
        match role {
            Role::User => &mut self.user,
            Role::SecurityOfficer => &mut self.so,
        }
    }

    fn tries_left(&self, role: Role) -> u8 {
        let pin = match role {
            Role::User => &self.user,
            Role::SecurityOfficer => &self.so,
        };
        pin.as_ref().map_or(0, |pin| {
            u32::from(max_tries(role)).saturating_sub(pin.used) as u8
        })
    }

    fn status(&self) -> StatusInfo {
        StatusInfo {
            initialized: self.so.is_some(),
            label: self.label.clone(),
            user_pin_set: self.user.is_some(),
            login: self.login,
            user_tries_left: self.tries_left(Role::User),
            so_tries_left: self.tries_left(Role::SecurityOfficer),
            objects: if self.login == Some(Role::User) {
                self.keys.len() as u16
            } else {
                0
            },
        }
    }

    /// Checks a PIN as the token does: locked first, then the length, which
    /// costs no attempt, then the attempt is counted and forgiven if the PIN
    /// is right.
    fn verify(&mut self, role: Role, pin: &[u8]) -> Result<(), ErrorCode> {
        let unset = match role {
            Role::User => ErrorCode::UserPinNotSet,
            Role::SecurityOfficer => ErrorCode::TokenNotInitialized,
        };
        let max = u32::from(max_tries(role));
        let record = self.pin_mut(role).as_mut().ok_or(unset)?;
        if record.used >= max {
            return Err(ErrorCode::PinLocked);
        }
        pin_length(pin)?;
        record.used += 1;
        if record.pin != pin {
            return Err(ErrorCode::PinIncorrect);
        }
        record.used = 0;
        Ok(())
    }

    fn require_user(&self) -> Result<(), ErrorCode> {
        if self.login == Some(Role::User) {
            Ok(())
        } else {
            Err(ErrorCode::NotLoggedIn)
        }
    }

    fn require_officer(&self) -> Result<(), ErrorCode> {
        if self.login == Some(Role::SecurityOfficer) {
            Ok(())
        } else {
            Err(ErrorCode::NotLoggedIn)
        }
    }

    /// A key for one operation: the user, the key, its kind, its usage.
    fn key(
        &self,
        handle: u32,
        family: KeyFamily,
        allowed: fn(&Usage) -> bool,
    ) -> Result<(), ErrorCode> {
        self.require_user()?;
        let key = self.keys.get(&handle).ok_or(ErrorCode::ObjectNotFound)?;
        if key.kind.family() != family {
            return Err(ErrorCode::KeyTypeMismatch);
        }
        if !allowed(&key.usage) {
            return Err(ErrorCode::KeyNotPermitted);
        }
        Ok(())
    }

    fn step(&mut self, request: &Request) -> Expect {
        match self.answer(request) {
            Ok(expect) => expect,
            Err(code) => Expect::Error(code),
        }
    }

    fn answer(&mut self, request: &Request) -> Result<Expect, ErrorCode> {
        match request {
            Request::Hello => Ok(Expect::Hello),
            Request::Status => Ok(Expect::Status(self.status())),
            Request::Collateral => Err(ErrorCode::Unsupported),
            Request::GetRandom { len } => {
                if *len > MAX_RANDOM {
                    return Err(ErrorCode::InvalidArgument);
                }
                Ok(Expect::Random(usize::from(*len)))
            }
            Request::Reset => {
                self.end_login();
                Ok(Expect::Ok)
            }
            Request::InitToken { so_pin, label } => {
                if label.len() > MAX_LABEL_LEN {
                    return Err(ErrorCode::InvalidArgument);
                }
                if self.so.is_some() {
                    self.verify(Role::SecurityOfficer, so_pin)?;
                } else {
                    pin_length(so_pin)?;
                }
                self.end_login();
                self.keys.clear();
                self.last_handle = 0;
                self.so = Some(Pin {
                    pin: so_pin.clone(),
                    used: 0,
                });
                self.user = None;
                self.passphrase = None;
                self.label = label.clone();
                self.sealed = None;
                Ok(Expect::Ok)
            }
            Request::InitPin { pin } => {
                self.require_officer()?;
                pin_length(pin)?;
                self.user = Some(Pin {
                    pin: pin.clone(),
                    used: 0,
                });
                Ok(Expect::Ok)
            }
            Request::SetPin { old, new } => {
                let role = self.login.unwrap_or(Role::User);
                pin_length(new)?;
                self.verify(role, old)?;
                *self.pin_mut(role) = Some(Pin {
                    pin: new.clone(),
                    used: 0,
                });
                Ok(Expect::Ok)
            }
            Request::Login { role, pin } => {
                match self.login {
                    Some(current) if current == *role => return Err(ErrorCode::AlreadyLoggedIn),
                    Some(_) => return Err(ErrorCode::AnotherRoleLoggedIn),
                    None => {}
                }
                self.verify(*role, pin)?;
                self.login = Some(*role);
                Ok(Expect::Ok)
            }
            Request::Logout => {
                let was = self.login;
                self.end_login();
                was.map(|_| Expect::Ok).ok_or(ErrorCode::NotLoggedIn)
            }
            Request::GenerateKey {
                kind,
                label,
                key_id,
                usage,
            } => {
                self.require_user()?;
                if label.len() > MAX_OBJECT_LABEL_LEN || key_id.len() > MAX_KEY_ID_LEN {
                    return Err(ErrorCode::InvalidArgument);
                }
                if !usage_fits(*kind, usage) {
                    return Err(ErrorCode::InvalidArgument);
                }
                self.last_handle += 1;
                let key = Key {
                    kind: *kind,
                    label: label.clone(),
                    key_id: key_id.clone(),
                    usage: *usage,
                };
                self.keys.insert(self.last_handle, key.clone());
                Ok(Expect::Object(self.last_handle, key))
            }
            Request::ListObjects => {
                self.require_user()?;
                Ok(Expect::Handles(self.keys.keys().copied().collect()))
            }
            Request::GetObject { handle } => {
                self.require_user()?;
                let key = self.keys.get(handle).ok_or(ErrorCode::ObjectNotFound)?;
                Ok(Expect::Object(*handle, key.clone()))
            }
            Request::DestroyObject { handle } => {
                self.require_user()?;
                self.keys.remove(handle).ok_or(ErrorCode::ObjectNotFound)?;
                if self.sealed.as_ref().is_some_and(|(h, _)| h == handle) {
                    self.sealed = None;
                }
                Ok(Expect::Ok)
            }
            Request::AesGcmEncrypt {
                handle,
                nonce,
                plaintext,
                ..
            } => {
                self.key(*handle, KeyFamily::Aes, |usage| usage.encrypt)?;
                if nonce.len() != 12 {
                    return Err(ErrorCode::InvalidArgument);
                }
                self.sealed = Some((*handle, plaintext.clone()));
                Ok(Expect::Data)
            }
            Request::AesGcmDecrypt {
                handle, ciphertext, ..
            } => {
                self.key(*handle, KeyFamily::Aes, |usage| usage.decrypt)?;
                if ciphertext.len() < 16 {
                    return Err(ErrorCode::InvalidArgument);
                }
                // Random bytes never carry a valid tag.
                Err(ErrorCode::DecryptFailed)
            }
            Request::EcdsaSign { handle, digest } => {
                self.key(*handle, KeyFamily::Ec, |usage| usage.sign)?;
                if !(20..=64).contains(&digest.len()) {
                    return Err(ErrorCode::InvalidArgument);
                }
                Ok(Expect::Data)
            }
            Request::Ed25519Sign { handle, .. } => {
                self.key(*handle, KeyFamily::Ed25519, |usage| usage.sign)?;
                Ok(Expect::Data)
            }
            Request::MlDsaSign {
                handle, context, ..
            } => {
                self.key(*handle, KeyFamily::MlDsa, |usage| usage.sign)?;
                if context.len() > MAX_ML_DSA_CONTEXT_LEN {
                    return Err(ErrorCode::InvalidArgument);
                }
                Ok(Expect::Data)
            }
            Request::MlDsaSignMu { handle, mu } => {
                self.key(*handle, KeyFamily::MlDsa, |usage| usage.sign)?;
                if mu.len() != ML_DSA_MU_LEN {
                    return Err(ErrorCode::InvalidArgument);
                }
                Ok(Expect::Data)
            }
            Request::MlDsaSignInit { handle, context } => {
                // Whatever was in progress is dropped, even if this fails.
                self.signing = None;
                self.key(*handle, KeyFamily::MlDsa, |usage| usage.sign)?;
                if context.len() > MAX_ML_DSA_CONTEXT_LEN {
                    return Err(ErrorCode::InvalidArgument);
                }
                self.signing = Some(*handle);
                Ok(Expect::Ok)
            }
            Request::MlDsaSignUpdate { .. } => {
                self.require_user()?;
                self.signing.ok_or(ErrorCode::NoOperation)?;
                Ok(Expect::Ok)
            }
            Request::MlDsaSignFinal => {
                self.require_user()?;
                let handle = self.signing.take().ok_or(ErrorCode::NoOperation)?;
                // The key is looked up again: it may have gone since.
                self.key(handle, KeyFamily::MlDsa, |usage| usage.sign)?;
                Ok(Expect::Data)
            }
            Request::SetBackupPassphrase { old, new } => {
                self.require_officer()?;
                passphrase_length(new)?;
                if self
                    .passphrase
                    .as_ref()
                    .is_some_and(|current| current != old)
                {
                    return Err(ErrorCode::PassphraseIncorrect);
                }
                self.passphrase = Some(new.clone());
                Ok(Expect::Ok)
            }
            Request::BackupRead { offset } => {
                self.require_officer()?;
                assert_ne!(*offset, 0, "reads from offset 0 go through Step::Export");
                match self.transfer {
                    // Every backup here is far shorter than the offsets sent.
                    Transfer::Export => Err(ErrorCode::InvalidArgument),
                    _ => Err(ErrorCode::NoOperation),
                }
            }
            Request::RestoreWrite { offset, .. } => {
                self.require_officer()?;
                assert_ne!(*offset, 0, "writes from offset 0 go through Step::Import");
                // An import is only ever open within Step::Import.
                Err(ErrorCode::NoOperation)
            }
            Request::RestoreFinish { passphrase } => {
                self.require_officer()?;
                let was = core::mem::replace(&mut self.transfer, Transfer::None);
                if was != Transfer::Import {
                    return Err(ErrorCode::NoOperation);
                }
                self.restore(passphrase)
            }
            other => panic!("the model does not send {other:?}"),
        }
    }

    /// The rest of `RestoreFinish`, once an import is open.
    fn restore(&mut self, passphrase: &[u8]) -> Result<Expect, ErrorCode> {
        if self.last_handle != 0 {
            return Err(ErrorCode::TokenNotEmpty);
        }
        passphrase_length(passphrase)?;
        let backup = self.exported.clone().expect("an import needs an export");
        if backup.passphrase != passphrase {
            return Err(ErrorCode::PassphraseIncorrect);
        }
        for (handle, key) in &backup.keys {
            match self.keys.get(handle) {
                Some(there) if there == key => {}
                Some(_) => return Err(ErrorCode::TokenNotEmpty),
                None => {
                    self.keys.insert(*handle, key.clone());
                }
            }
        }
        let highest = self.keys.keys().max().copied().unwrap_or(0);
        self.last_handle = backup.last_handle.max(highest);
        if self.passphrase.is_none() {
            self.passphrase = Some(passphrase.to_vec());
        }
        Ok(Expect::Ok)
    }

    /// `BackupRead` at offset 0.
    fn export(&mut self) -> Expect {
        if let Err(code) = self.require_officer() {
            return Expect::Error(code);
        }
        self.transfer = Transfer::None;
        let Some(passphrase) = self.passphrase.clone() else {
            return Expect::Error(ErrorCode::NoBackupPassphrase);
        };
        self.transfer = Transfer::Export;
        self.exported = Some(Backup {
            keys: self.keys.clone(),
            last_handle: self.last_handle,
            passphrase,
        });
        Expect::Data
    }

    /// `RestoreWrite` at offset 0.
    fn import(&mut self) -> Expect {
        if let Err(code) = self.require_officer() {
            return Expect::Error(code);
        }
        self.transfer = Transfer::Import;
        Expect::Ok
    }

    fn wear_user(&mut self) {
        if let Some(user) = &mut self.user {
            user.used = u32::from(max_tries(Role::User));
        }
    }
}

fn agrees(expect: &Expect, got: &Response) -> bool {
    match (expect, got) {
        (Expect::Ok, Response::Ok) => true,
        (Expect::Error(want), Response::Error(code)) => want == code,
        (Expect::Data, Response::Data(data)) => !data.is_empty(),
        (Expect::Plain(want), Response::Data(data)) => want == data,
        (Expect::Object(handle, key), Response::Object(info)) => {
            info.handle == *handle
                && info.kind == key.kind
                && info.label == key.label
                && info.key_id == key.key_id
                && info.usage == key.usage
        }
        (Expect::Handles(want), Response::ObjectHandles(handles)) => {
            let mut handles = handles.clone();
            handles.sort_unstable();
            *want == handles
        }
        (Expect::Status(want), Response::Status(info)) => want == info,
        (Expect::Hello, Response::Hello(_)) => true,
        (Expect::Random(len), Response::Random(bytes)) => bytes.len() == *len,
        _ => false,
    }
}

/// A response for a failure message, without the bytes of a signature.
fn brief(response: &Response) -> String {
    match response {
        Response::Data(data) => alloc::format!("Data({} bytes)", data.len()),
        other => alloc::format!("{other:?}"),
    }
}

/// A token, the model of it, and what the host keeps between requests.
struct Sut {
    hsm: Hsm<TestPlatform, MemoryKeyStore>,
    model: Model,
    /// The last backup read out.
    blob: Option<Vec<u8>>,
    /// A request that decrypts the last thing encrypted.
    sealed: Option<Request>,
}

impl Sut {
    fn new(start: Start) -> Self {
        let mut sut = Self {
            hsm: Hsm::new(platform(), MemoryKeyStore::new()),
            model: Model::new(),
            blob: None,
            sealed: None,
        };
        for request in setup(start) {
            sut.run(&Step::Send(request));
        }
        sut
    }

    fn send(&mut self, expect: Expect, request: Request) -> Response {
        let shown = alloc::format!("{request:?}");
        let got = self.hsm.handle(request);
        assert!(
            agrees(&expect, &got),
            "{shown}\n  model: {expect:?}\n  token: {}",
            brief(&got)
        );
        got
    }

    fn run(&mut self, step: &Step) {
        if let Step::Several(steps) = step {
            for step in steps {
                self.run(step);
            }
            return;
        }
        match step {
            Step::Send(request) => {
                let expect = self.model.step(request);
                let got = self.send(expect, request.clone());
                if let (
                    Request::AesGcmEncrypt {
                        handle, nonce, aad, ..
                    },
                    Response::Data(ciphertext),
                ) = (request, got)
                {
                    self.sealed = Some(Request::AesGcmDecrypt {
                        handle: *handle,
                        nonce: nonce.clone(),
                        aad: aad.clone(),
                        ciphertext,
                    });
                }
            }
            Step::Restart => {
                self.model.end_login();
                let old =
                    core::mem::replace(&mut self.hsm, Hsm::new(platform(), MemoryKeyStore::new()));
                self.hsm = Hsm::new(platform(), old.keystore);
            }
            Step::LinkClosed => {
                self.model.end_login();
                self.hsm.link_closed();
            }
            Step::WearUser => {
                self.model.wear_user();
                let keystore = &mut self.hsm.keystore;
                let bank = tries::bank(Role::User);
                let newest = bank
                    .clone()
                    .rev()
                    .find(|&index| keystore.counter(index).unwrap() > 0)
                    .unwrap_or(bank.start);
                let value = keystore.counter(newest).unwrap();
                let to = tries::ROTATE_AT.max(value + u32::from(max_tries(Role::User)));
                while keystore.counter(newest).unwrap() < to {
                    keystore.increment_counter(newest).unwrap();
                }
            }
            Step::Export => {
                let expect = self.model.export();
                let mut blob = match self.send(expect, Request::BackupRead { offset: 0 }) {
                    Response::Data(chunk) => chunk,
                    _ => return,
                };
                while blob.len() % BACKUP_CHUNK_LEN == 0 {
                    let offset = blob.len() as u32;
                    match self.hsm.handle(Request::BackupRead { offset }) {
                        Response::Data(chunk) if !chunk.is_empty() => blob.extend(chunk),
                        _ => break,
                    }
                }
                self.blob = Some(blob);
            }
            Step::Import(choice) => {
                if self.model.exported.is_none() {
                    return;
                }
                let blob = self
                    .blob
                    .clone()
                    .expect("the model and the host both have the backup");
                assert!(blob.len() <= BACKUP_CHUNK_LEN);
                let expect = self.model.import();
                self.send(
                    expect,
                    Request::RestoreWrite {
                        offset: 0,
                        data: blob,
                    },
                );
                let request = Request::RestoreFinish {
                    passphrase: restore_passphrase(*choice),
                };
                let expect = self.model.step(&request);
                self.send(expect, request);
            }
            Step::DecryptLast => {
                let Some((handle, plaintext)) = self.model.sealed.clone() else {
                    return;
                };
                let request = self.sealed.clone().expect("the host kept the ciphertext");
                let expect = match self
                    .model
                    .key(handle, KeyFamily::Aes, |usage| usage.decrypt)
                {
                    Ok(()) => Expect::Plain(plaintext),
                    Err(code) => Expect::Error(code),
                };
                self.send(expect, request);
            }
            Step::Several(_) => unreachable!(),
        }
        // Whatever the step, the token's status is the model's.
        let expect = Expect::Status(self.model.status());
        self.send(expect, Request::Status);
    }
}

/// The requests that bring a blank token to `start`.
fn setup(start: Start) -> Vec<Request> {
    let mut setup = Vec::new();
    if matches!(start, Start::Blank) {
        return setup;
    }
    setup.extend([
        Request::InitToken {
            so_pin: PINS[0].to_vec(),
            label: "model".into(),
        },
        Request::Login {
            role: Role::SecurityOfficer,
            pin: PINS[0].to_vec(),
        },
        Request::InitPin {
            pin: PINS[1].to_vec(),
        },
    ]);
    if matches!(start, Start::WithKeys) {
        setup.push(Request::SetBackupPassphrase {
            old: Vec::new(),
            new: PASSPHRASES[0].to_vec(),
        });
        setup.push(Request::Logout);
        setup.push(Request::Login {
            role: Role::User,
            pin: PINS[1].to_vec(),
        });
        for (kind, usage) in [
            (KeyKind::EcP384, SIGN),
            (KeyKind::Ed25519, SIGN),
            (KeyKind::MlDsa44, SIGN),
            (KeyKind::Aes256, SEAL),
        ] {
            setup.push(Request::GenerateKey {
                kind,
                label: "start".into(),
                key_id: vec![1],
                usage,
            });
        }
    }
    setup.push(Request::Logout);
    setup
}

fn restore_passphrase(choice: usize) -> Vec<u8> {
    PASSPHRASES
        .get(choice)
        .copied()
        .unwrap_or(SHORT_PASSPHRASE)
        .to_vec()
}

impl Model {
    /// What a step does to the model, without a token: the reference state
    /// that the next steps are drawn from.
    fn advance(&mut self, step: &Step) {
        match step {
            Step::Send(request) => {
                self.step(request);
            }
            Step::Restart | Step::LinkClosed => self.end_login(),
            Step::WearUser => self.wear_user(),
            Step::Export => {
                self.export();
            }
            Step::Import(choice) => {
                if self.exported.is_some() {
                    self.import();
                    self.step(&Request::RestoreFinish {
                        passphrase: restore_passphrase(*choice),
                    });
                }
            }
            Step::DecryptLast => {}
            Step::Several(steps) => {
                for step in steps {
                    self.advance(step);
                }
            }
        }
    }
}

/// A PIN, mostly the one `current` holds.
fn pin(current: Option<&Pin>) -> BoxedStrategy<Vec<u8>> {
    let any = prop_oneof![
        8 => select(&PINS[..]).prop_map(<[u8]>::to_vec),
        1 => Just(SHORT_PIN.to_vec()),
        1 => Just(WRONG_PIN.to_vec()),
    ];
    match current {
        Some(current) => prop_oneof![3 => Just(current.pin.clone()), 2 => any].boxed(),
        None => any.boxed(),
    }
}

fn passphrase(current: Option<&Vec<u8>>) -> BoxedStrategy<Vec<u8>> {
    let any = prop_oneof![
        4 => select(&PASSPHRASES[..]).prop_map(<[u8]>::to_vec),
        1 => Just(SHORT_PASSPHRASE.to_vec()),
    ];
    match current {
        Some(current) => prop_oneof![2 => Just(current.clone()), 1 => any].boxed(),
        None => any.boxed(),
    }
}

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..max)
}

fn sized(lens: &'static [usize]) -> impl Strategy<Value = Vec<u8>> {
    select(lens).prop_map(|len| vec![7u8; len])
}

/// Requests about the token and its PINs.
fn token_request(model: &Model) -> BoxedStrategy<Request> {
    let so = pin(model.so.as_ref());
    let user = pin(model.user.as_ref());
    let any = pin(None);
    // Whoever is logged in changes their own PIN.
    let own = match model.login {
        Some(Role::SecurityOfficer) => so.clone(),
        _ => user.clone(),
    };
    prop_oneof![
        1 => (so.clone(), select(&["model", "a label far longer than thirty-two bytes"][..]))
            .prop_map(|(so_pin, label)| Request::InitToken { so_pin, label: label.into() }),
        2 => any.clone().prop_map(|pin| Request::InitPin { pin }),
        2 => (own, any).prop_map(|(old, new)| Request::SetPin { old, new }),
        5 => user.prop_map(|pin| Request::Login { role: Role::User, pin }),
        3 => so.prop_map(|pin| Request::Login { role: Role::SecurityOfficer, pin }),
        3 => Just(Request::Logout),
        1 => Just(Request::Reset),
        1 => Just(Request::Hello),
        1 => Just(Request::Collateral),
        1 => select(&[0u16, 16, MAX_RANDOM + 1][..]).prop_map(|len| Request::GetRandom { len }),
    ]
    .boxed()
}

/// Handles to send: for each family of key, mostly the keys of it.
struct Handles {
    any: BoxedStrategy<u32>,
    ec: BoxedStrategy<u32>,
    ed25519: BoxedStrategy<u32>,
    aes: BoxedStrategy<u32>,
    ml_dsa: BoxedStrategy<u32>,
}

impl Handles {
    fn of(model: &Model) -> Self {
        let mut all: Vec<u32> = model.keys.keys().copied().collect();
        all.extend([0, model.last_handle + 1]);
        let any = select(all).boxed();
        let family = |family: KeyFamily| {
            let of: Vec<u32> = model
                .keys
                .iter()
                .filter(|(_, key)| key.kind.family() == family)
                .map(|(handle, _)| *handle)
                .collect();
            if of.is_empty() {
                any.clone()
            } else {
                prop_oneof![3 => select(of), 1 => any.clone()].boxed()
            }
        };
        Self {
            ec: family(KeyFamily::Ec),
            ed25519: family(KeyFamily::Ed25519),
            aes: family(KeyFamily::Aes),
            ml_dsa: family(KeyFamily::MlDsa),
            any,
        }
    }
}

/// Requests about keys.
fn key_request(handles: &Handles) -> BoxedStrategy<Request> {
    let handle = handles.any.clone();
    let usage = select(&[SIGN, SEAL, DECRYPT_ONLY, NONE][..]);
    let label = select(
        &[
            "key",
            "a label longer than sixty-four bytes, which no key may have at all",
        ][..],
    );
    let key_id = sized(&[1, 1, 1, MAX_KEY_ID_LEN + 1]);
    prop_oneof![
        4 => (select(&KINDS[..]), label, key_id, usage).prop_map(|(kind, label, key_id, usage)| {
            Request::GenerateKey { kind, label: label.into(), key_id, usage }
        }),
        2 => Just(Request::ListObjects),
        1 => handle.clone().prop_map(|handle| Request::GetObject { handle }),
        1 => handle.clone().prop_map(|handle| Request::DestroyObject { handle }),
        2 => (handles.ec.clone(), sized(&[19, 32, 48, 48])).prop_map(|(handle, digest)| Request::EcdsaSign { handle, digest }),
        2 => (handles.ed25519.clone(), bytes(40)).prop_map(|(handle, message)| Request::Ed25519Sign { handle, message }),
        3 => (handles.aes.clone(), sized(&[12, 12, 12, 11]), bytes(8), bytes(40)).prop_map(|(handle, nonce, aad, plaintext)| {
            Request::AesGcmEncrypt { handle, nonce, aad, plaintext }
        }),
        1 => (handles.aes.clone(), sized(&[8, 24])).prop_map(|(handle, ciphertext)| Request::AesGcmDecrypt {
            handle,
            nonce: vec![0; 12],
            aad: Vec::new(),
            ciphertext,
        }),
    ]
    .boxed()
}

/// Requests for ML-DSA and backups.
fn other_request(model: &Model, handles: &Handles) -> BoxedStrategy<Request> {
    let handle = handles.ml_dsa.clone();
    let context = || sized(&[0, 0, 3, MAX_ML_DSA_CONTEXT_LEN + 1]);
    let current = passphrase(model.passphrase.as_ref());
    prop_oneof![
        2 => (handle.clone(), context(), bytes(40)).prop_map(|(handle, context, message)| {
            Request::MlDsaSign { handle, context, message }
        }),
        1 => (handle.clone(), sized(&[ML_DSA_MU_LEN, ML_DSA_MU_LEN, ML_DSA_MU_LEN - 1])).prop_map(|(handle, mu)| Request::MlDsaSignMu { handle, mu }),
        2 => (handle, context()).prop_map(|(handle, context)| Request::MlDsaSignInit { handle, context }),
        2 => bytes(40).prop_map(|data| Request::MlDsaSignUpdate { data }),
        2 => Just(Request::MlDsaSignFinal),
        2 => (current.clone(), passphrase(None)).prop_map(|(old, new)| Request::SetBackupPassphrase { old, new }),
        1 => Just(Request::BackupRead { offset: 999_999 }),
        1 => bytes(8).prop_map(|data| Request::RestoreWrite { offset: 5, data }),
        1 => current.prop_map(|passphrase| Request::RestoreFinish { passphrase }),
    ]
    .boxed()
}

/// The next step, drawn mostly from what the model holds: its keys, its
/// PINs, its passphrase.
fn step(model: &Model) -> BoxedStrategy<Step> {
    let handles = Handles::of(model);
    let choice = match &model.exported {
        Some(backup) => PASSPHRASES
            .iter()
            .position(|p| *p == &backup.passphrase[..])
            .unwrap_or(2),
        None => 2,
    };
    // Sign in parts: start, a few parts, finish.
    let in_parts = (
        handles.ml_dsa.clone(),
        proptest::collection::vec(bytes(40), 0..3),
    )
        .prop_map(|(handle, parts)| {
            let mut steps = vec![Step::Send(Request::MlDsaSignInit {
                handle,
                context: Vec::new(),
            })];
            steps.extend(
                parts
                    .into_iter()
                    .map(|data| Step::Send(Request::MlDsaSignUpdate { data })),
            );
            steps.push(Step::Send(Request::MlDsaSignFinal));
            Step::Several(steps)
        });
    // Start over and bring the last backup back.
    let so_pin = model
        .so
        .as_ref()
        .map_or(PINS[0].to_vec(), |so| so.pin.clone());
    let start_over = Step::Several(vec![
        Step::Send(Request::InitToken {
            so_pin: so_pin.clone(),
            label: "restored".into(),
        }),
        Step::Send(Request::Login {
            role: Role::SecurityOfficer,
            pin: so_pin,
        }),
        Step::Import(choice),
    ]);
    // What is drawn most depends on who is logged in.
    let (token, keys, other, backup) = match model.login {
        None => (12, 2, 2, 1),
        Some(Role::User) => (4, 10, 6, 1),
        Some(Role::SecurityOfficer) => (6, 1, 5, 4),
    };
    prop_oneof![
        token => token_request(model).prop_map(Step::Send),
        keys => key_request(&handles).prop_map(Step::Send),
        other => other_request(model, &handles).prop_map(Step::Send),
        1 => Just(Step::Restart),
        2 => Just(Step::LinkClosed),
        1 => Just(Step::WearUser),
        backup => Just(Step::Export),
        backup => prop_oneof![3 => Just(choice), 1 => 0usize..3].prop_map(Step::Import),
        1 => Just(start_over),
        keys => Just(Step::DecryptLast),
        keys => in_parts,
    ]
    .boxed()
}

struct Steps;

impl ReferenceStateMachine for Steps {
    type State = (Start, Model);
    type Transition = Step;

    fn init_state() -> BoxedStrategy<(Start, Model)> {
        prop_oneof![
            Just(Start::Blank),
            Just(Start::Ready),
            Just(Start::WithKeys)
        ]
        .prop_map(|start| {
            let mut model = Model::new();
            for request in setup(start) {
                model.step(&request);
            }
            (start, model)
        })
        .boxed()
    }

    fn transitions((_, model): &(Start, Model)) -> BoxedStrategy<Step> {
        step(model)
    }

    fn apply((start, mut model): (Start, Model), step: &Step) -> (Start, Model) {
        model.advance(step);
        (start, model)
    }
}

struct Token;

impl StateMachineTest for Token {
    type SystemUnderTest = Sut;
    type Reference = Steps;

    fn init_test((start, _): &(Start, Model)) -> Sut {
        Sut::new(*start)
    }

    fn apply(mut sut: Sut, _: &(Start, Model), step: Step) -> Sut {
        sut.run(&step);
        sut
    }
}

fn config() -> Config {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|cases| cases.parse().ok())
        .unwrap_or(64);
    Config {
        failure_persistence: None,
        ..Config::with_cases(cases)
    }
}

prop_state_machine! {
    #![proptest_config(config())]
    #[test]
    fn the_token_follows_the_model(sequential 1..48 => Token);
}
