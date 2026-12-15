//! Power cut at every write.
//!
//! Each scenario is a token in some state and a list of requests. The
//! requests are first run without a fault, to count the storage effects they
//! make: slot writes and counter increments. They are then run again from
//! the same start once for every effect and every way that effect can fail:
//! a slot write that does not land or lands half written, and a counter
//! increment that does not happen or happens as the power goes. Everything
//! after the cut fails, since nothing runs without power. The token is then
//! started again on whatever storage holds, and checked:
//!
//! - it loads, and the record it loads is the last one committed or the one
//!   being written;
//! - the wrong PINs answered plus the attempts left never come to more than
//!   were left before;
//! - one of the PINs that should open each role does;
//! - the keys are those from before or those from after, and a restore cut
//!   short can be finished;
//! - a key made next takes a handle no key holds;
//! - the backup passphrase is the one from before or the one from after;
//! - once the user PIN is replaced again, putting back any storage image seen
//!   during the run does not bring back an older PIN.
//!
//! Within the scenarios this covers every place the power can go, not a
//! sample of them.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use std::sync::OnceLock;

use baohsm_proto::message::{BACKUP_CHUNK_LEN, ErrorCode, KeyKind, Request, Response, Role, Usage};

use crate::platform::{KeyStore, MemoryKeyStore, PlatformError};
use crate::tests::{TestPlatform, platform};
use crate::{Hsm, store, tries};

const SO_PIN: &[u8] = b"so-secret";
const SO_NEW: &[u8] = b"so-secret-2";
const USER_PIN: &[u8] = b"123456";
const NEW_PIN: &[u8] = b"abcdef";
/// The user PIN set after recovery, before storage is rolled back.
const LAST_PIN: &[u8] = b"last-pin";
const WRONG: &[u8] = b"wrong-pin";
const PASSPHRASE: &[u8] = b"the first passphrase";
const PASSPHRASE_NEW: &[u8] = b"the second passphrase";

/// How the power fails at the chosen effect.
#[derive(Clone, Copy, Debug)]
enum Cut {
    /// The write or increment does not happen.
    Lost,
    /// A slot write lands half written; an increment happens.
    Torn,
}

/// A key store whose power fails at one chosen effect.
struct Faulty {
    inner: MemoryKeyStore,
    at: Option<(usize, Cut)>,
    /// Effects completed.
    effects: usize,
    written: Vec<usize>,
    lose_increment: bool,
    dead: bool,
    /// Every token record wrapped, sequence number first, in order.
    records: Vec<Vec<u8>>,
    /// Storage after each effect, for the rollback check.
    images: Vec<Vec<[u8; 32]>>,
}

impl Faulty {
    fn new(inner: MemoryKeyStore, at: Option<(usize, Cut)>) -> Self {
        Self {
            inner,
            at,
            effects: 0,
            written: Vec::new(),
            lose_increment: false,
            dead: false,
            records: Vec::new(),
            images: Vec::new(),
        }
    }

    fn alive(&self) -> Result<(), PlatformError> {
        if self.dead {
            Err(PlatformError)
        } else {
            Ok(())
        }
    }

    /// The cut, if it falls on this effect.
    fn cut_here(&mut self) -> Option<Cut> {
        match self.at {
            Some((n, cut)) if n == self.effects => {
                self.dead = true;
                Some(cut)
            }
            _ => None,
        }
    }

    fn snapshot(&mut self) {
        self.images.push(image(&mut self.inner));
    }
}

fn image(keystore: &mut MemoryKeyStore) -> Vec<[u8; 32]> {
    (0..keystore.slot_count())
        .map(|slot| keystore.read_slot(slot).unwrap())
        .collect()
}

impl KeyStore for Faulty {
    fn wrap(&mut self, domain: &str, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        self.alive()?;
        if domain == store::DOMAIN {
            self.records.push(plaintext.to_vec());
        }
        self.inner.wrap(domain, plaintext)
    }

    fn unwrap(&mut self, domain: &str, wrapped: &[u8]) -> Result<Vec<u8>, PlatformError> {
        self.alive()?;
        self.inner.unwrap(domain, wrapped)
    }

    fn read_slot(&mut self, index: usize) -> Result<[u8; 32], PlatformError> {
        self.alive()?;
        self.inner.read_slot(index)
    }

    fn write_slot(&mut self, index: usize, data: &[u8; 32]) -> Result<(), PlatformError> {
        self.alive()?;
        match self.cut_here() {
            Some(Cut::Lost) => return Err(PlatformError),
            Some(Cut::Torn) => {
                let mut torn = self.inner.read_slot(index)?;
                torn[..16].copy_from_slice(&data[..16]);
                self.inner.write_slot(index, &torn)?;
                self.snapshot();
                return Err(PlatformError);
            }
            None => {}
        }
        self.inner.write_slot(index, data)?;
        self.written.push(index);
        self.effects += 1;
        self.snapshot();
        Ok(())
    }

    fn slot_count(&self) -> usize {
        self.inner.slot_count()
    }

    fn counter(&mut self, index: usize) -> Result<u32, PlatformError> {
        self.alive()?;
        self.inner.counter(index)
    }

    fn increment_counter(&mut self, index: usize) -> Result<(), PlatformError> {
        self.alive()?;
        if self.lose_increment {
            return Ok(());
        }
        match self.cut_here() {
            Some(Cut::Lost) => return Err(PlatformError),
            Some(Cut::Torn) => {
                self.inner.increment_counter(index)?;
                return Err(PlatformError);
            }
            None => {}
        }
        self.inner.increment_counter(index)?;
        self.effects += 1;
        Ok(())
    }
}

type Token = Hsm<TestPlatform, MemoryKeyStore>;

fn login(hsm: &mut Hsm<TestPlatform, impl KeyStore>, role: Role, pin: &[u8]) -> Response {
    hsm.handle(Request::Login {
        role,
        pin: pin.to_vec(),
    })
}

fn ok(hsm: &mut Token, request: Request) {
    let shown = alloc::format!("{request:?}");
    assert_eq!(hsm.handle(request), Response::Ok, "{shown}");
}

fn signing() -> Usage {
    Usage {
        sign: true,
        verify: true,
        ..Usage::default()
    }
}

fn generate(kind: KeyKind, label: &str) -> Request {
    Request::GenerateKey {
        kind,
        label: label.into(),
        key_id: vec![0xAB],
        usage: signing(),
    }
}

/// Storage that has never been written.
fn blank() -> MemoryKeyStore {
    MemoryKeyStore::new()
}

/// A token with both PINs set and nobody logged in.
fn ready() -> MemoryKeyStore {
    let mut hsm = Hsm::new(platform(), MemoryKeyStore::new());
    ok(
        &mut hsm,
        Request::InitToken {
            so_pin: SO_PIN.to_vec(),
            label: "crash".into(),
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
    ok(&mut hsm, Request::Logout);
    hsm.keystore
}

/// As [`ready`], with two keys: handles 1 and 2.
fn with_keys() -> MemoryKeyStore {
    let mut hsm = Hsm::new(platform(), ready());
    ok(
        &mut hsm,
        Request::Login {
            role: Role::User,
            pin: USER_PIN.to_vec(),
        },
    );
    for (kind, label) in [(KeyKind::EcP384, "one"), (KeyKind::Ed25519, "two")] {
        assert!(matches!(
            hsm.handle(generate(kind, label)),
            Response::Object(_)
        ));
    }
    ok(&mut hsm, Request::Logout);
    hsm.keystore
}

/// As [`with_keys`], with a backup passphrase set.
fn with_passphrase() -> MemoryKeyStore {
    let mut hsm = Hsm::new(platform(), with_keys());
    officer(&mut hsm, |hsm| {
        ok(
            hsm,
            Request::SetBackupPassphrase {
                old: Vec::new(),
                new: PASSPHRASE.to_vec(),
            },
        )
    });
    hsm.keystore
}

fn officer(hsm: &mut Token, then: impl FnOnce(&mut Token)) {
    ok(
        hsm,
        Request::Login {
            role: Role::SecurityOfficer,
            pin: SO_PIN.to_vec(),
        },
    );
    then(hsm);
    ok(hsm, Request::Logout);
}

/// As [`with_passphrase`], with an RSA-4096 and an RSA-3072 key as handles
/// 3 and 4, each of several blocks. Made once: RSA keys are slow to make.
fn with_rsa() -> MemoryKeyStore {
    static MADE: OnceLock<MemoryKeyStore> = OnceLock::new();
    MADE.get_or_init(|| {
        let mut hsm = Hsm::new(platform(), with_passphrase());
        ok(
            &mut hsm,
            Request::Login {
                role: Role::User,
                pin: USER_PIN.to_vec(),
            },
        );
        for (kind, label) in [(KeyKind::Rsa4096, "big"), (KeyKind::Rsa3072, "less big")] {
            assert!(matches!(
                hsm.handle(generate(kind, label)),
                Response::Object(_)
            ));
        }
        ok(&mut hsm, Request::Logout);
        hsm.keystore
    })
    .clone()
}

/// A backup of [`with_rsa`], and that token initialised again with both
/// PINs set and no backup passphrase, ready for the backup to come back.
fn emptied() -> &'static (MemoryKeyStore, Vec<u8>) {
    static MADE: OnceLock<(MemoryKeyStore, Vec<u8>)> = OnceLock::new();
    MADE.get_or_init(|| {
        let mut hsm = Hsm::new(platform(), with_rsa());
        let mut blob = Vec::new();
        officer(&mut hsm, |hsm| {
            let Response::Data(chunk) = hsm.handle(Request::BackupRead { offset: 0 }) else {
                panic!("no backup");
            };
            assert!(chunk.len() < BACKUP_CHUNK_LEN);
            blob = chunk;
        });
        ok(
            &mut hsm,
            Request::InitToken {
                so_pin: SO_PIN.to_vec(),
                label: "emptied".into(),
            },
        );
        officer(&mut hsm, |hsm| {
            ok(
                hsm,
                Request::InitPin {
                    pin: USER_PIN.to_vec(),
                },
            )
        });
        (hsm.keystore, blob)
    })
}

/// As [`ready`], with the user's counter worn to the point where the next
/// PIN forgiven moves the user to the next counter of the bank.
fn worn() -> MemoryKeyStore {
    let mut keystore = ready();
    let counter = tries::bank(Role::User).start;
    while keystore.counter(counter).unwrap() < tries::ROTATE_AT - 1 {
        keystore.increment_counter(counter).unwrap();
    }
    // Setting the PIN again starts its record on the worn counter.
    let mut hsm = Hsm::new(platform(), keystore);
    officer(&mut hsm, |hsm| {
        ok(
            hsm,
            Request::InitPin {
                pin: USER_PIN.to_vec(),
            },
        )
    });
    assert!(hsm.keystore.counter(counter).unwrap() >= tries::ROTATE_AT);
    hsm.keystore
}

/// What may happen to the keys.
#[derive(Clone, Copy, PartialEq)]
enum Keys {
    /// They are those from before or those from after.
    BeforeOrAfter,
    /// Some of those from before may be gone. A wipe cut short leaves this.
    FewerOfBefore,
    /// Some of those from after may be missing, and sending the requests
    /// again brings them all. A restore cut short leaves this.
    SomeOfAfter,
}

struct Scenario {
    name: &'static str,
    start: fn() -> MemoryKeyStore,
    requests: fn() -> Vec<Request>,
    /// PINs one of which must open the role afterwards, unless the role has
    /// no PIN and is allowed not to. Empty: not checked.
    user_pins: &'static [&'static [u8]],
    so_pins: &'static [&'static [u8]],
    keys: Keys,
    /// Replace the user PIN after recovery and put back old storage.
    roll_back: bool,
    /// The backup passphrases that may be set afterwards, `None` for none.
    /// Empty: not checked.
    passphrases: &'static [Option<&'static [u8]>],
}

/// What a role's state was before the requests.
struct Before {
    record: Vec<u8>,
    user_tries: u8,
    so_tries: u8,
    user_set: bool,
    so_set: bool,
    keys: Option<BTreeSet<u32>>,
}

fn record(keystore: &mut impl KeyStore) -> Vec<u8> {
    match store::load(keystore).unwrap() {
        None => Vec::new(),
        Some(loaded) => {
            let mut bytes = loaded.sequence.to_le_bytes().to_vec();
            bytes.extend_from_slice(&loaded.data);
            bytes
        }
    }
}

fn status(hsm: &mut Hsm<TestPlatform, impl KeyStore>) -> baohsm_proto::message::StatusInfo {
    match hsm.handle(Request::Status) {
        Response::Status(info) => info,
        other => panic!("expected status, got {other:?}"),
    }
}

/// Logs in with the first of `pins` that works, and says which.
fn open(
    hsm: &mut Hsm<TestPlatform, impl KeyStore>,
    role: Role,
    pins: &[&'static [u8]],
) -> Option<&'static [u8]> {
    pins.iter()
        .copied()
        .find(|pin| login(hsm, role, pin) == Response::Ok)
}

/// The keys, read as the user with one of `pins`.
fn keys(
    hsm: &mut Hsm<TestPlatform, impl KeyStore>,
    pins: &[&'static [u8]],
) -> Option<BTreeSet<u32>> {
    open(hsm, Role::User, pins)?;
    let Response::ObjectHandles(handles) = hsm.handle(Request::ListObjects) else {
        panic!("no object list");
    };
    for &handle in &handles {
        assert!(
            matches!(
                hsm.handle(Request::GetObject { handle }),
                Response::Object(_)
            ),
            "key {handle} is listed but cannot be read"
        );
    }
    assert_eq!(hsm.handle(Request::Logout), Response::Ok);
    Some(handles.into_iter().collect())
}

fn before(scenario: &Scenario) -> Before {
    let mut keystore = (scenario.start)();
    let record = record(&mut keystore);
    let mut hsm = Hsm::new(platform(), keystore);
    let info = status(&mut hsm);
    let keys = if info.user_pin_set {
        keys(&mut hsm, &[USER_PIN])
    } else {
        None
    };
    Before {
        record,
        user_tries: info.user_tries_left,
        so_tries: info.so_tries_left,
        user_set: info.user_pin_set,
        so_set: info.initialized,
        keys,
    }
}

/// Runs the requests on `keystore`, and returns the answers.
fn run(keystore: Faulty, requests: &[Request]) -> (Faulty, Vec<Response>) {
    let mut hsm = Hsm::new(platform(), keystore);
    let answers = requests.iter().map(|r| hsm.handle(r.clone())).collect();
    (hsm.keystore, answers)
}

#[test]
fn a_silently_lost_increment_refuses_login() {
    let mut hsm = Hsm::new(platform(), Faulty::new(ready(), None));
    hsm.keystore.lose_increment = true;
    assert_eq!(
        login(&mut hsm, Role::User, USER_PIN),
        Response::Error(ErrorCode::Device)
    );
    assert!(hsm.keystore.written.is_empty());
}

#[test]
fn login_writes_alternate_between_the_two_state_copies() {
    let mut hsm = Hsm::new(platform(), Faulty::new(ready(), None));
    let mut writes = [0usize; crate::store::SLOTS_USED];
    for _ in 0..8 {
        hsm.keystore.written.clear();
        assert_eq!(login(&mut hsm, Role::User, USER_PIN), Response::Ok);
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
        for &slot in &hsm.keystore.written {
            writes[slot] += 1;
        }
    }
    assert_eq!(writes.iter().max(), Some(&4));
    let (first, second) = writes.split_at(writes.len() / 2);
    assert_eq!(first, second);
}

/// Whether the requests may leave the role's PIN, or the record of its
/// attempts, other than they found it.
fn changes_pin(requests: &[Request], role: Role) -> bool {
    let mut logged_in = None;
    requests.iter().any(|request| match request {
        Request::InitToken { .. } => true,
        Request::InitPin { .. } => role == Role::User,
        Request::SetPin { .. } => logged_in.unwrap_or(Role::User) == role,
        Request::Login { role: who, .. } => {
            logged_in = Some(*who);
            false
        }
        _ => false,
    })
}

/// Whether every PIN offered for the role was a wrong one. A right PIN
/// whose answer was lost to the cut may still have been forgiven.
fn only_wrong_pins(requests: &[Request], role: Role) -> bool {
    requests.iter().all(|request| match request {
        Request::Login { role: who, pin } => *who != role || pin.as_slice() == WRONG,
        _ => true,
    })
}

fn wrong_answers(requests: &[Request], answers: &[Response], role: Role) -> (usize, bool) {
    let mut wrong = 0;
    let mut opened = false;
    for (request, answer) in requests.iter().zip(answers) {
        if let Request::Login { role: who, .. } = request {
            if *who == role {
                match answer {
                    Response::Error(baohsm_proto::message::ErrorCode::PinIncorrect) => wrong += 1,
                    Response::Ok => opened = true,
                    _ => {}
                }
            }
        }
    }
    (wrong, opened)
}

fn check(
    scenario: &Scenario,
    before: &Before,
    after_keys: &Option<BTreeSet<u32>>,
    at: (usize, Cut),
) {
    let requests = (scenario.requests)();
    let start = (scenario.start)();
    let (faulty, answers) = run(Faulty::new(start, Some(at)), &requests);
    let where_ = alloc::format!(
        "{}: power cut at effect {} ({:?})",
        scenario.name,
        at.0,
        at.1
    );
    let Faulty {
        inner: mut keystore,
        records,
        images,
        ..
    } = faulty;

    // Before anything else touches the recovered token, the officer
    // replaces the user PIN and old storage is put back.
    if scenario.roll_back {
        roll_back(
            scenario,
            Hsm::new(platform(), keystore.clone()),
            &images,
            &where_,
        );
    }

    // The record is the last committed or the one being written. A cut
    // during the very first write leaves storage that reads as damaged,
    // never as fresh, and the token has to be initialised again.
    let mut candidates: Vec<&Vec<u8>> = core::iter::once(&before.record).chain(&records).collect();
    let candidates = candidates.split_off(candidates.len().saturating_sub(2));
    match store::load(&mut keystore) {
        Err(store::StoreError::Corrupt) if before.record.is_empty() && records.len() <= 1 => {
            let mut hsm = Hsm::new(platform(), keystore);
            ok(
                &mut hsm,
                Request::InitToken {
                    so_pin: SO_PIN.to_vec(),
                    label: "again".into(),
                },
            );
            return;
        }
        _ => {
            let loaded = record(&mut keystore);
            assert!(
                candidates.contains(&&loaded),
                "{where_}: loaded a record that is neither the last committed nor the one being written"
            );
        }
    }

    let mut hsm = Hsm::new(platform(), keystore);
    assert!(
        hsm.state.is_ok(),
        "{where_}: storage reads as {:?}",
        hsm.state.as_ref().err()
    );
    let info = status(&mut hsm);

    // No free guesses.
    for (role, tries_before, tries_after) in [
        (Role::User, before.user_tries, info.user_tries_left),
        (Role::SecurityOfficer, before.so_tries, info.so_tries_left),
    ] {
        let (wrong, opened) = wrong_answers(&requests, &answers, role);
        if !opened && !changes_pin(&requests, role) && only_wrong_pins(&requests, role) {
            assert!(
                wrong + usize::from(tries_after) <= usize::from(tries_before),
                "{where_}: {role:?} had {tries_before} tries, was told {wrong} PINs were wrong, and has {tries_after} left"
            );
        }
    }

    // A PIN that should open each role does.
    for (role, pins, set_now, set_before) in [
        (
            Role::SecurityOfficer,
            scenario.so_pins,
            info.initialized,
            before.so_set,
        ),
        (
            Role::User,
            scenario.user_pins,
            info.user_pin_set,
            before.user_set,
        ),
    ] {
        if pins.is_empty() {
            continue;
        }
        if !set_now {
            let may_be_unset = !set_before
                || requests
                    .iter()
                    .any(|r| matches!(r, Request::InitToken { .. }));
            assert!(may_be_unset, "{where_}: {role:?} lost its PIN");
            continue;
        }
        assert!(
            open(&mut hsm, role, pins).is_some(),
            "{where_}: no PIN opens {role:?}"
        );
        assert_eq!(hsm.handle(Request::Logout), Response::Ok);
    }

    if !scenario.passphrases.is_empty() {
        let mut copy = Hsm::new(platform(), hsm.keystore.clone());
        let set = passphrase(&mut copy, scenario);
        assert!(
            scenario.passphrases.contains(&set),
            "{where_}: the backup passphrase is {:?}",
            set.map(String::from_utf8_lossy)
        );
    }

    // The keys.
    if info.user_pin_set && !scenario.user_pins.is_empty() {
        let mut now = keys(&mut hsm, scenario.user_pins).expect("the user PIN opened above");
        let old = before.keys.clone().unwrap_or_default();
        let new = after_keys.clone().unwrap_or_default();
        let fine = match scenario.keys {
            Keys::BeforeOrAfter => now == old || now == new,
            Keys::FewerOfBefore => now.is_subset(&old),
            Keys::SomeOfAfter => now.is_subset(&new),
        };
        assert!(
            fine,
            "{where_}: keys {now:?}, before {old:?}, after {new:?}"
        );
        if scenario.keys == Keys::SomeOfAfter && now != new {
            for request in &requests {
                hsm.handle(request.clone());
            }
            now = keys(&mut hsm, scenario.user_pins).expect("the user PIN opened above");
            assert_eq!(now, new, "{where_}: sending the requests again");
        }

        // A key made now takes a handle that none holds, nor any made
        // before: a handle is not given out twice.
        open(&mut hsm, Role::User, scenario.user_pins).expect("the user PIN opened above");
        let Response::Object(made) = hsm.handle(generate(KeyKind::Ed25519, "next")) else {
            panic!("{where_}: no key could be made");
        };
        // Given out: held now or before, or told to the host.
        let told = answers.iter().filter_map(|answer| match answer {
            Response::Object(info) => Some(info.handle),
            _ => None,
        });
        let given = now
            .iter()
            .chain(&old)
            .copied()
            .chain(told)
            .max()
            .unwrap_or(0);
        assert!(
            made.handle > given,
            "{where_}: a new key took handle {}, with keys {now:?} there and up to {given} given out",
            made.handle
        );
    }
}

/// The backup passphrase set, of those the scenario allows.
fn passphrase(hsm: &mut Token, scenario: &Scenario) -> Option<&'static [u8]> {
    assert!(open(hsm, Role::SecurityOfficer, scenario.so_pins).is_some());
    if hsm.handle(Request::BackupRead { offset: 0 })
        == Response::Error(ErrorCode::NoBackupPassphrase)
    {
        return None;
    }
    // With a passphrase set, it can only be replaced by giving it.
    for candidate in scenario.passphrases.iter().flatten() {
        let request = Request::SetBackupPassphrase {
            old: candidate.to_vec(),
            new: candidate.to_vec(),
        };
        if hsm.handle(request) == Response::Ok {
            return Some(candidate);
        }
    }
    Some(b"(another)")
}

/// Replaces the user PIN, then puts back each storage image seen, as
/// someone holding the chip could, and tries every older PIN.
fn roll_back(scenario: &Scenario, mut hsm: Token, images: &[Vec<[u8; 32]>], where_: &str) {
    assert!(
        open(&mut hsm, Role::SecurityOfficer, scenario.so_pins).is_some(),
        "{where_}: no officer PIN opens, so the user PIN cannot be replaced"
    );
    ok(
        &mut hsm,
        Request::InitPin {
            pin: LAST_PIN.to_vec(),
        },
    );
    ok(&mut hsm, Request::Logout);
    let now = hsm.keystore;

    let mut start = (scenario.start)();
    let first = image(&mut start);
    for (n, image) in core::iter::once(&first).chain(images).enumerate() {
        let mut keystore = now.clone();
        for (slot, data) in image.iter().enumerate() {
            keystore.write_slot(slot, data).unwrap();
        }
        let mut hsm = Hsm::new(platform(), keystore);
        for pin in scenario.user_pins {
            assert_ne!(
                login(&mut hsm, Role::User, pin),
                Response::Ok,
                "{where_}: storage image {n} put back brings back the user PIN {:?}",
                String::from_utf8_lossy(pin)
            );
        }
    }
}

fn exercise(scenario: &Scenario) {
    let before = before(scenario);
    let requests = (scenario.requests)();
    let (clean, _) = run(Faulty::new((scenario.start)(), None), &requests);
    let effects = clean.effects;
    assert!(effects > 0, "{}: makes no storage effects", scenario.name);
    let after_keys = {
        let mut hsm = Hsm::new(platform(), clean.inner);
        let pins: Vec<&'static [u8]> = scenario.user_pins.to_vec();
        if status(&mut hsm).user_pin_set && !pins.is_empty() {
            keys(&mut hsm, &pins)
        } else {
            None
        }
    };
    for n in 0..effects {
        for cut in [Cut::Lost, Cut::Torn] {
            check(scenario, &before, &after_keys, (n, cut));
        }
    }
}

macro_rules! scenarios {
    ($($name:ident: $scenario:expr;)*) => {
        $(
            #[test]
            fn $name() {
                exercise(&$scenario);
            }
        )*
    };
}

scenarios! {
    wrong_user_pins: Scenario {
        name: "wrong user PINs",
        start: ready,
        requests: || (0..6).map(|_| Request::Login { role: Role::User, pin: WRONG.to_vec() }).collect(),
        user_pins: &[],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: false,
        passphrases: &[],
    };
    wrong_officer_pins: Scenario {
        name: "wrong officer PINs",
        start: ready,
        requests: || (0..3).map(|_| Request::Login { role: Role::SecurityOfficer, pin: WRONG.to_vec() }).collect(),
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: false,
        passphrases: &[],
    };
    user_login: Scenario {
        name: "user login",
        start: with_keys,
        requests: || vec![
            Request::Login { role: Role::User, pin: WRONG.to_vec() },
            Request::Login { role: Role::User, pin: USER_PIN.to_vec() },
            Request::Logout,
        ],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: false,
        passphrases: &[],
    };
    user_changes_pin: Scenario {
        name: "user changes PIN",
        start: with_keys,
        requests: || vec![Request::SetPin { old: USER_PIN.to_vec(), new: NEW_PIN.to_vec() }],
        user_pins: &[USER_PIN, NEW_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: true,
        passphrases: &[],
    };
    officer_sets_user_pin: Scenario {
        name: "officer sets user PIN",
        start: with_keys,
        requests: || vec![
            Request::Login { role: Role::SecurityOfficer, pin: SO_PIN.to_vec() },
            Request::InitPin { pin: NEW_PIN.to_vec() },
            Request::Logout,
        ],
        user_pins: &[USER_PIN, NEW_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: true,
        passphrases: &[],
    };
    officer_changes_pin: Scenario {
        name: "officer changes PIN",
        start: ready,
        requests: || vec![
            Request::Login { role: Role::SecurityOfficer, pin: SO_PIN.to_vec() },
            Request::SetPin { old: SO_PIN.to_vec(), new: SO_NEW.to_vec() },
            Request::Logout,
        ],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN, SO_NEW],
        keys: Keys::BeforeOrAfter,
        roll_back: true,
        passphrases: &[],
    };
    first_initialisation: Scenario {
        name: "first initialisation",
        start: blank,
        requests: || vec![
            Request::InitToken { so_pin: SO_PIN.to_vec(), label: "new".into() },
            Request::Login { role: Role::SecurityOfficer, pin: SO_PIN.to_vec() },
            Request::InitPin { pin: USER_PIN.to_vec() },
            Request::Logout,
        ],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: false,
        passphrases: &[],
    };
    reinitialisation: Scenario {
        name: "reinitialisation",
        start: with_keys,
        requests: || vec![Request::InitToken { so_pin: SO_PIN.to_vec(), label: "again".into() }],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::FewerOfBefore,
        roll_back: true,
        passphrases: &[],
    };
    generating_a_key: Scenario {
        name: "generating a key",
        start: with_keys,
        requests: || vec![
            Request::Login { role: Role::User, pin: USER_PIN.to_vec() },
            generate(KeyKind::MlDsa65, "three"),
            Request::Logout,
        ],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: false,
        passphrases: &[],
    };
    destroying_a_key: Scenario {
        name: "destroying a key",
        start: with_keys,
        requests: || vec![
            Request::Login { role: Role::User, pin: USER_PIN.to_vec() },
            Request::DestroyObject { handle: 1 },
            Request::Logout,
        ],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: false,
        passphrases: &[],
    };
    setting_the_backup_passphrase: Scenario {
        name: "setting the backup passphrase",
        start: with_keys,
        requests: || vec![
            Request::Login { role: Role::SecurityOfficer, pin: SO_PIN.to_vec() },
            Request::SetBackupPassphrase { old: Vec::new(), new: PASSPHRASE.to_vec() },
            Request::Logout,
        ],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: false,
        passphrases: &[None, Some(PASSPHRASE)],
    };
    changing_the_backup_passphrase: Scenario {
        name: "changing the backup passphrase",
        start: with_passphrase,
        requests: || vec![
            Request::Login { role: Role::SecurityOfficer, pin: SO_PIN.to_vec() },
            Request::SetBackupPassphrase { old: PASSPHRASE.to_vec(), new: PASSPHRASE_NEW.to_vec() },
            Request::Logout,
        ],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: false,
        passphrases: &[Some(PASSPHRASE), Some(PASSPHRASE_NEW)],
    };
    restoring_rsa_keys: Scenario {
        name: "restoring RSA keys",
        start: || emptied().0.clone(),
        requests: || vec![
            Request::Login { role: Role::SecurityOfficer, pin: SO_PIN.to_vec() },
            Request::RestoreWrite { offset: 0, data: emptied().1.clone() },
            Request::RestoreFinish { passphrase: PASSPHRASE.to_vec() },
            Request::Logout,
        ],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::SomeOfAfter,
        roll_back: false,
        passphrases: &[None, Some(PASSPHRASE)],
    };
    destroying_an_rsa_key: Scenario {
        name: "destroying an RSA key",
        start: with_rsa,
        requests: || vec![
            Request::Login { role: Role::User, pin: USER_PIN.to_vec() },
            Request::DestroyObject { handle: 3 },
            Request::Logout,
        ],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: false,
        passphrases: &[Some(PASSPHRASE)],
    };
    moving_to_the_next_counter: Scenario {
        name: "moving to the next counter",
        start: worn,
        requests: || vec![
            Request::Login { role: Role::User, pin: WRONG.to_vec() },
            Request::Login { role: Role::User, pin: USER_PIN.to_vec() },
            Request::Logout,
            Request::Login { role: Role::User, pin: USER_PIN.to_vec() },
            Request::Logout,
        ],
        user_pins: &[USER_PIN],
        so_pins: &[SO_PIN],
        keys: Keys::BeforeOrAfter,
        roll_back: true,
        passphrases: &[],
    };
}
