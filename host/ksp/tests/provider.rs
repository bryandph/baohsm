//! Drives the provider the way CNG does: through the table
//! `GetKeyStorageInterface` returns, against the emulator.
//!
//! One test function, because the provider holds process-wide state and the
//! pipe name comes from the environment.

#![cfg(windows)]

use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr;
use std::sync::Mutex;
use std::thread;

use baohsm_emu::{Listener, new_hsm, scratch_path, serve};
use baohsm_ksp::test_support::{self, Answer};
use baohsm_ksp::{GetKeyStorageInterface, PROVIDER_NAME};
use baohsm_link::{Target, call, connect, encode};
use baohsm_proto::message::{Request, Response, Role};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::core::HRESULT;
use zeroize::Zeroizing;

const SO_PIN: &[u8] = b"so-secret";
const USER_PIN: &str = "123456";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn wide_bytes(text: &str) -> Vec<u8> {
    wide(text)
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn text(value: &[u8]) -> String {
    let units: Vec<u16> = value
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16(&units).unwrap()
}

fn dword(value: &[u8]) -> u32 {
    u32::from_le_bytes(value.try_into().unwrap())
}

/// What the user will do at each prompt, in order.
#[derive(Clone, Copy)]
enum Typed {
    Pin(&'static str),
    Cancel,
    /// As in a service, where nobody could see the dialog.
    NoDesktop,
}

/// What each prompt was asked: the program's context, the warning, the
/// window.
type Asked = (Option<String>, Option<String>, isize);

/// What a key's UI policy put in each prompt: the title, and what the
/// program calls the key and says of it.
type Shown = (Option<String>, Option<String>, Option<String>);

static SCRIPT: Mutex<VecDeque<Typed>> = Mutex::new(VecDeque::new());
static ASKED: Mutex<Vec<Asked>> = Mutex::new(Vec::new());
static SHOWN: Mutex<Vec<Shown>> = Mutex::new(Vec::new());

/// Stands in for the dialog: answers from the script, and notes what it
/// was asked. A prompt nobody scripted is a failure.
fn scripted(request: &test_support::Request) -> Answer {
    ASKED.lock().unwrap().push((
        request.context.map(str::to_string),
        request.warning.map(str::to_string),
        request.window,
    ));
    SHOWN.lock().unwrap().push((
        request.title.map(str::to_string),
        request.friendly_name.map(str::to_string),
        request.description.map(str::to_string),
    ));
    match SCRIPT.lock().unwrap().pop_front() {
        Some(Typed::Pin(pin)) => Answer::Pin(Zeroizing::new(pin.into())),
        Some(Typed::Cancel) => Answer::Cancelled,
        Some(Typed::NoDesktop) => Answer::Unavailable,
        None => panic!("an unexpected prompt"),
    }
}

/// Sets what the user will do, and forgets what was asked before.
fn script(answers: &[Typed]) {
    *SCRIPT.lock().unwrap() = answers.iter().copied().collect();
    ASKED.lock().unwrap().clear();
    SHOWN.lock().unwrap().clear();
}

/// What the prompts were asked since `script`; every answer was used.
fn asked() -> Vec<Asked> {
    assert!(SCRIPT.lock().unwrap().is_empty(), "answers left over");
    ASKED.lock().unwrap().clone()
}

/// What UI policies put in the prompts since `script`.
fn shown() -> Vec<Shown> {
    SHOWN.lock().unwrap().clone()
}

/// A `UI Policy` property value as CNG hands it to a provider, whatever
/// the program set: an `NCRYPT_UI_POLICY_BLOB`, the version, the flags and
/// the byte length of each string, then the title, friendly name and
/// description with their terminators.
fn ui_policy(version: u32, flags: u32, strings: [Option<&str>; 3]) -> Vec<u8> {
    let strings = strings.map(|text| text.map(wide_bytes).unwrap_or_default());
    let mut blob: Vec<u8> = [version, flags]
        .into_iter()
        .chain(strings.iter().map(|text| text.len() as u32))
        .flat_map(u32::to_le_bytes)
        .collect();
    assert_eq!(blob.len(), size_of::<NCRYPT_UI_POLICY_BLOB>());
    blob.extend(strings.concat());
    blob
}

fn ok(status: HRESULT) -> Result<(), HRESULT> {
    if status == 0 { Ok(()) } else { Err(status) }
}

/// `NCRYPT_PAD_PQDSA_FLAG`, and `BCRYPT_PQDSA_PADDING_INFO`, from the
/// Windows 11 24H2 SDK, which windows-sys does not have yet.
const PAD_PQDSA: u32 = 0x20;

#[repr(C)]
struct PqdsaPadding {
    context: *const u8,
    context_len: u32,
    prehash: *const u16,
}

/// Whether this Windows has ML-DSA in its own primitives.
fn windows_has_ml_dsa() -> bool {
    let name = wide("ML-DSA");
    let mut provider = ptr::null_mut();
    let status =
        unsafe { BCryptOpenAlgorithmProvider(&mut provider, name.as_ptr(), ptr::null(), 0) };
    if status == 0 {
        unsafe { BCryptCloseAlgorithmProvider(provider, 0) };
    }
    status == 0
}

/// Reads a value the CNG way: its length first, then the value.
fn fetch(read: impl Fn(*mut u8, u32, &mut u32) -> HRESULT) -> Result<Vec<u8>, HRESULT> {
    let mut len = 0;
    ok(read(ptr::null_mut(), 0, &mut len))?;
    let mut value = vec![0; len as usize];
    ok(read(value.as_mut_ptr(), len, &mut len))?;
    value.truncate(len as usize);
    Ok(value)
}

/// The function table, with helpers for the calls the test repeats.
struct Api(&'static NCRYPT_KEY_STORAGE_FUNCTION_TABLE);

impl Api {
    fn load() -> Self {
        let mut table = ptr::null_mut();
        let name = wide(PROVIDER_NAME);
        assert_eq!(
            unsafe { GetKeyStorageInterface(name.as_ptr(), &mut table, 0) },
            0
        );
        Self(unsafe { &*table })
    }

    fn open(&self) -> usize {
        let mut provider = 0;
        let name = wide(PROVIDER_NAME);
        ok(unsafe { self.0.OpenProvider.unwrap()(&mut provider, name.as_ptr(), 0) }).unwrap();
        provider
    }

    fn free(&self, provider: usize) -> HRESULT {
        unsafe { self.0.FreeProvider.unwrap()(provider) }
    }

    fn provider_property(&self, provider: usize, name: &str) -> Result<Vec<u8>, HRESULT> {
        let name = wide(name);
        fetch(|out, cap, len| unsafe {
            self.0.GetProviderProperty.unwrap()(provider, name.as_ptr(), out, cap, len, 0)
        })
    }

    fn key_property(&self, provider: usize, key: usize, name: &str) -> Result<Vec<u8>, HRESULT> {
        let name = wide(name);
        fetch(|out, cap, len| unsafe {
            self.0.GetKeyProperty.unwrap()(provider, key, name.as_ptr(), out, cap, len, 0)
        })
    }

    fn set_pin(&self, provider: usize, pin: &str) -> Result<(), HRESULT> {
        let name = wide("SmartCardPin");
        let value = wide_bytes(pin);
        ok(unsafe {
            self.0.SetProviderProperty.unwrap()(
                provider,
                name.as_ptr(),
                value.as_ptr(),
                value.len() as u32,
                0,
            )
        })
    }

    fn set_provider(&self, provider: usize, name: &str, value: &[u8]) -> Result<(), HRESULT> {
        let name = wide(name);
        ok(unsafe {
            self.0.SetProviderProperty.unwrap()(
                provider,
                name.as_ptr(),
                value.as_ptr(),
                value.len() as u32,
                0,
            )
        })
    }

    fn set_key(
        &self,
        provider: usize,
        key: usize,
        name: &str,
        value: &[u8],
    ) -> Result<(), HRESULT> {
        let name = wide(name);
        ok(unsafe {
            self.0.SetKeyProperty.unwrap()(
                provider,
                key,
                name.as_ptr(),
                value.as_ptr(),
                value.len() as u32,
                0,
            )
        })
    }

    fn create(
        &self,
        provider: usize,
        algorithm: &str,
        name: &str,
        flags: u32,
    ) -> Result<usize, HRESULT> {
        let (algorithm, name) = (wide(algorithm), wide(name));
        let mut key = 0;
        ok(unsafe {
            self.0.CreatePersistedKey.unwrap()(
                provider,
                &mut key,
                algorithm.as_ptr(),
                name.as_ptr(),
                0,
                flags,
            )
        })?;
        Ok(key)
    }

    fn finalize(&self, provider: usize, key: usize) -> Result<(), HRESULT> {
        ok(unsafe { self.0.FinalizeKey.unwrap()(provider, key, 0) })
    }

    /// Makes a key and frees its handle.
    fn make(&self, provider: usize, algorithm: &str, name: &str) {
        let key = self.create(provider, algorithm, name, 0).unwrap();
        self.finalize(provider, key).unwrap();
        self.free_key(provider, key);
    }

    fn open_key(&self, provider: usize, name: &str) -> Result<usize, HRESULT> {
        let name = wide(name);
        let mut key = 0;
        ok(unsafe { self.0.OpenKey.unwrap()(provider, &mut key, name.as_ptr(), 0, 0) })?;
        Ok(key)
    }

    fn free_key(&self, provider: usize, key: usize) {
        ok(unsafe { self.0.FreeKey.unwrap()(provider, key) }).unwrap();
    }

    fn free_buffer(&self, buffer: *mut c_void) -> HRESULT {
        unsafe { self.0.FreeBuffer.unwrap()(buffer) }
    }

    /// Every key's name and algorithm, as `NCryptEnumKeys` lists them.
    fn keys(&self, provider: usize) -> Result<Vec<(String, String)>, HRESULT> {
        self.keys_with(provider, 0)
    }

    fn keys_with(&self, provider: usize, flags: u32) -> Result<Vec<(String, String)>, HRESULT> {
        let mut state = ptr::null_mut();
        let mut found = Vec::new();
        let result = loop {
            let mut name = ptr::null_mut();
            let status = unsafe {
                self.0.EnumKeys.unwrap()(provider, ptr::null(), &mut name, &mut state, flags)
            };
            if status != 0 {
                break status;
            }
            let read = |text: *mut u16| {
                let len = (0..)
                    .take_while(|&at| unsafe { *text.add(at) } != 0)
                    .count();
                String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) }).unwrap()
            };
            unsafe { found.push((read((*name).pszName), read((*name).pszAlgid))) };
            assert_eq!(self.free_buffer(name.cast()), 0);
        };
        if !state.is_null() {
            assert_eq!(self.free_buffer(state), 0);
        }
        match result {
            NTE_NO_MORE_ITEMS => Ok(found),
            status => Err(status),
        }
    }

    fn export(&self, provider: usize, key: usize, blob: &str) -> Result<Vec<u8>, HRESULT> {
        let blob = wide(blob);
        fetch(|out, cap, len| unsafe {
            self.0.ExportKey.unwrap()(
                provider,
                key,
                0,
                blob.as_ptr(),
                ptr::null(),
                out,
                cap,
                len,
                0,
            )
        })
    }

    fn sign(
        &self,
        provider: usize,
        key: usize,
        padding: *const c_void,
        flags: u32,
        hash: &[u8],
    ) -> Result<Vec<u8>, HRESULT> {
        fetch(|out, cap, len| unsafe {
            self.0.SignHash.unwrap()(
                provider,
                key,
                padding,
                hash.as_ptr(),
                hash.len() as u32,
                out,
                cap,
                len,
                flags,
            )
        })
    }

    fn verify(
        &self,
        provider: usize,
        key: usize,
        padding: *const c_void,
        flags: u32,
        hash: &[u8],
        signature: &[u8],
    ) -> Result<(), HRESULT> {
        ok(unsafe {
            self.0.VerifySignature.unwrap()(
                provider,
                key,
                padding,
                hash.as_ptr(),
                hash.len() as u32,
                signature.as_ptr(),
                signature.len() as u32,
                flags,
            )
        })
    }

    fn encrypt(
        &self,
        provider: usize,
        key: usize,
        padding: *const c_void,
        flags: u32,
        input: &[u8],
    ) -> Result<Vec<u8>, HRESULT> {
        fetch(|out, cap, len| unsafe {
            self.0.Encrypt.unwrap()(
                provider,
                key,
                input.as_ptr(),
                input.len() as u32,
                padding,
                out,
                cap,
                len,
                flags,
            )
        })
    }

    fn decrypt(
        &self,
        provider: usize,
        key: usize,
        padding: *const c_void,
        flags: u32,
        input: &[u8],
    ) -> Result<Vec<u8>, HRESULT> {
        fetch(|out, cap, len| unsafe {
            self.0.Decrypt.unwrap()(
                provider,
                key,
                input.as_ptr(),
                input.len() as u32,
                padding,
                out,
                cap,
                len,
                flags,
            )
        })
    }
}

/// Starts an emulator on a fresh pipe, sets up its token, and points the
/// provider at it.
fn emulator() {
    let path = scratch_path("ksp");
    let listener = Listener::bind(&path).unwrap();
    thread::spawn(move || {
        let mut hsm = new_hsm().unwrap();
        serve(&listener, &mut hsm).unwrap();
    });
    let link = connect(&Target::Socket(path.clone())).unwrap();
    let send = |request: Request| call(&link, &encode(&request).unwrap()).unwrap();
    assert_eq!(
        send(Request::InitToken {
            so_pin: SO_PIN.to_vec(),
            label: "ksp".into(),
        }),
        Response::Ok
    );
    assert_eq!(
        send(Request::Login {
            role: Role::SecurityOfficer,
            pin: SO_PIN.to_vec(),
        }),
        Response::Ok
    );
    assert_eq!(
        send(Request::InitPin {
            pin: USER_PIN.as_bytes().to_vec(),
        }),
        Response::Ok
    );
    link.close().unwrap();
    // Nothing else in this process reads the environment.
    unsafe { std::env::set_var("BAOHSM_SOCKET", &path) };
}

#[test]
fn programs_use_the_devices_keys_through_cng() {
    emulator();
    test_support::replace(scripted);
    let api = Api::load();
    let provider = api.open();

    // What the provider says about itself.
    assert_eq!(
        text(&api.provider_property(provider, "Name").unwrap()),
        PROVIDER_NAME
    );
    assert_eq!(
        dword(&api.provider_property(provider, "Impl Type").unwrap()),
        NCRYPT_IMPL_HARDWARE_FLAG
    );
    assert_eq!(
        api.provider_property(provider, "Security Descr"),
        Err(NTE_NOT_SUPPORTED)
    );
    let supported = |name: &str| {
        let name = wide(name);
        unsafe { api.0.IsAlgSupported.unwrap()(provider, name.as_ptr(), 0) }
    };
    assert_eq!(supported("RSA"), 0);
    assert_eq!(supported("ECDSA_P521"), 0);
    assert_eq!(supported("ML-DSA"), 0);
    assert_eq!(supported("ECDSA_P256"), NTE_NOT_SUPPORTED);
    assert_eq!(supported("AES"), NTE_NOT_SUPPORTED);
    {
        let (mut count, mut list) = (0, ptr::null_mut());
        let status = unsafe {
            api.0.EnumAlgorithms.unwrap()(
                provider,
                NCRYPT_SIGNATURE_OPERATION,
                &mut count,
                &mut list,
                0,
            )
        };
        assert_eq!((status, count), (0, 4));
        assert_eq!(api.free_buffer(list.cast()), 0);
        let status = unsafe {
            api.0.EnumAlgorithms.unwrap()(
                provider,
                NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION,
                &mut count,
                &mut list,
                0,
            )
        };
        assert_eq!((status, count), (0, 1));
        assert_eq!(api.free_buffer(list.cast()), 0);
    }

    // The keys need the user's PIN. Without it the user is asked, unless
    // the program said not to.
    script(&[]);
    assert_eq!(
        api.keys_with(provider, NCRYPT_SILENT_FLAG),
        Err(NTE_SILENT_CONTEXT)
    );
    assert_eq!(asked(), vec![]);
    script(&[Typed::Cancel]);
    assert_eq!(api.keys(provider), Err(SCARD_W_CANCELLED_BY_USER));
    assert_eq!(asked(), vec![(None, None, 0)]);
    script(&[Typed::NoDesktop]);
    assert_eq!(api.keys(provider), Err(SCARD_W_CARD_NOT_AUTHENTICATED));
    asked();

    // A PIN the program gives is tried at once. A wrong one is reported as
    // a smart card's is.
    assert_eq!(api.set_pin(provider, "654321"), Err(SCARD_W_WRONG_CHV));

    // The dialog shows what the program is doing, over its window, and asks
    // again while the PIN is wrong. A PIN too short to be one is not sent,
    // so the device does not count it.
    api.set_provider(provider, "Use Context", &wide_bytes("Signing a test"))
        .unwrap();
    api.set_provider(provider, "HWND Handle", &0x1234isize.to_le_bytes())
        .unwrap();
    script(&[Typed::Pin("12"), Typed::Pin("654321"), Typed::Pin(USER_PIN)]);
    assert_eq!(api.keys(provider), Ok(vec![]));
    let context = Some("Signing a test".to_string());
    assert_eq!(
        asked(),
        vec![
            (context.clone(), None, 0x1234),
            (
                context.clone(),
                Some("A PIN is 6 to 64 characters.".into()),
                0x1234
            ),
            (
                context,
                Some("That PIN was wrong. Too many wrong PINs lock the token.".into()),
                0x1234
            ),
        ]
    );
    // Logged in, nobody is asked again.
    script(&[]);
    assert_eq!(api.keys_with(provider, NCRYPT_SILENT_FLAG), Ok(vec![]));
    asked();

    // Making keys. Only what the device makes is taken.
    assert_eq!(
        api.create(provider, "ECDSA_P256", "p256", 0),
        Err(NTE_NOT_SUPPORTED)
    );
    {
        let pending = api.create(provider, "RSA", "rsa", 0).unwrap();
        assert_eq!(
            api.set_key(provider, pending, "Length", &2048u32.to_le_bytes()),
            Err(NTE_NOT_SUPPORTED)
        );
        assert_eq!(
            api.set_key(
                provider,
                pending,
                "Export Policy",
                &NCRYPT_ALLOW_EXPORT_FLAG.to_le_bytes()
            ),
            Err(NTE_NOT_SUPPORTED)
        );
        api.set_key(provider, pending, "Length", &3072u32.to_le_bytes())
            .unwrap();
        assert_eq!(
            dword(&api.key_property(provider, pending, "Length").unwrap()),
            3072
        );
        // The enrolment wizard sets a UI policy on every key it makes.
        // Asking for the PIN before use the device does; asking at every
        // use it cannot promise.
        let policy = |version, flags| ui_policy(version, flags, [None; 3]);
        for flags in [0, NCRYPT_UI_PROTECT_KEY_FLAG] {
            api.set_key(provider, pending, "UI Policy", &policy(1, flags))
                .unwrap();
        }
        assert_eq!(
            api.set_key(
                provider,
                pending,
                "UI Policy",
                &policy(1, NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG)
            ),
            Err(NTE_NOT_SUPPORTED)
        );
        assert_eq!(
            api.set_key(provider, pending, "UI Policy", &policy(2, 0)),
            Err(NTE_INVALID_PARAMETER)
        );
        assert_eq!(
            api.set_key(provider, pending, "UI Policy", &policy(1, 0)[..8]),
            Err(NTE_INVALID_PARAMETER)
        );
        // A string longer than what follows the lengths.
        let short = ui_policy(1, 0, [Some("Creating a key"), None, None]);
        assert_eq!(
            api.set_key(provider, pending, "UI Policy", &short[..short.len() - 2]),
            Err(NTE_INVALID_PARAMETER)
        );
        assert_eq!(
            api.export(provider, pending, "RSAPUBLICBLOB"),
            Err(NTE_BAD_KEY_STATE)
        );
        api.finalize(provider, pending).unwrap();
        assert_eq!(api.finalize(provider, pending), Err(NTE_BAD_KEY_STATE));
        api.free_key(provider, pending);
    }
    api.make(provider, "ECDSA_P384", "ec384");
    {
        // ECDSA with the curve as a property, as .NET's CngKey makes one.
        let pending = api.create(provider, "ECDSA", "ec521", 0).unwrap();
        assert_eq!(api.finalize(provider, pending), Err(NTE_BAD_KEY_STATE));
        api.set_key(provider, pending, "ECCCurveName", &wide_bytes("nistP521"))
            .unwrap();
        api.finalize(provider, pending).unwrap();
        api.free_key(provider, pending);
    }
    {
        // A name in use is refused unless the program says to overwrite.
        let pending = api.create(provider, "ECDSA_P384", "ec384", 0).unwrap();
        assert_eq!(api.finalize(provider, pending), Err(NTE_EXISTS));
        api.free_key(provider, pending);
    }
    assert_eq!(
        api.keys(provider),
        Ok(vec![
            ("rsa".into(), "RSA".into()),
            ("ec384".into(), "ECDSA_P384".into()),
            ("ec521".into(), "ECDSA_P521".into()),
        ])
    );
    assert_eq!(api.open_key(provider, "absent"), Err(NTE_BAD_KEYSET));

    // ECDSA P-384: the signature checks with the public key exported.
    {
        use p384::ecdsa::signature::hazmat::PrehashVerifier;
        use sha2::{Digest, Sha384};
        let key = api.open_key(provider, "ec384").unwrap();
        let property = |name| api.key_property(provider, key, name).unwrap();
        assert_eq!(text(&property("Algorithm Name")), "ECDSA_P384");
        assert_eq!(text(&property("Algorithm Group")), "ECDSA");
        assert_eq!(text(&property("ECCCurveName")), "nistP384");
        assert_eq!(dword(&property("Length")), 384);
        assert_eq!(dword(&property("Key Usage")), NCRYPT_ALLOW_SIGNING_FLAG);
        assert_eq!(dword(&property("Export Policy")), 0);
        // No key is used without the PIN, and so each says.
        assert_eq!(
            property("UI Policy"),
            ui_policy(1, NCRYPT_UI_PROTECT_KEY_FLAG, [None; 3])
        );

        let blob = api.export(provider, key, "ECCPUBLICBLOB").unwrap();
        assert_eq!(dword(&blob[..4]), BCRYPT_ECDSA_PUBLIC_P384_MAGIC);
        assert_eq!(dword(&blob[4..8]), 48);
        assert_eq!(api.export(provider, key, "PUBLICBLOB"), Ok(blob.clone()));
        assert_eq!(
            api.export(provider, key, "RSAPUBLICBLOB"),
            Err(NTE_BAD_TYPE)
        );
        assert_eq!(
            api.export(provider, key, "ECCPRIVATEBLOB"),
            Err(NTE_BAD_TYPE)
        );
        let point = [&[4], &blob[8..]].concat();
        let verifying = p384::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap();

        let digest = Sha384::digest(b"a certificate");
        let signature = api.sign(provider, key, ptr::null(), 0, &digest).unwrap();
        assert_eq!(signature.len(), 96);
        let parsed = p384::ecdsa::Signature::from_slice(&signature).unwrap();
        assert!(verifying.verify_prehash(&digest, &parsed).is_ok());
        api.verify(provider, key, ptr::null(), 0, &digest, &signature)
            .unwrap();
        let other = Sha384::digest(b"another certificate");
        assert_eq!(
            api.verify(provider, key, ptr::null(), 0, &other, &signature),
            Err(NTE_BAD_SIGNATURE)
        );
        // A SHA-256 hash with a P-384 key, as many programs use.
        let short = sha2::Sha256::digest(b"a certificate");
        let signature = api.sign(provider, key, ptr::null(), 0, &short).unwrap();
        api.verify(provider, key, ptr::null(), 0, &short, &signature)
            .unwrap();
        // ECDSA takes no padding, and cannot encrypt.
        assert_eq!(
            api.sign(provider, key, ptr::null(), BCRYPT_PAD_PKCS1, &digest),
            Err(NTE_INVALID_PARAMETER)
        );
        assert_eq!(
            api.encrypt(provider, key, ptr::null(), 0, b"secret"),
            Err(NTE_NOT_SUPPORTED)
        );
        api.free_key(provider, key);
    }

    // ECDSA P-521.
    {
        use p521::ecdsa::signature::hazmat::PrehashVerifier;
        use sha2::{Digest, Sha512};
        let key = api.open_key(provider, "ec521").unwrap();
        assert_eq!(
            dword(&api.key_property(provider, key, "Length").unwrap()),
            521
        );
        let blob = api.export(provider, key, "PUBLICBLOB").unwrap();
        assert_eq!(dword(&blob[..4]), BCRYPT_ECDSA_PUBLIC_P521_MAGIC);
        let point = [&[4], &blob[8..]].concat();
        let verifying = p521::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap();
        let digest = Sha512::digest(b"a certificate");
        let signature = api.sign(provider, key, ptr::null(), 0, &digest).unwrap();
        assert_eq!(signature.len(), 132);
        let parsed = p521::ecdsa::Signature::from_slice(&signature).unwrap();
        assert!(verifying.verify_prehash(&digest, &parsed).is_ok());
        api.free_key(provider, key);
    }

    // RSA: PKCS#1 v1.5 and PSS signatures, and OAEP.
    {
        use rsa::{BoxedUint, Pkcs1v15Sign, Pss};
        use sha2::{Digest, Sha256};
        let key = api.open_key(provider, "rsa").unwrap();
        assert_eq!(
            dword(&api.key_property(provider, key, "Key Usage").unwrap()),
            NCRYPT_ALLOW_SIGNING_FLAG | NCRYPT_ALLOW_DECRYPT_FLAG
        );
        assert_eq!(
            text(&api.key_property(provider, key, "Algorithm Group").unwrap()),
            "RSA"
        );
        let blob = api.export(provider, key, "RSAPUBLICBLOB").unwrap();
        assert_eq!(dword(&blob[..4]), BCRYPT_RSAPUBLIC_MAGIC);
        assert_eq!(dword(&blob[4..8]), 3072);
        assert_eq!(&blob[24..27], &[1, 0, 1]);
        let modulus = &blob[27..];
        assert_eq!(modulus.len(), 384);
        let verifying = rsa::PublicKey::new(
            BoxedUint::from_be_slice(modulus, 3072).unwrap(),
            BoxedUint::from(65_537u32),
        )
        .unwrap();

        let sha256 = wide("SHA256");
        let digest = Sha256::digest(b"a certificate");
        let pkcs1 = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: sha256.as_ptr(),
        };
        let padding = ptr::addr_of!(pkcs1).cast();
        let signature = api
            .sign(provider, key, padding, BCRYPT_PAD_PKCS1, &digest)
            .unwrap();
        assert_eq!(signature.len(), 384);
        let mut info = vec![
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        info.extend_from_slice(&digest);
        assert!(
            verifying
                .verify(Pkcs1v15Sign::new_unprefixed(), &info, &signature)
                .is_ok()
        );
        api.verify(
            provider,
            key,
            padding,
            BCRYPT_PAD_PKCS1,
            &digest,
            &signature,
        )
        .unwrap();
        // A program that builds the DigestInfo itself gets the same.
        let raw = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: ptr::null(),
        };
        assert_eq!(
            api.sign(
                provider,
                key,
                ptr::addr_of!(raw).cast(),
                BCRYPT_PAD_PKCS1,
                &info
            ),
            Ok(signature)
        );
        // SHA-1 is not signed.
        let sha1 = wide("SHA1");
        let weak = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: sha1.as_ptr(),
        };
        assert_eq!(
            api.sign(
                provider,
                key,
                ptr::addr_of!(weak).cast(),
                BCRYPT_PAD_PKCS1,
                &[0; 20]
            ),
            Err(NTE_NOT_SUPPORTED)
        );

        let pss = BCRYPT_PSS_PADDING_INFO {
            pszAlgId: sha256.as_ptr(),
            cbSalt: 32,
        };
        let padding = ptr::addr_of!(pss).cast();
        let signature = api
            .sign(provider, key, padding, BCRYPT_PAD_PSS, &digest)
            .unwrap();
        assert!(
            verifying
                .verify(Pss::<Sha256>::new_with_salt(32), &digest, &signature)
                .is_ok()
        );
        api.verify(provider, key, padding, BCRYPT_PAD_PSS, &digest, &signature)
            .unwrap();

        // OAEP: Windows' RSA encrypts to the public key, the device
        // decrypts.
        let label = *b"label";
        let oaep = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: sha256.as_ptr(),
            pbLabel: label.as_ptr().cast_mut(),
            cbLabel: label.len() as u32,
        };
        let padding = ptr::addr_of!(oaep).cast();
        let ciphertext = api
            .encrypt(provider, key, padding, BCRYPT_PAD_OAEP, b"a secret")
            .unwrap();
        assert_eq!(ciphertext.len(), 384);
        let mut room = 0;
        let status = unsafe {
            api.0.Decrypt.unwrap()(
                provider,
                key,
                ciphertext.as_ptr(),
                ciphertext.len() as u32,
                padding,
                ptr::null_mut(),
                0,
                &mut room,
                BCRYPT_PAD_OAEP,
            )
        };
        assert_eq!((status, room), (0, 384 - 2 * 32 - 2));
        assert_eq!(
            api.decrypt(provider, key, padding, BCRYPT_PAD_OAEP, &ciphertext),
            Ok(b"a secret".to_vec())
        );
        let mut altered = ciphertext.clone();
        altered[100] ^= 1;
        assert_eq!(
            api.decrypt(provider, key, padding, BCRYPT_PAD_OAEP, &altered),
            Err(NTE_BAD_DATA)
        );
        // PKCS#1 v1.5 decryption is not offered.
        assert_eq!(
            api.decrypt(provider, key, ptr::null(), BCRYPT_PAD_PKCS1, &ciphertext),
            Err(NTE_NOT_SUPPORTED)
        );
        api.free_key(provider, key);
    }

    // A sign-only RSA key refuses to decrypt.
    {
        let pending = api.create(provider, "RSA", "rsa-sign", 0).unwrap();
        api.set_key(
            provider,
            pending,
            "Key Usage",
            &NCRYPT_ALLOW_SIGNING_FLAG.to_le_bytes(),
        )
        .unwrap();
        api.finalize(provider, pending).unwrap();
        let sha256 = wide("SHA256");
        let oaep = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: sha256.as_ptr(),
            pbLabel: ptr::null_mut(),
            cbLabel: 0,
        };
        let padding = ptr::addr_of!(oaep).cast();
        let ciphertext = api
            .encrypt(provider, pending, padding, BCRYPT_PAD_OAEP, b"a secret")
            .unwrap();
        assert_eq!(
            api.decrypt(provider, pending, padding, BCRYPT_PAD_OAEP, &ciphertext),
            Err(NTE_PERM)
        );
        assert_eq!(unsafe { api.0.DeleteKey.unwrap()(provider, pending, 0) }, 0);
        api.free_key(provider, pending);
    }

    // Overwriting replaces the key, once the new one exists.
    {
        let old = api.open_key(provider, "ec384").unwrap();
        let before = api.export(provider, old, "PUBLICBLOB").unwrap();
        api.free_key(provider, old);
        let pending = api
            .create(provider, "ECDSA_P384", "ec384", NCRYPT_OVERWRITE_KEY_FLAG)
            .unwrap();
        api.finalize(provider, pending).unwrap();
        let after = api.export(provider, pending, "PUBLICBLOB").unwrap();
        assert_ne!(before, after);
        api.free_key(provider, pending);
        let reopened = api.open_key(provider, "ec384").unwrap();
        assert_eq!(api.export(provider, reopened, "PUBLICBLOB"), Ok(after));
        api.free_key(provider, reopened);
    }

    // ML-DSA keys. The parameter set is named before the key is made, as
    // Microsoft's providers ask, and the device signs mu, which the
    // provider works out from the message or its hash.
    {
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
        use sha2::{Digest, Sha384};

        let pending = api.create(provider, "ML-DSA", "mldsa", 0).unwrap();
        // No parameter set yet: the three sets' sizes, and no key to make.
        let lengths: Vec<u8> = [10496u32, 20736, 5120, 0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        assert_eq!(api.key_property(provider, pending, "Lengths"), Ok(lengths));
        assert_eq!(api.finalize(provider, pending), Err(NTE_BAD_KEY_STATE));
        assert_eq!(
            api.set_key(provider, pending, "ParameterSetName", &wide_bytes("99")),
            Err(NTE_NOT_SUPPORTED)
        );
        assert_eq!(
            api.set_key(provider, pending, "ECCCurveName", &wide_bytes("nistP384")),
            Err(NTE_NOT_SUPPORTED)
        );
        api.set_key(provider, pending, "ParameterSetName", &wide_bytes("65"))
            .unwrap();
        // Chosen, the set is not changed by a size that names another.
        assert_eq!(
            api.set_key(provider, pending, "Length", &10496u32.to_le_bytes()),
            Err(NTE_INVALID_PARAMETER)
        );
        api.finalize(provider, pending).unwrap();
        let key = pending;

        let property = |name: &str| api.key_property(provider, key, name).unwrap();
        assert_eq!(text(&property("Algorithm Name")), "ML-DSA");
        assert_eq!(text(&property("Algorithm Group")), "MLDSA");
        assert_eq!(text(&property("ParameterSetName")), "65");
        assert_eq!(dword(&property("Length")), 15616);
        assert_eq!(dword(&property("SignatureLength")), 3309);
        assert_eq!(dword(&property("Key Usage")), NCRYPT_ALLOW_SIGNING_FLAG);
        assert!(
            api.keys(provider)
                .unwrap()
                .contains(&("mldsa".into(), "ML-DSA".into()))
        );

        // The public key: the magic, the lengths of the set's name and of
        // the key, the name with its terminator, the key.
        let blob = api.export(provider, key, "PQDSAPUBLICBLOB").unwrap();
        assert_eq!(api.export(provider, key, "PUBLICBLOB"), Ok(blob.clone()));
        assert_eq!(
            (dword(&blob[..4]), dword(&blob[4..8]), dword(&blob[8..12])),
            (0x4B50_5344, 6, 1952)
        );
        assert_eq!(text(&blob[12..18]), "65");
        let public = &blob[18..];
        let verifying = VerifyingKey::<MlDsa65>::decode(
            &EncodedVerifyingKey::<MlDsa65>::try_from(public).unwrap(),
        );
        let parse = |signature: &[u8]| {
            Signature::<MlDsa65>::decode(&EncodedSignature::<MlDsa65>::try_from(signature).unwrap())
                .unwrap()
        };

        // Without padding: the message itself, with no context, however
        // long.
        let message = b"a certificate request";
        let pure = api.sign(provider, key, ptr::null(), 0, message).unwrap();
        assert_eq!(pure.len(), 3309);
        assert!(verifying.verify_with_context(message, b"", &parse(&pure)));
        assert!(!verifying.verify_with_context(b"another", b"", &parse(&pure)));
        let long = vec![0x5a; 100_000];
        let signature = api.sign(provider, key, ptr::null(), 0, &long).unwrap();
        assert!(verifying.verify_with_context(&long, b"", &parse(&signature)));

        // With a context string.
        let context = b"issuer";
        let with_context = PqdsaPadding {
            context: context.as_ptr(),
            context_len: context.len() as u32,
            prehash: ptr::null(),
        };
        let with_context = ptr::addr_of!(with_context).cast();
        let contextual = api
            .sign(provider, key, with_context, PAD_PQDSA, message)
            .unwrap();
        assert!(verifying.verify_with_context(message, context, &parse(&contextual)));
        assert!(!verifying.verify_with_context(message, b"", &parse(&contextual)));

        // HashML-DSA: the message's hash, with the hash's identifier.
        let sha384 = wide("SHA384");
        let prehash = PqdsaPadding {
            context: ptr::null(),
            context_len: 0,
            prehash: sha384.as_ptr(),
        };
        let prehash = ptr::addr_of!(prehash).cast();
        let digest = Sha384::digest(message);
        let prehashed = api
            .sign(provider, key, prehash, PAD_PQDSA, &digest)
            .unwrap();
        let sha384_oid = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        ];
        let formatted = [&[1, 0][..], &sha384_oid, &digest].concat();
        assert!(verifying.verify_internal(&formatted, &parse(&prehashed)));
        assert_eq!(
            api.sign(provider, key, prehash, PAD_PQDSA, &digest[..32]),
            Err(NTE_INVALID_PARAMETER)
        );
        let sha1 = wide("SHA1");
        let weak = PqdsaPadding {
            context: ptr::null(),
            context_len: 0,
            prehash: sha1.as_ptr(),
        };
        assert_eq!(
            api.sign(
                provider,
                key,
                ptr::addr_of!(weak).cast(),
                PAD_PQDSA,
                &[0; 20]
            ),
            Err(NTE_NOT_SUPPORTED)
        );
        // FIPS 204 allows a context of at most 255 bytes.
        let too_long = [0u8; 256];
        let too_long = PqdsaPadding {
            context: too_long.as_ptr(),
            context_len: 256,
            prehash: ptr::null(),
        };
        assert_eq!(
            api.sign(
                provider,
                key,
                ptr::addr_of!(too_long).cast(),
                PAD_PQDSA,
                message
            ),
            Err(NTE_INVALID_PARAMETER)
        );
        // ML-DSA's padding is for ML-DSA keys.
        let rsa = api.open_key(provider, "rsa").unwrap();
        assert_eq!(
            api.sign(provider, rsa, with_context, PAD_PQDSA, &[0; 32]),
            Err(NTE_BAD_FLAGS)
        );
        api.free_key(provider, rsa);

        // Windows' own ML-DSA checks the signatures with the public key,
        // where Windows has it (Windows 11 24H2 and Server 2025 on).
        if windows_has_ml_dsa() {
            api.verify(provider, key, ptr::null(), 0, message, &pure)
                .unwrap();
            api.verify(provider, key, with_context, PAD_PQDSA, message, &contextual)
                .unwrap();
            api.verify(provider, key, prehash, PAD_PQDSA, &digest, &prehashed)
                .unwrap();
            assert!(
                api.verify(provider, key, ptr::null(), 0, b"another", &pure)
                    .is_err()
            );
        }

        assert_eq!(unsafe { api.0.DeleteKey.unwrap()(provider, key, 0) }, 0);
        api.free_key(provider, key);
    }

    // Deleting takes the key off the device.
    {
        let key = api.open_key(provider, "ec521").unwrap();
        assert_eq!(unsafe { api.0.DeleteKey.unwrap()(provider, key, 0) }, 0);
        assert_eq!(
            api.sign(provider, key, ptr::null(), 0, &[0; 64]),
            Err(NTE_BAD_KEYSET)
        );
        api.free_key(provider, key);
        assert_eq!(api.open_key(provider, "ec521"), Err(NTE_BAD_KEYSET));
    }

    // Handles are checked: a key belongs to the provider that opened it.
    let second = api.open();
    let key = api.open_key(provider, "rsa").unwrap();
    assert_eq!(
        api.key_property(second, key, "Name"),
        Err(NTE_INVALID_HANDLE)
    );
    assert_eq!(
        api.key_property(provider, 9999, "Name"),
        Err(NTE_INVALID_HANDLE)
    );
    assert_eq!(
        text(&api.key_property(provider, key, "Name").unwrap()),
        "rsa"
    );
    let mut stray = 0u64;
    assert_eq!(
        api.free_buffer(ptr::addr_of_mut!(stray).cast()),
        NTE_INVALID_PARAMETER
    );

    // The second provider handle shares the login.
    assert_eq!(api.keys(second).map(|keys| keys.len()), Ok(2));
    assert_eq!(api.free(provider), 0);
    assert_eq!(api.free(provider), NTE_INVALID_HANDLE);
    assert_eq!(api.keys(second).map(|keys| keys.len()), Ok(2));

    // Once the last handle is freed the link closes, which frees the port
    // for other programs, but the PIN is kept: opening the provider again,
    // as certreq does several times in one task, does not ask again.
    assert_eq!(api.free(second), 0);
    let third = api.open();
    script(&[]);
    assert_eq!(api.keys(third).map(|keys| keys.len()), Ok(2));
    asked();

    // The link did close: the emulator, which serves one connection at a
    // time, takes another.
    assert_eq!(api.free(third), 0);
    let path = std::env::var_os("BAOHSM_SOCKET").unwrap();
    let other = connect(&Target::Socket(path.into())).unwrap();
    assert!(matches!(
        call(&other, &encode(&Request::Hello).unwrap()),
        Ok(Response::Hello(_))
    ));
    other.close().unwrap();

    // A kept PIN that stops working, as when it is changed elsewhere, is
    // forgotten, and the user asked for the new one.
    let fourth = api.open();
    {
        let link = connect(&Target::Socket(
            std::env::var_os("BAOHSM_SOCKET").unwrap().into(),
        ))
        .unwrap();
        let send = |request: Request| call(&link, &encode(&request).unwrap()).unwrap();
        assert_eq!(
            send(Request::SetPin {
                old: USER_PIN.as_bytes().to_vec(),
                new: b"changed-pin".to_vec(),
            }),
            Response::Ok
        );
        link.close().unwrap();
    }
    // Asked while a key is made, as the enrolment wizard makes one, the
    // dialog has the title and words of the key's UI policy.
    let pending = api.create(fourth, "ECDSA_P384", "enrolled", 0).unwrap();
    let policy = ui_policy(
        1,
        NCRYPT_UI_PROTECT_KEY_FLAG,
        [Some("Creating a key"), Some("Mail"), Some("Signs mail.")],
    );
    api.set_key(fourth, pending, "UI Policy", &policy).unwrap();
    script(&[Typed::Pin("changed-pin")]);
    api.finalize(fourth, pending).unwrap();
    assert_eq!(asked(), vec![(None, None, 0)]);
    assert_eq!(
        shown(),
        vec![(
            Some("Creating a key".into()),
            Some("Mail".into()),
            Some("Signs mail.".into())
        )]
    );
    // Made, the key takes no new policy.
    assert_eq!(
        api.set_key(fourth, pending, "UI Policy", &policy),
        Err(NTE_NOT_SUPPORTED)
    );
    assert_eq!(unsafe { api.0.DeleteKey.unwrap()(fourth, pending, 0) }, 0);
    api.free_key(fourth, pending);
    script(&[]);
    assert_eq!(api.keys(fourth).map(|keys| keys.len()), Ok(2));
    asked();
    assert_eq!(api.free(fourth), 0);
}
