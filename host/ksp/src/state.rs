//! The provider's state: the handles CNG holds, and the link to the device.
//!
//! One program has one link, however many provider handles it opens: the
//! device logs in per link, and a serial port takes one program at a time.
//! The link opens when it is first needed and closes when the last provider
//! handle is freed, so that a serial port is free for other programs.
//!
//! The PIN is kept for the life of the process, as Windows' smart card
//! provider keeps it: programs such as certreq free the provider and open
//! it again several times in one task, and would otherwise ask each time.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use baohsm_link::{self as transport, Device, Link, Wiped};
use baohsm_proto::message::{
    ErrorCode, KeyKind, MAX_OBJECT_LABEL_LEN, MAX_PIN_LEN, MIN_PIN_LEN, ObjectInfo, Request,
    Response, Role, Usage,
};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Cryptography::{
    NCRYPT_IMPL_HARDWARE_FLAG, NCRYPT_SILENT_FLAG, NCRYPT_UI_PROTECT_KEY_FLAG,
};
use windows_sys::core::HRESULT;
use zeroize::Zeroizing;

use crate::alg::{self, Described, Spec};
use crate::ffi::{self, Result, UiPolicy};
use crate::prompt::{self, Answer};

pub type Handle = usize;

/// Length of the identifier (`CKA_ID` in PKCS#11) a new key gets, drawn
/// from the device's generator.
const KEY_ID_LEN: u16 = 16;

pub struct Ksp {
    next: Handle,
    /// Each provider handle, with what the program said about prompting.
    providers: BTreeMap<Handle, Ui>,
    keys: BTreeMap<Handle, Key>,
    session: Session,
}

struct Key {
    provider: Handle,
    name: String,
    state: KeyState,
    /// What the program said about prompting for this key, which goes
    /// before what it said for the provider.
    ui: Ui,
}

/// What the program says about asking the user for the PIN.
#[derive(Clone, Default)]
pub struct Ui {
    /// The program's window, to own the dialog. Zero for none.
    window: isize,
    /// What the program says it is doing, to show in the dialog.
    context: Option<String>,
    /// From a new key's UI policy: the dialog's title, and what the
    /// program calls the key and says of it.
    title: Option<String>,
    friendly_name: Option<String>,
    description: Option<String>,
}

enum KeyState {
    /// Made by `CreatePersistedKey` and not yet by `FinalizeKey`.
    Pending {
        spec: Spec,
        usage: Option<u32>,
        overwrite: bool,
    },
    Stored(ObjectInfo),
    Deleted,
}

static KSP: Mutex<Ksp> = Mutex::new(Ksp::new());

/// The provider's state. An entry point that panicked left it as it was;
/// the link, which it may have left mid-exchange, is dropped by
/// [`link_lost`].
pub fn ksp() -> MutexGuard<'static, Ksp> {
    KSP.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Drops the link after a panic, as if it had failed.
pub fn link_lost() {
    ksp().session.lost();
}

impl Ksp {
    const fn new() -> Self {
        Self {
            next: 1,
            providers: BTreeMap::new(),
            keys: BTreeMap::new(),
            session: Session::new(),
        }
    }

    fn handle(&mut self) -> Handle {
        let handle = self.next;
        self.next += 1;
        handle
    }

    pub fn open_provider(&mut self) -> Handle {
        let handle = self.handle();
        self.providers.insert(handle, Ui::default());
        handle
    }

    pub fn check_provider(&self, provider: Handle) -> Result<()> {
        if self.providers.contains_key(&provider) {
            Ok(())
        } else {
            Err(NTE_INVALID_HANDLE)
        }
    }

    pub fn free_provider(&mut self, provider: Handle) -> Result<()> {
        if self.providers.remove(&provider).is_none() {
            return Err(NTE_INVALID_HANDLE);
        }
        self.keys.retain(|_, key| key.provider != provider);
        if self.providers.is_empty() {
            self.session.close();
        }
        Ok(())
    }

    fn key(&self, provider: Handle, key: Handle) -> Result<&Key> {
        self.check_provider(provider)?;
        self.keys
            .get(&key)
            .filter(|found| found.provider == provider)
            .ok_or(NTE_INVALID_HANDLE)
    }

    fn key_mut(&mut self, provider: Handle, key: Handle) -> Result<&mut Key> {
        self.key(provider, key)?;
        self.keys.get_mut(&key).ok_or(NTE_INVALID_HANDLE)
    }

    /// How a call may prompt: `None` when the program said it must not,
    /// with `NCRYPT_SILENT_FLAG`.
    fn ui(&self, provider: Handle, key: Option<Handle>, flags: u32) -> Result<Option<Ui>> {
        let mut ui = self
            .providers
            .get(&provider)
            .ok_or(NTE_INVALID_HANDLE)?
            .clone();
        if let Some(key) = key {
            let own = &self.key(provider, key)?.ui;
            if own.window != 0 {
                ui.window = own.window;
            }
            if own.context.is_some() {
                ui.context.clone_from(&own.context);
            }
            // Only a key has a UI policy.
            ui.title.clone_from(&own.title);
            ui.friendly_name.clone_from(&own.friendly_name);
            ui.description.clone_from(&own.description);
        }
        Ok((flags & NCRYPT_SILENT_FLAG == 0).then_some(ui))
    }

    pub fn free_key(&mut self, provider: Handle, key: Handle) -> Result<()> {
        self.key(provider, key)?;
        self.keys.remove(&key);
        Ok(())
    }

    /// Opens the key with this name.
    pub fn open_key(&mut self, provider: Handle, name: &str, flags: u32) -> Result<Handle> {
        let ui = self.ui(provider, None, flags)?;
        let info = match self.session.named(name, ui.as_ref())?.as_slice() {
            [info] => info.clone(),
            // Two keys under one name could be told apart only by guessing,
            // and the wrong one would sign.
            _ => return Err(NTE_BAD_KEYSET),
        };
        let handle = self.handle();
        self.keys.insert(
            handle,
            Key {
                provider,
                name: name.into(),
                state: KeyState::Stored(info),
                ui: Ui::default(),
            },
        );
        Ok(handle)
    }

    /// Starts a key. The device makes it at `FinalizeKey`, after the
    /// program has set its properties.
    pub fn create_key(
        &mut self,
        provider: Handle,
        algorithm: &str,
        name: String,
        overwrite: bool,
    ) -> Result<Handle> {
        self.check_provider(provider)?;
        let spec = Spec::new(algorithm)?;
        if name.is_empty() || name.len() > MAX_OBJECT_LABEL_LEN {
            return Err(NTE_INVALID_PARAMETER);
        }
        let handle = self.handle();
        self.keys.insert(
            handle,
            Key {
                provider,
                name,
                state: KeyState::Pending {
                    spec,
                    usage: None,
                    overwrite,
                },
                ui: Ui::default(),
            },
        );
        Ok(handle)
    }

    /// Makes a started key on the device. A key of the same name is
    /// replaced only if the program said to overwrite, and only once the
    /// new one exists.
    pub fn finalize(&mut self, provider: Handle, key: Handle, flags: u32) -> Result<()> {
        let ui = self.ui(provider, Some(key), flags)?;
        let ui = ui.as_ref();
        let found = self.key(provider, key)?;
        let KeyState::Pending {
            spec,
            usage,
            overwrite,
        } = found.state
        else {
            return Err(NTE_BAD_KEY_STATE);
        };
        let name = found.name.clone();
        let kind = spec.kind()?;
        let usage = alg::usage(kind, usage)?;
        let existing = self.session.named(&name, ui)?;
        if !existing.is_empty() && !overwrite {
            return Err(NTE_EXISTS);
        }
        let info = self.session.generate(kind, &name, usage, ui)?;
        self.key_mut(provider, key)?.state = KeyState::Stored(info);
        for old in existing {
            self.session.destroy(old.handle, ui)?;
        }
        Ok(())
    }

    pub fn delete_key(&mut self, provider: Handle, key: Handle, flags: u32) -> Result<()> {
        let ui = self.ui(provider, Some(key), flags)?;
        if let KeyState::Stored(info) = &self.key(provider, key)?.state {
            let handle = info.handle;
            self.session.destroy(handle, ui.as_ref())?;
        }
        self.key_mut(provider, key)?.state = KeyState::Deleted;
        Ok(())
    }

    /// A made key's description. Its public half is all the provider holds.
    pub fn stored(&self, provider: Handle, key: Handle) -> Result<ObjectInfo> {
        match &self.key(provider, key)?.state {
            KeyState::Stored(info) => Ok(info.clone()),
            KeyState::Pending { .. } => Err(NTE_BAD_KEY_STATE),
            KeyState::Deleted => Err(NTE_BAD_KEYSET),
        }
    }

    /// Runs a private-key operation on the device. The answer may be
    /// plaintext, so it is zeroed when dropped.
    pub fn operate(
        &mut self,
        provider: Handle,
        key: Handle,
        request: Request,
        flags: u32,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.stored(provider, key)?;
        let ui = self.ui(provider, Some(key), flags)?;
        // A decryption's ciphertext is not secret, but a request is zeroed
        // all the same.
        match self.session.user_call(&Wiped(request), ui.as_ref())? {
            Response::Data(data) => Ok(Zeroizing::new(data)),
            Response::Error(code) => Err(error(code)),
            _ => Err(NTE_INTERNAL_ERROR),
        }
    }

    /// The key after the one whose device handle is `after`, for
    /// `EnumKeys`. Keys without a name cannot be opened, so are skipped.
    pub fn next_key(
        &mut self,
        provider: Handle,
        after: Option<u32>,
        flags: u32,
    ) -> Result<ObjectInfo> {
        let ui = self.ui(provider, None, flags)?;
        let mut keys = self.session.keys(ui.as_ref())?;
        keys.sort_by_key(|info| info.handle);
        keys.into_iter()
            .filter(|info| !info.label.is_empty())
            .find(|info| after.is_none_or(|after| info.handle > after))
            .ok_or(NTE_NO_MORE_ITEMS)
    }

    pub fn provider_property(&self, provider: Handle, property: &str) -> Result<Vec<u8>> {
        self.check_provider(provider)?;
        Ok(match property {
            "Name" => ffi::wide_bytes(crate::PROVIDER_NAME),
            "Impl Type" => ffi::dword_bytes(NCRYPT_IMPL_HARDWARE_FLAG),
            "Version" => ffi::dword_bytes(version()),
            "Max Name Length" => ffi::dword_bytes(MAX_OBJECT_LABEL_LEN as u32),
            _ => return Err(NTE_NOT_SUPPORTED),
        })
    }

    pub fn key_property(&self, provider: Handle, key: Handle, property: &str) -> Result<Vec<u8>> {
        let found = self.key(provider, key)?;
        let described = match &found.state {
            KeyState::Stored(info) => Described::Stored(info),
            KeyState::Pending { spec, usage, .. } => Described::Pending {
                spec: *spec,
                usage: *usage,
            },
            KeyState::Deleted => return Err(NTE_BAD_KEYSET),
        };
        Ok(match property {
            "Name" | "Unique Name" => ffi::wide_bytes(&found.name),
            "Impl Type" => ffi::dword_bytes(NCRYPT_IMPL_HARDWARE_FLAG),
            // The private half never leaves the device.
            "Export Policy" => ffi::dword_bytes(0),
            "Key Type" => ffi::dword_bytes(0),
            // Every key needs the PIN before it is used.
            "UI Policy" => ffi::ui_policy_bytes(NCRYPT_UI_PROTECT_KEY_FLAG),
            _ => alg::key_property(described, property)?,
        })
    }

    pub fn set_provider_property(
        &mut self,
        provider: Handle,
        property: &str,
        value: &[u8],
    ) -> Result<()> {
        self.set_common_property(provider, None, property, value)
    }

    /// Properties a provider and a key take alike.
    fn set_common_property(
        &mut self,
        provider: Handle,
        key: Option<Handle>,
        property: &str,
        value: &[u8],
    ) -> Result<()> {
        let ui = match key {
            Some(key) => &mut self.key_mut(provider, key)?.ui,
            None => self
                .providers
                .get_mut(&provider)
                .ok_or(NTE_INVALID_HANDLE)?,
        };
        match property {
            "SmartCardPin" => {
                let pin = ffi::wide_value(value)?;
                if pin.is_empty() {
                    return Err(NTE_INVALID_PARAMETER);
                }
                self.session
                    .set_pin(Zeroizing::new(pin.as_bytes().to_vec()))
            }
            "HWND Handle" => {
                ui.window = window(value)?;
                Ok(())
            }
            "Use Context" => {
                ui.context = Some(ffi::wide_value(value)?.to_string());
                Ok(())
            }
            _ => Err(NTE_NOT_SUPPORTED),
        }
    }

    pub fn set_key_property(
        &mut self,
        provider: Handle,
        key: Handle,
        property: &str,
        value: &[u8],
    ) -> Result<()> {
        if property == "UI Policy" {
            return self.set_ui_policy(provider, key, ffi::ui_policy(value)?);
        }
        let found = self.key_mut(provider, key)?;
        let KeyState::Pending { spec, usage, .. } = &mut found.state else {
            return self.set_common_property(provider, Some(key), property, value);
        };
        match property {
            "Length" => spec.set_bits(ffi::dword(value)?),
            "ECCCurveName" => spec.set_curve(&ffi::wide_value(value)?),
            "ParameterSetName" => spec.set_parameter_set(&ffi::wide_value(value)?),
            "Key Usage" => {
                *usage = Some(ffi::dword(value)?);
                Ok(())
            }
            // Only "never" is offered.
            "Export Policy" => match ffi::dword(value)? {
                0 => Ok(()),
                _ => Err(NTE_NOT_SUPPORTED),
            },
            _ => self.set_common_property(provider, Some(key), property, value),
        }
    }

    /// Takes the UI policy a new key is asked to have, as the certificate
    /// enrolment wizard sets on every key it makes. Asking the user before
    /// the key is used, `NCRYPT_UI_PROTECT_KEY_FLAG`, the device does
    /// already: no key is used without the PIN. Asking at every use, or
    /// another way of asking, it cannot promise, since the PIN is kept for
    /// the process. The policy's title and words about the key go in the
    /// PIN dialog for as long as the program holds the key.
    fn set_ui_policy(&mut self, provider: Handle, key: Handle, policy: UiPolicy) -> Result<()> {
        let found = self.key_mut(provider, key)?;
        if !matches!(found.state, KeyState::Pending { .. }) {
            return Err(NTE_NOT_SUPPORTED);
        }
        match (policy.version, policy.flags & !NCRYPT_UI_PROTECT_KEY_FLAG) {
            (1, 0) => {}
            (1, _) => return Err(NTE_NOT_SUPPORTED),
            _ => return Err(NTE_INVALID_PARAMETER),
        }
        found.ui.title = policy.title;
        found.ui.friendly_name = policy.friendly_name;
        found.ui.description = policy.description;
        Ok(())
    }
}

/// A window handle, as the `HWND Handle` property gives one.
fn window(value: &[u8]) -> Result<isize> {
    match value.len() {
        8 => Ok(i64::from_le_bytes(value.try_into().map_err(|_| NTE_INVALID_PARAMETER)?) as isize),
        4 => Ok(i32::from_le_bytes(value.try_into().map_err(|_| NTE_INVALID_PARAMETER)?) as isize),
        _ => Err(NTE_INVALID_PARAMETER),
    }
}

/// Shown in the dialog when the PIN typed was not taken.
const WRONG_PIN: &str = "That PIN was wrong. Too many wrong PINs lock the token.";
const PIN_LENGTH: &str = "A PIN is 6 to 64 characters.";

/// The provider's version, as CNG gives one: major in the high word.
fn version() -> u32 {
    let part = |text: &str| text.parse::<u32>().unwrap_or(0);
    part(env!("CARGO_PKG_VERSION_MAJOR")) << 16 | part(env!("CARGO_PKG_VERSION_MINOR"))
}

/// The link to the device, and the user's login on it.
struct Session {
    link: Option<Link>,
    logged_in: bool,
    /// The PIN the program gave or the user typed, zeroed when dropped,
    /// kept to log in again when the link is opened again. Forgotten only
    /// when it turns out wrong.
    pin: Option<Zeroizing<Vec<u8>>>,
}

impl Session {
    const fn new() -> Self {
        Self {
            link: None,
            logged_in: false,
            pin: None,
        }
    }

    fn call(&mut self, request: &Request) -> Result<Response> {
        let encoded = transport::encode(request).ok_or(NTE_INVALID_PARAMETER)?;
        let link = match &mut self.link {
            Some(link) => link,
            empty => {
                let device = Device::from_env().map_err(|_| NTE_DEVICE_NOT_READY)?;
                self.logged_in = false;
                empty.insert(device.connect().map_err(|_| NTE_DEVICE_NOT_READY)?)
            }
        };
        transport::call(link, &encoded).map_err(|_| {
            self.lost();
            NTE_DEVICE_NOT_READY
        })
    }

    /// Forgets a link that failed, or that a panic left mid-exchange.
    fn lost(&mut self) {
        if let Some(link) = self.link.take() {
            link.abandon();
        }
        self.logged_in = false;
    }

    /// Closes the link, which ends the login on the device. The PIN is
    /// kept, to log in again without asking.
    fn close(&mut self) {
        if let Some(link) = self.link.take() {
            let _ = link.close();
        }
        self.logged_in = false;
    }

    /// Logs in with the PIN kept, or else one the user types, asking again
    /// while it is wrong. `ui` is `None` when the program said not to ask.
    fn login(&mut self, ui: Option<&Ui>) -> Result<()> {
        if self.logged_in && self.link.is_some() {
            return Ok(());
        }
        if let Some(pin) = self.pin.clone() {
            match self.try_login(&pin) {
                // The PIN was changed since: ask for the new one.
                Err(SCARD_W_WRONG_CHV) if ui.is_some() => {}
                result => return result,
            }
        }
        let ui = ui.ok_or(NTE_SILENT_CONTEXT)?;
        let mut warning = None;
        loop {
            let request = prompt::Request {
                context: ui.context.as_deref(),
                title: ui.title.as_deref(),
                friendly_name: ui.friendly_name.as_deref(),
                description: ui.description.as_deref(),
                warning,
                window: ui.window,
            };
            let typed = match prompt::ask(&request) {
                Answer::Pin(pin) => pin,
                Answer::Cancelled => return Err(SCARD_W_CANCELLED_BY_USER),
                Answer::Unavailable => return Err(SCARD_W_CARD_NOT_AUTHENTICATED),
            };
            // A PIN the device would refuse unread is not sent, so the
            // device does not count it.
            if !(MIN_PIN_LEN..=MAX_PIN_LEN).contains(&typed.len()) {
                warning = Some(PIN_LENGTH);
                continue;
            }
            let pin = Zeroizing::new(typed.as_bytes().to_vec());
            match self.try_login(&pin) {
                Ok(()) => {
                    self.pin = Some(pin);
                    return Ok(());
                }
                Err(SCARD_W_WRONG_CHV) => warning = Some(WRONG_PIN),
                Err(other) => return Err(other),
            }
        }
    }

    /// Logs in with one PIN. A PIN kept is forgotten if it is refused.
    fn try_login(&mut self, pin: &[u8]) -> Result<()> {
        let request = Wiped(Request::Login {
            role: Role::User,
            pin: pin.to_vec(),
        });
        match self.call(&request)? {
            Response::Ok | Response::Error(ErrorCode::AlreadyLoggedIn) => {
                self.logged_in = true;
                Ok(())
            }
            Response::Error(code) => {
                if matches!(
                    code,
                    ErrorCode::PinIncorrect | ErrorCode::PinLocked | ErrorCode::PinLength
                ) {
                    self.pin = None;
                }
                Err(error(code))
            }
            _ => Err(NTE_INTERNAL_ERROR),
        }
    }

    /// Logs in with a PIN the program gives, ending any login before.
    fn set_pin(&mut self, pin: Zeroizing<Vec<u8>>) -> Result<()> {
        if self.logged_in {
            self.call(&Request::Logout)?;
            self.logged_in = false;
        }
        self.try_login(&pin)?;
        self.pin = Some(pin);
        Ok(())
    }

    /// Sends a request that needs the user. A device that has forgotten the
    /// login, as one that was reset does, is logged in again.
    fn user_call(&mut self, request: &Request, ui: Option<&Ui>) -> Result<Response> {
        self.login(ui)?;
        match self.call(request)? {
            Response::Error(ErrorCode::NotLoggedIn) => {
                self.logged_in = false;
                self.login(ui)?;
                self.call(request)
            }
            response => Ok(response),
        }
    }

    /// Every key the provider offers.
    fn keys(&mut self, ui: Option<&Ui>) -> Result<Vec<ObjectInfo>> {
        let handles = match self.user_call(&Request::ListObjects, ui)? {
            Response::ObjectHandles(handles) => handles,
            Response::Error(code) => return Err(error(code)),
            _ => return Err(NTE_INTERNAL_ERROR),
        };
        let mut keys = Vec::new();
        for handle in handles {
            match self.user_call(&Request::GetObject { handle }, ui)? {
                Response::Object(info) if alg::algorithm(info.kind).is_some() => keys.push(info),
                // Destroyed since the list was made.
                Response::Object(_) | Response::Error(ErrorCode::ObjectNotFound) => {}
                Response::Error(code) => return Err(error(code)),
                _ => return Err(NTE_INTERNAL_ERROR),
            }
        }
        Ok(keys)
    }

    fn named(&mut self, name: &str, ui: Option<&Ui>) -> Result<Vec<ObjectInfo>> {
        let mut keys = self.keys(ui)?;
        keys.retain(|info| info.label == name);
        Ok(keys)
    }

    fn generate(
        &mut self,
        kind: KeyKind,
        name: &str,
        usage: Usage,
        ui: Option<&Ui>,
    ) -> Result<ObjectInfo> {
        let key_id = match self.user_call(&Request::GetRandom { len: KEY_ID_LEN }, ui)? {
            Response::Random(bytes) => bytes,
            Response::Error(code) => return Err(error(code)),
            _ => return Err(NTE_INTERNAL_ERROR),
        };
        let request = Request::GenerateKey {
            kind,
            label: name.into(),
            key_id,
            usage,
        };
        match self.user_call(&request, ui)? {
            Response::Object(info) => Ok(info),
            Response::Error(code) => Err(error(code)),
            _ => Err(NTE_INTERNAL_ERROR),
        }
    }

    fn destroy(&mut self, handle: u32, ui: Option<&Ui>) -> Result<()> {
        match self.user_call(&Request::DestroyObject { handle }, ui)? {
            Response::Ok => Ok(()),
            Response::Error(code) => Err(error(code)),
            _ => Err(NTE_INTERNAL_ERROR),
        }
    }
}

/// What CNG calls the device's error. A wrong or locked PIN is reported as
/// a smart card's is, which programs know to tell the user about.
fn error(code: ErrorCode) -> HRESULT {
    match code {
        ErrorCode::PinIncorrect | ErrorCode::PinLength => SCARD_W_WRONG_CHV,
        ErrorCode::PinLocked => SCARD_W_CHV_BLOCKED,
        ErrorCode::NotLoggedIn => SCARD_W_CARD_NOT_AUTHENTICATED,
        ErrorCode::TokenNotInitialized | ErrorCode::UserPinNotSet => NTE_DEVICE_NOT_READY,
        ErrorCode::ObjectNotFound => NTE_BAD_KEYSET,
        ErrorCode::StorageFull => NTE_TOKEN_KEYSET_STORAGE_FULL,
        ErrorCode::KeyTypeMismatch => NTE_BAD_KEY,
        ErrorCode::KeyNotPermitted => NTE_PERM,
        ErrorCode::DecryptFailed => NTE_BAD_DATA,
        ErrorCode::InvalidArgument | ErrorCode::Malformed => NTE_INVALID_PARAMETER,
        ErrorCode::Unsupported => NTE_NOT_SUPPORTED,
        _ => NTE_INTERNAL_ERROR,
    }
}
