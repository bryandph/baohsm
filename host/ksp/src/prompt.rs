//! Asking the user for the PIN, in a dialog of the provider's own.
//!
//! The dialog is built in memory, so the DLL carries no resources. It is
//! shown only where someone can see it: never in a service, whose window
//! station is not the user's.
//!
//! A DLL cannot rely on the program's manifest for the modern look of
//! Windows' controls, so the dialog asks for version 6 of the common
//! controls itself, while it is shown (see [`Themed`]).

use std::ffi::c_void;
use std::mem::size_of;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::{Mutex, PoisonError};

use baohsm_proto::message::MAX_PIN_LEN;
use windows_sys::Win32::Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, WPARAM};
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
    ACTCTXW, ActivateActCtx, CreateActCtxW, DeactivateActCtx, ReleaseActCtx,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use zeroize::Zeroizing;

use crate::ffi::wide;

/// What the prompt is asked.
pub struct Request<'a> {
    /// What the program says it is doing, if it said.
    pub context: Option<&'a str>,
    /// What the program asked the key's dialogs be titled, in its UI policy.
    pub title: Option<&'a str>,
    /// What the program calls the key, and says of it, in its UI policy.
    pub friendly_name: Option<&'a str>,
    pub description: Option<&'a str>,
    /// Why the last PIN was not taken, when there was one.
    pub warning: Option<&'a str>,
    /// The program's window, to own the dialog. Zero for none.
    pub window: isize,
}

/// What the prompt got.
pub enum Answer {
    Pin(Zeroizing<String>),
    Cancelled,
    /// Nobody can be asked: there is no desktop the user can see.
    Unavailable,
}

pub type Prompt = fn(&Request) -> Answer;

static PROMPT: Mutex<Prompt> = Mutex::new(dialog);

pub fn ask(request: &Request) -> Answer {
    let prompt = *PROMPT.lock().unwrap_or_else(PoisonError::into_inner);
    prompt(request)
}

/// Puts another prompt in the dialog's place, for tests, which cannot
/// type into a dialog. Returns the one it replaced.
pub fn replace(prompt: Prompt) -> Prompt {
    let mut current = PROMPT.lock().unwrap_or_else(PoisonError::into_inner);
    std::mem::replace(&mut current, prompt)
}

const MESSAGE: i32 = 100;
const WARNING: i32 = 101;
const PIN: i32 = 102;

/// The dialog's state, which its procedure reaches through the window.
struct State {
    message: Vec<u16>,
    warning: Vec<u16>,
    pin: Option<Zeroizing<String>>,
}

fn dialog(request: &Request) -> Answer {
    if !interactive() {
        return Answer::Unavailable;
    }
    let mut state = State {
        message: wide(&message(request)),
        warning: wide(request.warning.unwrap_or("")),
        pin: None,
    };
    let template = template(request.title.unwrap_or(TITLE));
    let owner = request.window as HWND;
    let _themed = Themed::new();
    // SAFETY: a window handle the program gave is checked before it is
    // used; the template is DWORD-aligned and complete; the state outlives
    // the dialog, which is modal.
    let result = unsafe {
        let owner = if !owner.is_null() && IsWindow(owner) != 0 {
            owner
        } else {
            ptr::null_mut()
        };
        DialogBoxIndirectParamW(
            crate::register::module().unwrap_or(ptr::null_mut()),
            template.as_ptr().cast(),
            owner,
            Some(procedure),
            ptr::addr_of_mut!(state) as LPARAM,
        )
    };
    match result {
        1 => state.pin.map_or(Answer::Cancelled, Answer::Pin),
        // The dialog could not be made.
        -1 => Answer::Unavailable,
        _ => Answer::Cancelled,
    }
}

/// The dialog's title when the program gave none.
const TITLE: &str = "baohsm";

/// What the dialog says: what it wants, what the program is doing, and
/// which key, as far as the program said.
fn message(request: &Request) -> String {
    let mut message = String::from("Enter the user PIN of the baohsm token.");
    if let Some(context) = request.context {
        message.push_str("\n\n");
        message.push_str(context);
    }
    match (request.friendly_name, request.description) {
        (Some(name), Some(description)) => {
            message.push_str(&format!("\n\nKey: {name}\n{description}"))
        }
        (Some(name), None) => message.push_str(&format!("\n\nKey: {name}")),
        (None, Some(description)) => message.push_str(&format!("\n\n{description}")),
        (None, None) => {}
    }
    message
}

// From WinBase.h; windows-sys has them in a module that is large to build.
const ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID: u32 = 0x0004;
const ACTCTX_FLAG_RESOURCE_NAME_VALID: u32 = 0x0008;
/// The manifest in shell32.dll that asks for version 6 of the common
/// controls. WinForms turns on visual styles the same way.
const SHELL32_MANIFEST: usize = 124;

/// Version 6 of the common controls, which draw in the current style, made
/// the ones this thread creates until it is dropped. Without it a dialog
/// in a program that did not ask for them looks as in Windows 2000.
struct Themed {
    context: HANDLE,
    cookie: usize,
}

impl Themed {
    /// `None` if the context cannot be made: the dialog is then plainer,
    /// but works the same.
    fn new() -> Option<Self> {
        let mut directory = vec![0u16; 1024];
        // SAFETY: the buffer holds the length given.
        let len = unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) };
        if len == 0 || len as usize >= directory.len() {
            return None;
        }
        directory.truncate(len as usize);
        let mut source = directory.clone();
        source.extend("\\shell32.dll".encode_utf16());
        source.push(0);
        directory.push(0);
        let request = ACTCTXW {
            cbSize: size_of::<ACTCTXW>() as u32,
            dwFlags: ACTCTX_FLAG_RESOURCE_NAME_VALID | ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID,
            lpSource: source.as_ptr(),
            lpAssemblyDirectory: directory.as_ptr(),
            // A resource named by number, as MAKEINTRESOURCE makes one.
            lpResourceName: SHELL32_MANIFEST as *const u16,
            ..ACTCTXW::default()
        };
        // SAFETY: the request and its strings outlive the call; a context
        // made is released if it cannot be activated, and else on drop.
        unsafe {
            let context = CreateActCtxW(&request);
            if context == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut cookie = 0;
            if ActivateActCtx(context, &mut cookie) == 0 {
                ReleaseActCtx(context);
                return None;
            }
            Some(Self { context, cookie })
        }
    }
}

impl Drop for Themed {
    fn drop(&mut self) {
        // SAFETY: activated on this thread by `new`, and not yet released.
        unsafe {
            DeactivateActCtx(0, self.cookie);
            ReleaseActCtx(self.context);
        }
    }
}

/// Whether this process's window station is one the user sees. A service's
/// is not, and a dialog there would wait for ever.
fn interactive() -> bool {
    let mut flags = USEROBJECTFLAGS {
        fInherit: 0,
        fReserved: 0,
        dwFlags: 0,
    };
    let mut needed = 0;
    // SAFETY: plain calls; the buffer is the size given.
    unsafe {
        let station = GetProcessWindowStation();
        !station.is_null()
            && GetUserObjectInformationW(
                station as _,
                UOI_FLAGS,
                ptr::addr_of_mut!(flags).cast::<c_void>(),
                size_of::<USEROBJECTFLAGS>() as u32,
                &mut needed,
            ) != 0
            && flags.dwFlags & WSF_VISIBLE as u32 != 0
    }
}

/// A dialog template, as `DialogBoxIndirectParamW` reads one.
struct Template(Vec<u8>);

impl Template {
    fn word(&mut self, value: u16) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn dword(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn text(&mut self, text: &str) {
        for unit in wide(text) {
            self.word(unit);
        }
    }

    /// One control. Controls start on a DWORD boundary.
    fn item(&mut self, style: u32, rect: [u16; 4], id: i32, class: u16, text: &str) {
        while !self.0.len().is_multiple_of(4) {
            self.0.push(0);
        }
        self.dword(style | WS_CHILD | WS_VISIBLE);
        self.dword(0);
        for value in rect {
            self.word(value);
        }
        self.word(id as u16);
        // A predefined class, by its atom.
        self.word(0xffff);
        self.word(class);
        self.text(text);
        // No creation data.
        self.word(0);
    }
}

// From WinUser.h. windows-sys has them in modules that are large to
// build for three numbers.
const SS_LEFT: u32 = 0x0000;
/// Shows `&` as it is: the program's text is not a menu label.
const SS_NOPREFIX: u32 = 0x0080;
const EM_LIMITTEXT: u32 = 0x00c5;
const EM_EMPTYUNDOBUFFER: u32 = 0x00cd;

const BUTTON: u16 = 0x0080;
const EDIT: u16 = 0x0081;
const STATIC: u16 = 0x0082;

/// The dialog, in dialog units: the message, a line for a warning, the
/// PIN, and the buttons. The message has room for the request, what the
/// program is doing and which key.
fn template(title: &str) -> Vec<u32> {
    let mut template = Template(Vec::new());
    template.dword(
        WS_POPUP
            | WS_CAPTION
            | WS_SYSMENU
            | (DS_MODALFRAME | DS_SETFONT | DS_CENTER | DS_SETFOREGROUND) as u32,
    );
    template.dword(0);
    // Controls, then position and size.
    template.word(5);
    for value in [0, 0, 220, 128] {
        template.word(value);
    }
    // No menu, the default class, the title, then the font.
    template.word(0);
    template.word(0);
    template.text(title);
    template.word(9);
    template.text("Segoe UI");
    template.item(SS_LEFT | SS_NOPREFIX, [7, 7, 206, 60], MESSAGE, STATIC, "");
    template.item(SS_LEFT, [7, 70, 206, 18], WARNING, STATIC, "");
    template.item(
        (ES_PASSWORD | ES_AUTOHSCROLL) as u32 | WS_BORDER | WS_TABSTOP,
        [7, 89, 206, 14],
        PIN,
        EDIT,
        "",
    );
    template.item(
        BS_DEFPUSHBUTTON as u32 | WS_TABSTOP,
        [109, 108, 50, 14],
        IDOK,
        BUTTON,
        "OK",
    );
    template.item(
        BS_PUSHBUTTON as u32 | WS_TABSTOP,
        [163, 108, 50, 14],
        IDCANCEL,
        BUTTON,
        "Cancel",
    );
    // Copied into u32s so that the template is DWORD-aligned.
    while !template.0.len().is_multiple_of(4) {
        template.0.push(0);
    }
    template
        .0
        .as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_le_bytes(*word))
        .collect()
}

unsafe extern "system" fn procedure(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: Windows calls this with the dialog's window, and the state
    // pointer `dialog` passed.
    let handled = panic::catch_unwind(AssertUnwindSafe(|| unsafe {
        handle(window, message, wparam, lparam)
    }));
    handled.unwrap_or_else(|_| {
        // SAFETY: the dialog's own window.
        unsafe { EndDialog(window, IDCANCEL as isize) };
        1
    })
}

unsafe fn handle(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> isize {
    // SAFETY: for the whole function: `window` is the dialog, and its user
    // data is the state `dialog` owns, set here first.
    unsafe {
        match message {
            WM_INITDIALOG => {
                SetWindowLongPtrW(window, GWLP_USERDATA, lparam);
                let state = &*(lparam as *const State);
                SetDlgItemTextW(window, MESSAGE, state.message.as_ptr());
                SetDlgItemTextW(window, WARNING, state.warning.as_ptr());
                SendDlgItemMessageW(window, PIN, EM_LIMITTEXT, MAX_PIN_LEN, 0);
                SetFocus(GetDlgItem(window, PIN));
                // Focus is set; the default would move it.
                0
            }
            WM_COMMAND => {
                let id = (wparam & 0xffff) as i32;
                if id != IDOK && id != IDCANCEL {
                    return 0;
                }
                let state = &mut *(GetWindowLongPtrW(window, GWLP_USERDATA) as *mut State);
                if id == IDOK {
                    state.pin = Some(read_pin(window));
                }
                // Leave nothing of the PIN in the control.
                SetDlgItemTextW(window, PIN, [0u16].as_ptr());
                SendDlgItemMessageW(window, PIN, EM_EMPTYUNDOBUFFER, 0, 0);
                EndDialog(window, id as isize);
                1
            }
            _ => 0,
        }
    }
}

/// The PIN typed, in buffers that are zeroed when dropped.
unsafe fn read_pin(window: HWND) -> Zeroizing<String> {
    let mut units = Zeroizing::new(vec![0u16; MAX_PIN_LEN + 1]);
    // SAFETY: the buffer holds the length given.
    let len = unsafe { GetDlgItemTextW(window, PIN, units.as_mut_ptr(), units.len() as i32) };
    let typed = &units[..(len as usize).min(MAX_PIN_LEN)];
    // Room for every character up front, so the string never moves and
    // leaves a copy behind.
    let mut pin = Zeroizing::new(String::with_capacity(4 * typed.len()));
    for unit in char::decode_utf16(typed.iter().copied()) {
        pin.push(unit.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    pin
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shows the dialog, for a person to look at:
    /// `cargo test -p baohsm-ksp -- --ignored the_dialog_shows`.
    #[test]
    #[ignore = "shows a dialog on the desktop"]
    fn the_dialog_shows() {
        let answer = dialog(&Request {
            context: Some("signtool is signing with the key \"release\"."),
            title: Some("Creating a key for R&D"),
            friendly_name: Some("Release signing"),
            description: Some("Signs the builds that ship."),
            warning: Some(WRONG_PIN_SAMPLE),
            window: 0,
        });
        match answer {
            Answer::Pin(pin) => println!("typed {} characters", pin.chars().count()),
            Answer::Cancelled => println!("cancelled"),
            Answer::Unavailable => println!("no desktop to show it on"),
        }
    }

    const WRONG_PIN_SAMPLE: &str = "That PIN was wrong. Too many wrong PINs lock the token.";

    #[test]
    fn the_template_is_whole_and_aligned() {
        let template = template("Creating a key");
        let bytes: Vec<u8> = template
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        // Five controls, and the title right after the header.
        assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), 5);
        let title: Vec<u16> = bytes[22..50]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        assert_eq!(String::from_utf16(&title).unwrap(), "Creating a key");
    }

    #[test]
    fn the_message_names_the_key_as_the_program_did() {
        let request = |friendly_name, description| Request {
            context: Some("Enrolling."),
            title: None,
            friendly_name,
            description,
            warning: None,
            window: 0,
        };
        let start = "Enter the user PIN of the baohsm token.\n\nEnrolling.";
        assert_eq!(message(&request(None, None)), start);
        assert_eq!(
            message(&request(Some("Mail"), Some("Signs mail."))),
            format!("{start}\n\nKey: Mail\nSigns mail.")
        );
        assert_eq!(
            message(&request(Some("Mail"), None)),
            format!("{start}\n\nKey: Mail")
        );
        assert_eq!(
            message(&request(None, Some("Signs mail."))),
            format!("{start}\n\nSigns mail.")
        );
    }
}
