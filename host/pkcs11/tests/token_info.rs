//! Drives the module the way an application does: through the function list.
//!
//! One test function, because the module holds process-wide state and the
//! socket path comes from the environment.

use std::os::unix::net::UnixListener;
use std::ptr;
use std::thread;

use baohsm_core::Hsm;
use baohsm_emu::{EmuPlatform, MODEL, SERIAL, serve};
use baohsm_pkcs11::{C_GetFunctionList, SLOT_ID};
use cryptoki_sys::*;

fn text(field: &[u8]) -> &str {
    std::str::from_utf8(field).unwrap().trim_end()
}

#[test]
fn reports_the_emulated_token() {
    let path = std::env::temp_dir().join(format!("baohsm-{}-pkcs11.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    std::env::set_var("BAOHSM_SOCKET", &path);

    let mut list_ptr: *mut CK_FUNCTION_LIST = ptr::null_mut();
    assert_eq!(unsafe { C_GetFunctionList(&mut list_ptr) }, CKR_OK);
    let list = unsafe { &*list_ptr };
    assert_eq!((list.version.major, list.version.minor), (2, 40));

    let get_slot_list = list.C_GetSlotList.unwrap();
    let get_token_info = list.C_GetTokenInfo.unwrap();
    let mut count: CK_ULONG = 0;

    // Nothing works before C_Initialize.
    assert_eq!(
        unsafe { get_slot_list(CK_TRUE, ptr::null_mut(), &mut count) },
        CKR_CRYPTOKI_NOT_INITIALIZED
    );
    assert_eq!(
        unsafe { list.C_Initialize.unwrap()(ptr::null_mut()) },
        CKR_OK
    );
    assert_eq!(
        unsafe { list.C_Initialize.unwrap()(ptr::null_mut()) },
        CKR_CRYPTOKI_ALREADY_INITIALIZED
    );

    // With no device listening the slot exists but holds no token.
    assert_eq!(
        unsafe { get_slot_list(CK_TRUE, ptr::null_mut(), &mut count) },
        CKR_OK
    );
    assert_eq!(count, 0);
    assert_eq!(
        unsafe { get_slot_list(CK_FALSE, ptr::null_mut(), &mut count) },
        CKR_OK
    );
    assert_eq!(count, 1);
    let mut token = CK_TOKEN_INFO::default();
    assert_eq!(
        unsafe { get_token_info(SLOT_ID, &mut token) },
        CKR_TOKEN_NOT_PRESENT
    );

    // Start the emulated device.
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        let mut hsm = Hsm::new(EmuPlatform::new().unwrap());
        serve(&listener, &mut hsm).unwrap();
    });

    // The two-call convention: ask for the count, then fetch.
    assert_eq!(
        unsafe { get_slot_list(CK_TRUE, ptr::null_mut(), &mut count) },
        CKR_OK
    );
    assert_eq!(count, 1);
    let mut slots = [CK_SLOT_ID::MAX; 1];
    count = 0;
    assert_eq!(
        unsafe { get_slot_list(CK_TRUE, slots.as_mut_ptr(), &mut count) },
        CKR_BUFFER_TOO_SMALL
    );
    assert_eq!(count, 1);
    assert_eq!(
        unsafe { get_slot_list(CK_TRUE, slots.as_mut_ptr(), &mut count) },
        CKR_OK
    );
    assert_eq!(slots, [SLOT_ID]);

    let mut slot = CK_SLOT_INFO::default();
    assert_eq!(
        unsafe { list.C_GetSlotInfo.unwrap()(SLOT_ID, &mut slot) },
        CKR_OK
    );
    assert_ne!(slot.flags & CKF_TOKEN_PRESENT, 0);
    assert_eq!(
        unsafe { list.C_GetSlotInfo.unwrap()(SLOT_ID + 1, &mut slot) },
        CKR_SLOT_ID_INVALID
    );

    assert_eq!(unsafe { get_token_info(SLOT_ID, &mut token) }, CKR_OK);
    assert_eq!(text(&token.label), "baohsm (developer)");
    assert_eq!(text(&token.manufacturerID), "baohsm");
    assert_eq!(text(&token.model), MODEL);
    assert_eq!(text(&token.serialNumber), SERIAL);
    assert_eq!(token.flags & CKF_TOKEN_INITIALIZED, 0);

    let mut info = CK_INFO::default();
    assert_eq!(unsafe { list.C_GetInfo.unwrap()(&mut info) }, CKR_OK);
    assert_eq!(text(&info.manufacturerID), "baohsm");

    assert_eq!(
        unsafe { list.C_GetMechanismList.unwrap()(SLOT_ID, ptr::null_mut(), &mut count) },
        CKR_OK
    );
    assert_eq!(count, 0);

    // Every function in the list is callable. Unimplemented ones say so.
    let mut session: CK_SESSION_HANDLE = 0;
    assert_eq!(
        unsafe {
            list.C_OpenSession.unwrap()(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &mut session,
            )
        },
        CKR_FUNCTION_NOT_SUPPORTED
    );

    assert_eq!(unsafe { list.C_Finalize.unwrap()(ptr::null_mut()) }, CKR_OK);
    assert_eq!(
        unsafe { list.C_Finalize.unwrap()(ptr::null_mut()) },
        CKR_CRYPTOKI_NOT_INITIALIZED
    );
    let _ = std::fs::remove_file(&path);
}
