//! Drives the module the way an application does: through the function list.
//!
//! One test function, because the module holds process-wide state and the
//! socket path comes from the environment.

use std::mem::size_of;
use std::os::unix::net::UnixListener;
use std::ptr;
use std::thread;

use baohsm_emu::{MODEL, SERIAL, new_hsm, serve};
use baohsm_pkcs11::{C_GetFunctionList, SLOT_ID};
use cryptoki_sys::*;

const SO_PIN: &[u8] = b"so-secret";
const USER_PIN: &[u8] = b"123456";

fn text(field: &[u8]) -> &str {
    std::str::from_utf8(field).unwrap().trim_end()
}

/// The function list, with helpers for the calls the test repeats.
struct Api(&'static CK_FUNCTION_LIST);

impl Api {
    fn open(&self, flags: CK_FLAGS) -> Result<CK_SESSION_HANDLE, CK_RV> {
        let mut handle = 0;
        let open = self.0.C_OpenSession.unwrap();
        match unsafe { open(SLOT_ID, flags, ptr::null_mut(), None, &mut handle) } {
            CKR_OK => Ok(handle),
            code => Err(code),
        }
    }

    fn login(&self, session: CK_SESSION_HANDLE, user: CK_USER_TYPE, pin: &[u8]) -> CK_RV {
        let login = self.0.C_Login.unwrap();
        unsafe {
            login(
                session,
                user,
                pin.as_ptr().cast_mut(),
                pin.len() as CK_ULONG,
            )
        }
    }

    fn logout(&self, session: CK_SESSION_HANDLE) -> CK_RV {
        unsafe { self.0.C_Logout.unwrap()(session) }
    }

    fn close(&self, session: CK_SESSION_HANDLE) -> CK_RV {
        unsafe { self.0.C_CloseSession.unwrap()(session) }
    }

    fn state(&self, session: CK_SESSION_HANDLE) -> Result<CK_STATE, CK_RV> {
        let mut info = CK_SESSION_INFO::default();
        match unsafe { self.0.C_GetSessionInfo.unwrap()(session, &mut info) } {
            CKR_OK => Ok(info.state),
            code => Err(code),
        }
    }

    fn token(&self) -> Result<CK_TOKEN_INFO, CK_RV> {
        let mut info = CK_TOKEN_INFO::default();
        match unsafe { self.0.C_GetTokenInfo.unwrap()(SLOT_ID, &mut info) } {
            CKR_OK => Ok(info),
            code => Err(code),
        }
    }

    fn init_token(&self, pin: &[u8], label: &str) -> CK_RV {
        let mut padded = [b' '; 32];
        padded[..label.len()].copy_from_slice(label.as_bytes());
        let init = self.0.C_InitToken.unwrap();
        unsafe {
            init(
                SLOT_ID,
                pin.as_ptr().cast_mut(),
                pin.len() as CK_ULONG,
                padded.as_mut_ptr(),
            )
        }
    }

    fn init_pin(&self, session: CK_SESSION_HANDLE, pin: &[u8]) -> CK_RV {
        let init = self.0.C_InitPIN.unwrap();
        unsafe { init(session, pin.as_ptr().cast_mut(), pin.len() as CK_ULONG) }
    }

    fn set_pin(&self, session: CK_SESSION_HANDLE, old: &[u8], new: &[u8]) -> CK_RV {
        let set = self.0.C_SetPIN.unwrap();
        unsafe {
            set(
                session,
                old.as_ptr().cast_mut(),
                old.len() as CK_ULONG,
                new.as_ptr().cast_mut(),
                new.len() as CK_ULONG,
            )
        }
    }
}

fn attr(kind: CK_ATTRIBUTE_TYPE, value: &[u8]) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE {
        type_: kind,
        pValue: value.as_ptr().cast_mut().cast(),
        ulValueLen: value.len() as CK_ULONG,
    }
}

impl Api {
    fn find(
        &self,
        session: CK_SESSION_HANDLE,
        template: &mut [CK_ATTRIBUTE],
    ) -> Vec<CK_OBJECT_HANDLE> {
        let list = self.0;
        let init = list.C_FindObjectsInit.unwrap();
        let count = template.len() as CK_ULONG;
        assert_eq!(
            unsafe { init(session, template.as_mut_ptr(), count) },
            CKR_OK
        );
        let mut found = Vec::new();
        // Two at a time, to exercise fetching in pieces.
        loop {
            let mut batch = [0; 2];
            let mut got = 0;
            let rv =
                unsafe { list.C_FindObjects.unwrap()(session, batch.as_mut_ptr(), 2, &mut got) };
            assert_eq!(rv, CKR_OK);
            found.extend_from_slice(&batch[..got as usize]);
            if got == 0 {
                break;
            }
        }
        assert_eq!(unsafe { list.C_FindObjectsFinal.unwrap()(session) }, CKR_OK);
        found
    }

    /// Reads one attribute with the two-call convention.
    fn get(
        &self,
        session: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        kind: CK_ATTRIBUTE_TYPE,
    ) -> Result<Vec<u8>, CK_RV> {
        let get = self.0.C_GetAttributeValue.unwrap();
        let mut attribute = attr(kind, &[]);
        attribute.pValue = ptr::null_mut();
        match unsafe { get(session, object, &mut attribute, 1) } {
            CKR_OK => {}
            code => return Err(code),
        }
        let mut value = vec![0u8; attribute.ulValueLen as usize];
        attribute.pValue = value.as_mut_ptr().cast();
        match unsafe { get(session, object, &mut attribute, 1) } {
            CKR_OK => Ok(value),
            code => Err(code),
        }
    }

    fn generate_aes(
        &self,
        session: CK_SESSION_HANDLE,
        label: &[u8],
    ) -> Result<CK_OBJECT_HANDLE, CK_RV> {
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_KEY_GEN,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        let len = (32 as CK_ULONG).to_ne_bytes();
        let mut template = [
            attr(CKA_TOKEN, &[CK_TRUE]),
            attr(CKA_VALUE_LEN, &len),
            attr(CKA_LABEL, label),
            attr(CKA_SENSITIVE, &[CK_TRUE]),
        ];
        let mut key = 0;
        let generate = self.0.C_GenerateKey.unwrap();
        match unsafe { generate(session, &mut mechanism, template.as_mut_ptr(), 4, &mut key) } {
            CKR_OK => Ok(key),
            code => Err(code),
        }
    }

    /// Generates a P-384 pair and returns the public and private handles.
    fn generate_pair(
        &self,
        session: CK_SESSION_HANDLE,
        label: &[u8],
    ) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), CK_RV> {
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_EC_KEY_PAIR_GEN,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        let curve = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
        let mut public = [
            attr(CKA_TOKEN, &[CK_TRUE]),
            attr(CKA_EC_PARAMS, &curve),
            attr(CKA_VERIFY, &[CK_TRUE]),
            attr(CKA_LABEL, label),
        ];
        let mut private = [
            attr(CKA_TOKEN, &[CK_TRUE]),
            attr(CKA_PRIVATE, &[CK_TRUE]),
            attr(CKA_SIGN, &[CK_TRUE]),
            attr(CKA_ID, &[0x01]),
        ];
        let (mut public_key, mut private_key) = (0, 0);
        let generate = self.0.C_GenerateKeyPair.unwrap();
        let rv = unsafe {
            generate(
                session,
                &mut mechanism,
                public.as_mut_ptr(),
                4,
                private.as_mut_ptr(),
                4,
                &mut public_key,
                &mut private_key,
            )
        };
        match rv {
            CKR_OK => Ok((public_key, private_key)),
            code => Err(code),
        }
    }
}

/// What the first PKCS#11 2.40 headers called `CK_GCM_PARAMS`.
#[repr(C)]
struct LegacyGcmParams {
    iv: *mut CK_BYTE,
    iv_len: CK_ULONG,
    aad: *mut CK_BYTE,
    aad_len: CK_ULONG,
    tag_bits: CK_ULONG,
}

impl Api {
    /// Sets up AES-GCM with a fixed nonce and additional data.
    fn crypt_init(
        &self,
        session: CK_SESSION_HANDLE,
        key: CK_OBJECT_HANDLE,
        decrypt: bool,
    ) -> CK_RV {
        let (mut nonce, mut aad) = ([9u8; 12], *b"context");
        let mut params = CK_GCM_PARAMS {
            pIv: nonce.as_mut_ptr(),
            ulIvLen: 12,
            ulIvBits: 96,
            pAAD: aad.as_mut_ptr(),
            ulAADLen: aad.len() as CK_ULONG,
            ulTagBits: 128,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: ptr::addr_of_mut!(params).cast(),
            ulParameterLen: size_of::<CK_GCM_PARAMS>() as CK_ULONG,
        };
        let init = if decrypt {
            self.0.C_DecryptInit.unwrap()
        } else {
            self.0.C_EncryptInit.unwrap()
        };
        unsafe { init(session, &mut mechanism, key) }
    }

    /// Runs the operation with the two-call convention.
    fn crypt(
        &self,
        session: CK_SESSION_HANDLE,
        input: &[u8],
        decrypt: bool,
    ) -> Result<Vec<u8>, CK_RV> {
        let run = if decrypt {
            self.0.C_Decrypt.unwrap()
        } else {
            self.0.C_Encrypt.unwrap()
        };
        let (data, len) = (input.as_ptr().cast_mut(), input.len() as CK_ULONG);
        let mut needed = 0;
        match unsafe { run(session, data, len, ptr::null_mut(), &mut needed) } {
            CKR_OK => {}
            code => return Err(code),
        }
        let mut output = vec![0u8; needed as usize + 1];
        // One byte short first: the operation must survive that.
        let mut available = needed.saturating_sub(1);
        if needed > 0 {
            let rv = unsafe { run(session, data, len, output.as_mut_ptr(), &mut available) };
            assert_eq!((rv, available), (CKR_BUFFER_TOO_SMALL, needed));
        }
        available = output.len() as CK_ULONG;
        match unsafe { run(session, data, len, output.as_mut_ptr(), &mut available) } {
            CKR_OK => {
                output.truncate(available as usize);
                Ok(output)
            }
            code => Err(code),
        }
    }

    /// The same as `crypt`, with the input given in three parts.
    fn crypt_parts(
        &self,
        session: CK_SESSION_HANDLE,
        input: &[u8],
        decrypt: bool,
    ) -> Result<Vec<u8>, CK_RV> {
        let (update, finish) = if decrypt {
            (
                self.0.C_DecryptUpdate.unwrap(),
                self.0.C_DecryptFinal.unwrap(),
            )
        } else {
            (
                self.0.C_EncryptUpdate.unwrap(),
                self.0.C_EncryptFinal.unwrap(),
            )
        };
        let cut = input.len().min(1024);
        for part in [&input[..cut], &[][..], &input[cut..]] {
            let mut scratch = [0u8; 16];
            let mut produced = scratch.len() as CK_ULONG;
            let (data, len) = (part.as_ptr().cast_mut(), part.len() as CK_ULONG);
            // Asking how much comes out takes nothing in.
            let mut query = 99;
            match unsafe { update(session, data, len, ptr::null_mut(), &mut query) } {
                CKR_OK => assert_eq!(query, 0),
                code => return Err(code),
            }
            match unsafe { update(session, data, len, scratch.as_mut_ptr(), &mut produced) } {
                CKR_OK => assert_eq!(produced, 0),
                code => return Err(code),
            }
        }
        let mut needed = 0;
        match unsafe { finish(session, ptr::null_mut(), &mut needed) } {
            CKR_OK => {}
            code => return Err(code),
        }
        let mut output = vec![0u8; needed as usize];
        match unsafe { finish(session, output.as_mut_ptr(), &mut needed) } {
            CKR_OK => {
                output.truncate(needed as usize);
                Ok(output)
            }
            code => Err(code),
        }
    }
}

/// Repeatable randomness for encrypting to the token in software.
struct TestRng(u64);

impl rsa::rand_core::TryRng for TestRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        use sha2::Digest;
        for chunk in dst.chunks_mut(32) {
            self.0 += 1;
            let block = sha2::Sha256::digest(self.0.to_le_bytes());
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for TestRng {}

const RO: CK_FLAGS = CKF_SERIAL_SESSION;
const RW: CK_FLAGS = CKF_SERIAL_SESSION | CKF_RW_SESSION;

#[test]
fn drives_the_emulated_token() {
    let path = std::env::temp_dir().join(format!("baohsm-{}-pkcs11.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    std::env::set_var("BAOHSM_SOCKET", &path);

    let mut list_ptr: *mut CK_FUNCTION_LIST = ptr::null_mut();
    assert_eq!(unsafe { C_GetFunctionList(&mut list_ptr) }, CKR_OK);
    let list: &'static CK_FUNCTION_LIST = unsafe { &*list_ptr };
    assert_eq!((list.version.major, list.version.minor), (2, 40));
    let api = Api(list);

    let get_slot_list = list.C_GetSlotList.unwrap();
    let mut count: CK_ULONG = 0;

    // Nothing works before C_Initialize.
    assert_eq!(
        unsafe { get_slot_list(CK_TRUE, ptr::null_mut(), &mut count) },
        CKR_CRYPTOKI_NOT_INITIALIZED
    );
    assert_eq!(api.open(RW), Err(CKR_CRYPTOKI_NOT_INITIALIZED));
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
    assert_eq!(api.token().err(), Some(CKR_TOKEN_NOT_PRESENT));
    assert_eq!(api.open(RW), Err(CKR_TOKEN_NOT_PRESENT));

    // Start the emulated device.
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        let mut hsm = new_hsm().unwrap();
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

    // A fresh token: no label, nothing initialised, marked as a developer
    // device.
    let token = api.token().unwrap();
    assert_eq!(text(&token.label), "");
    assert_eq!(text(&token.manufacturerID), "baohsm");
    assert_eq!(text(&token.model), format!("{MODEL} (dev)"));
    assert_eq!(text(&token.serialNumber), SERIAL);
    assert_eq!(
        token.flags & (CKF_TOKEN_INITIALIZED | CKF_USER_PIN_INITIALIZED),
        0
    );

    let mut info = CK_INFO::default();
    assert_eq!(unsafe { list.C_GetInfo.unwrap()(&mut info) }, CKR_OK);
    assert_eq!(text(&info.manufacturerID), "baohsm");

    assert_eq!(
        unsafe { list.C_GetMechanismList.unwrap()(SLOT_ID, ptr::null_mut(), &mut count) },
        CKR_OK
    );
    assert_eq!(count, 23);

    // Sessions work on a fresh token, but nobody can log in.
    let session = api.open(RW).unwrap();
    assert_eq!(api.state(session), Ok(CKS_RW_PUBLIC_SESSION));
    assert_eq!(
        api.login(session, CKU_USER, USER_PIN),
        CKR_USER_PIN_NOT_INITIALIZED
    );
    assert_eq!(
        api.open(CKF_RW_SESSION),
        Err(CKR_SESSION_PARALLEL_NOT_SUPPORTED)
    );
    // A token cannot be initialised under an open session.
    assert_eq!(api.init_token(SO_PIN, "test token"), CKR_SESSION_EXISTS);
    assert_eq!(api.close(session), CKR_OK);
    assert_eq!(api.close(session), CKR_SESSION_HANDLE_INVALID);
    assert_eq!(api.state(session), Err(CKR_SESSION_HANDLE_INVALID));

    // Initialise the token.
    assert_eq!(api.init_token(b"short", "test token"), CKR_PIN_LEN_RANGE);
    assert_eq!(api.init_token(SO_PIN, "test token"), CKR_OK);
    let token = api.token().unwrap();
    assert_eq!(text(&token.label), "test token");
    assert_ne!(token.flags & CKF_TOKEN_INITIALIZED, 0);
    assert_eq!(token.flags & CKF_USER_PIN_INITIALIZED, 0);

    // The security officer sets the user PIN. They need a read-write session
    // with no read-only session beside it.
    let read_only = api.open(RO).unwrap();
    let session = api.open(RW).unwrap();
    assert_eq!(
        api.login(session, CKU_SO, SO_PIN),
        CKR_SESSION_READ_ONLY_EXISTS
    );
    assert_eq!(api.close(read_only), CKR_OK);
    assert_eq!(api.init_pin(session, USER_PIN), CKR_USER_NOT_LOGGED_IN);
    assert_eq!(
        api.login(session, CKU_SO, b"not-the-pin"),
        CKR_PIN_INCORRECT
    );
    assert_eq!(api.login(session, CKU_SO, SO_PIN), CKR_OK);
    assert_eq!(api.state(session), Ok(CKS_RW_SO_FUNCTIONS));
    assert_eq!(api.open(RO), Err(CKR_SESSION_READ_WRITE_SO_EXISTS));
    assert_eq!(
        api.login(session, CKU_SO, SO_PIN),
        CKR_USER_ALREADY_LOGGED_IN
    );
    assert_eq!(
        api.login(session, CKU_USER, USER_PIN),
        CKR_USER_ANOTHER_ALREADY_LOGGED_IN
    );
    assert_eq!(api.init_pin(session, b"123"), CKR_PIN_LEN_RANGE);
    assert_eq!(api.init_pin(session, USER_PIN), CKR_OK);
    assert_eq!(api.logout(session), CKR_OK);
    assert_eq!(api.logout(session), CKR_USER_NOT_LOGGED_IN);
    assert_ne!(api.token().unwrap().flags & CKF_USER_PIN_INITIALIZED, 0);

    // The user logs in. The login covers every session of the application.
    let second = api.open(RO).unwrap();
    assert_eq!(api.login(session, 99, USER_PIN), CKR_USER_TYPE_INVALID);
    assert_eq!(
        api.login(session, CKU_USER, b"wrong-pin"),
        CKR_PIN_INCORRECT
    );
    assert_eq!(api.login(session, CKU_USER, b"1"), CKR_PIN_INCORRECT);
    assert_eq!(api.login(session, CKU_USER, USER_PIN), CKR_OK);
    assert_eq!(api.state(session), Ok(CKS_RW_USER_FUNCTIONS));
    assert_eq!(api.state(second), Ok(CKS_RO_USER_FUNCTIONS));
    let token = api.token().unwrap();
    assert_eq!((token.ulSessionCount, token.ulRwSessionCount), (2, 1));

    // Random bytes, more than one device request can carry.
    let mut random = [0u8; 3000];
    let generate = list.C_GenerateRandom.unwrap();
    assert_eq!(
        unsafe { generate(session, random.as_mut_ptr(), 3000) },
        CKR_OK
    );
    assert!(random[..1024].iter().any(|&b| b != 0));
    assert!(random[2048..].iter().any(|&b| b != 0));
    assert_eq!(
        unsafe { generate(0, random.as_mut_ptr(), 16) },
        CKR_SESSION_HANDLE_INVALID
    );

    // Changing the PIN needs a read-write session and the old PIN.
    assert_eq!(
        api.set_pin(second, USER_PIN, b"abcdef"),
        CKR_SESSION_READ_ONLY
    );
    assert_eq!(
        api.set_pin(session, b"wrong-pin", b"abcdef"),
        CKR_PIN_INCORRECT
    );
    assert_eq!(api.set_pin(session, USER_PIN, b"abc"), CKR_PIN_LEN_RANGE);
    assert_eq!(api.set_pin(session, USER_PIN, b"abcdef"), CKR_OK);

    // Generate keys. That needs a read-write session.
    assert_eq!(
        api.generate_aes(second, b"seal"),
        Err(CKR_SESSION_READ_ONLY)
    );
    let aes = api.generate_aes(session, b"seal").unwrap();
    let (public, private) = api.generate_pair(session, b"ca").unwrap();

    // Encrypt and decrypt with AES-GCM. A read-only session is enough.
    assert_eq!(
        api.crypt(second, b"data", false),
        Err(CKR_OPERATION_NOT_INITIALIZED)
    );
    assert_eq!(api.crypt_init(second, aes, false), CKR_OK);
    assert_eq!(api.crypt_init(second, aes, false), CKR_OPERATION_ACTIVE);
    // A decryption was not what was set up.
    assert_eq!(
        api.crypt(second, b"data", true),
        Err(CKR_OPERATION_NOT_INITIALIZED)
    );
    let sealed = api.crypt(second, b"root key", false).unwrap();
    assert_eq!(sealed.len(), 8 + 16);
    assert_ne!(&sealed[..8], b"root key");
    // The operation ended with its result.
    assert_eq!(
        api.crypt(second, b"data", false),
        Err(CKR_OPERATION_NOT_INITIALIZED)
    );

    assert_eq!(api.crypt_init(session, aes, true), CKR_OK);
    assert_eq!(api.crypt(session, &sealed, true), Ok(b"root key".to_vec()));
    let mut altered = sealed.clone();
    altered[1] ^= 1;
    assert_eq!(api.crypt_init(session, aes, true), CKR_OK);
    assert_eq!(
        api.crypt(session, &altered, true),
        Err(CKR_ENCRYPTED_DATA_INVALID)
    );
    assert_eq!(api.crypt_init(session, aes, true), CKR_OK);
    assert_eq!(
        api.crypt(session, b"short", true),
        Err(CKR_ENCRYPTED_DATA_LEN_RANGE)
    );
    assert_eq!(api.crypt_init(session, aes, false), CKR_OK);
    assert_eq!(
        api.crypt(session, &[0; 12 * 1024 + 1], false),
        Err(CKR_DATA_LEN_RANGE)
    );
    // An empty message still gets a tag.
    assert_eq!(api.crypt_init(session, aes, false), CKR_OK);
    assert_eq!(api.crypt(session, b"", false).unwrap().len(), 16);

    // In several calls: the parts are one message, and nothing comes out
    // until the last call.
    let message: Vec<u8> = (0..5000).map(|i| (i % 249) as u8).collect();
    assert_eq!(api.crypt_init(session, aes, false), CKR_OK);
    let sealed_parts = api.crypt_parts(session, &message, false).unwrap();
    assert_eq!(sealed_parts.len(), message.len() + 16);
    assert_eq!(api.crypt_init(session, aes, true), CKR_OK);
    assert_eq!(api.crypt(session, &sealed_parts, true), Ok(message.clone()));
    assert_eq!(api.crypt_init(session, aes, true), CKR_OK);
    assert_eq!(api.crypt_parts(session, &sealed_parts, true), Ok(message));
    let mut altered_parts = sealed_parts.clone();
    altered_parts[2000] ^= 1;
    assert_eq!(api.crypt_init(session, aes, true), CKR_OK);
    assert_eq!(
        api.crypt_parts(session, &altered_parts, true),
        Err(CKR_ENCRYPTED_DATA_INVALID)
    );
    // Too much for the device ends the operation.
    assert_eq!(api.crypt_init(session, aes, false), CKR_OK);
    assert_eq!(
        api.crypt_parts(session, &[0; 12 * 1024 + 1], false),
        Err(CKR_DATA_LEN_RANGE)
    );
    assert_eq!(
        api.crypt_parts(session, b"data", false),
        Err(CKR_OPERATION_NOT_INITIALIZED)
    );

    assert_eq!(
        api.crypt_init(session, private, false),
        CKR_KEY_TYPE_INCONSISTENT
    );
    assert_eq!(api.crypt_init(session, 9999, false), CKR_KEY_HANDLE_INVALID);

    // The older layout of the parameters decrypts what the newer one sealed.
    let (mut nonce, mut aad) = ([9u8; 12], *b"context");
    let mut legacy = LegacyGcmParams {
        iv: nonce.as_mut_ptr(),
        iv_len: 12,
        aad: aad.as_mut_ptr(),
        aad_len: aad.len() as CK_ULONG,
        tag_bits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: ptr::addr_of_mut!(legacy).cast(),
        ulParameterLen: size_of::<LegacyGcmParams>() as CK_ULONG,
    };
    let decrypt_init = list.C_DecryptInit.unwrap();
    assert_eq!(
        unsafe { decrypt_init(session, &mut mechanism, aes) },
        CKR_OK
    );
    assert_eq!(api.crypt(session, &sealed, true), Ok(b"root key".to_vec()));
    // A truncated tag or an odd nonce length is refused, not adjusted.
    // The mechanism points at these parameters, so they are changed through
    // that pointer.
    let params = mechanism.pParameter.cast::<LegacyGcmParams>();
    unsafe { (*params).tag_bits = 96 };
    assert_eq!(
        unsafe { decrypt_init(session, &mut mechanism, aes) },
        CKR_MECHANISM_PARAM_INVALID
    );
    unsafe {
        (*params).tag_bits = 128;
        (*params).iv_len = 8;
    }
    assert_eq!(
        unsafe { decrypt_init(session, &mut mechanism, aes) },
        CKR_MECHANISM_PARAM_INVALID
    );
    assert_ne!(public, private);

    // A pair is two objects with one label and one identifier.
    assert_eq!(api.find(second, &mut []).len(), 3);
    let class = |class: CK_OBJECT_CLASS| class.to_ne_bytes();
    let private_class = class(CKO_PRIVATE_KEY);
    let found = api.find(
        second,
        &mut [attr(CKA_CLASS, &private_class), attr(CKA_LABEL, b"ca")],
    );
    assert_eq!(found, [private]);
    assert_eq!(api.find(second, &mut [attr(CKA_ID, &[0x01])]).len(), 2);
    assert_eq!(api.find(second, &mut [attr(CKA_LABEL, b"seal")]), [aes]);
    assert_eq!(api.find(second, &mut [attr(CKA_LABEL, b"nothing")]), []);

    // Attributes. The secret parts never come out.
    assert_eq!(
        api.get(second, aes, CKA_CLASS),
        Ok(class(CKO_SECRET_KEY).to_vec())
    );
    assert_eq!(api.get(second, aes, CKA_LABEL), Ok(b"seal".to_vec()));
    assert_eq!(api.get(second, aes, CKA_EXTRACTABLE), Ok(vec![CK_FALSE]));
    assert_eq!(
        api.get(second, aes, CKA_VALUE),
        Err(CKR_ATTRIBUTE_SENSITIVE)
    );
    assert_eq!(
        api.get(second, private, CKA_VALUE),
        Err(CKR_ATTRIBUTE_SENSITIVE)
    );
    assert_eq!(
        api.get(second, private, CKA_EC_POINT),
        Err(CKR_ATTRIBUTE_TYPE_INVALID)
    );
    assert_eq!(api.get(second, private, CKA_SIGN), Ok(vec![CK_TRUE]));
    let point = api.get(second, public, CKA_EC_POINT).unwrap();
    assert_eq!(
        (point[0], point[1], point[2], point.len()),
        (0x04, 97, 0x04, 99)
    );
    assert_eq!(
        api.get(second, 9999, CKA_LABEL),
        Err(CKR_OBJECT_HANDLE_INVALID)
    );
    // A buffer that is too short is reported, with the length marked unknown.
    let mut short = [0u8; 2];
    let mut attribute = attr(CKA_LABEL, &short);
    attribute.pValue = short.as_mut_ptr().cast();
    let get = list.C_GetAttributeValue.unwrap();
    assert_eq!(
        unsafe { get(second, aes, &mut attribute, 1) },
        CKR_BUFFER_TOO_SMALL
    );
    assert_eq!(attribute.ulValueLen, CK_ULONG::MAX);

    // Sign with the private key, and check the result the way a relying
    // party would: in software, with the public key the token gave out.
    let point = api.get(second, public, CKA_EC_POINT).unwrap();
    let verifying = p384::ecdsa::VerifyingKey::from_sec1_bytes(&point[2..]).unwrap();
    let sign = |session, mechanism, key, data: &[u8]| -> Result<Vec<u8>, CK_RV> {
        let mut mechanism = CK_MECHANISM {
            mechanism,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        match unsafe { list.C_SignInit.unwrap()(session, &mut mechanism, key) } {
            CKR_OK => {}
            code => return Err(code),
        }
        let run = list.C_Sign.unwrap();
        let (data_ptr, len) = (data.as_ptr().cast_mut(), data.len() as CK_ULONG);
        let mut needed = 0;
        match unsafe { run(session, data_ptr, len, ptr::null_mut(), &mut needed) } {
            CKR_OK => {}
            code => return Err(code),
        }
        let mut signature = vec![0u8; needed as usize];
        // One byte short first: the operation must survive that.
        let mut available = needed - 1;
        let rv = unsafe {
            run(
                session,
                data_ptr,
                len,
                signature.as_mut_ptr(),
                &mut available,
            )
        };
        assert_eq!((rv, available), (CKR_BUFFER_TOO_SMALL, needed));
        match unsafe { run(session, data_ptr, len, signature.as_mut_ptr(), &mut needed) } {
            CKR_OK => Ok(signature),
            code => Err(code),
        }
    };
    {
        use p384::ecdsa::signature::Verifier;
        use p384::ecdsa::signature::hazmat::PrehashVerifier;
        // Plain ECDSA: the application hashes. A read-only session is enough.
        let digest = [0x5A; 48];
        let signature = sign(second, CKM_ECDSA, private, &digest).unwrap();
        assert_eq!(signature.len(), 96);
        let parsed = p384::ecdsa::Signature::from_slice(&signature).unwrap();
        assert!(verifying.verify_prehash(&digest, &parsed).is_ok());
        assert!(verifying.verify_prehash(&[0x5B; 48], &parsed).is_err());

        // ECDSA with SHA-384: the module hashes the message.
        let signature = sign(second, CKM_ECDSA_SHA384, private, b"a certificate").unwrap();
        let parsed = p384::ecdsa::Signature::from_slice(&signature).unwrap();
        assert!(verifying.verify(b"a certificate", &parsed).is_ok());
        assert!(verifying.verify(b"another certificate", &parsed).is_err());
    }
    assert_eq!(
        sign(second, CKM_ECDSA, public, &[0; 48]),
        Err(CKR_KEY_TYPE_INCONSISTENT)
    );
    assert_eq!(
        sign(second, CKM_ECDSA, aes, &[0; 48]),
        Err(CKR_KEY_TYPE_INCONSISTENT)
    );
    assert_eq!(
        sign(second, CKM_ECDSA, 9999, &[0; 48]),
        Err(CKR_KEY_HANDLE_INVALID)
    );
    assert_eq!(
        sign(second, CKM_AES_GCM, private, &[0; 48]),
        Err(CKR_MECHANISM_INVALID)
    );
    // Plain ECDSA signs digests, not messages of any length.
    assert_eq!(
        sign(second, CKM_ECDSA, private, &[0; 8]),
        Err(CKR_DATA_LEN_RANGE)
    );
    let mut len = 0;
    assert_eq!(
        unsafe { list.C_Sign.unwrap()(second, ptr::null_mut(), 0, ptr::null_mut(), &mut len) },
        CKR_OPERATION_NOT_INITIALIZED
    );

    // ML-DSA: generate a pair, read the public key, sign, and verify in
    // software.
    let set = CKP_ML_DSA_65.to_ne_bytes();
    let mut pq_public_template = [
        attr(CKA_TOKEN, &[CK_TRUE]),
        attr(CKA_PARAMETER_SET, &set),
        attr(CKA_VERIFY, &[CK_TRUE]),
    ];
    let mut pq_private_template = [
        attr(CKA_TOKEN, &[CK_TRUE]),
        attr(CKA_SIGN, &[CK_TRUE]),
        attr(CKA_LABEL, b"pq-ca"),
    ];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ML_DSA_KEY_PAIR_GEN,
        pParameter: ptr::null_mut(),
        ulParameterLen: 0,
    };
    let (mut pq_public, mut pq_private) = (0, 0);
    let rv = unsafe {
        list.C_GenerateKeyPair.unwrap()(
            session,
            &mut mechanism,
            pq_public_template.as_mut_ptr(),
            3,
            pq_private_template.as_mut_ptr(),
            3,
            &mut pq_public,
            &mut pq_private,
        )
    };
    assert_eq!(rv, CKR_OK);
    let ml_dsa_type = CKK_ML_DSA.to_ne_bytes();
    assert_eq!(
        api.find(second, &mut [attr(CKA_KEY_TYPE, &ml_dsa_type)]),
        [pq_private, pq_public]
    );
    assert_eq!(
        api.get(second, pq_public, CKA_PARAMETER_SET),
        Ok(set.to_vec())
    );
    assert_eq!(
        api.get(second, pq_private, CKA_VALUE),
        Err(CKR_ATTRIBUTE_SENSITIVE)
    );
    assert_eq!(
        api.get(second, pq_private, CKA_SEED),
        Err(CKR_ATTRIBUTE_SENSITIVE)
    );
    let pq_key = api.get(second, pq_public, CKA_VALUE).unwrap();
    assert_eq!(pq_key.len(), 1952);
    {
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(pq_key.as_slice()).unwrap();
        let verifying = VerifyingKey::<MlDsa65>::decode(&encoded);
        let parse = |signature: &[u8]| {
            let encoded = EncodedSignature::<MlDsa65>::try_from(signature).unwrap();
            Signature::<MlDsa65>::decode(&encoded).unwrap()
        };
        // No parameter: an empty context.
        let signature = sign(second, CKM_ML_DSA, pq_private, b"a certificate").unwrap();
        assert_eq!(signature.len(), 3309);
        assert!(verifying.verify_with_context(b"a certificate", b"", &parse(&signature)));
        assert!(!verifying.verify_with_context(b"another", b"", &parse(&signature)));

        // With a context string.
        let mut context = *b"issuer";
        let mut params = CK_SIGN_ADDITIONAL_CONTEXT {
            hedgeVariant: CKH_HEDGE_REQUIRED,
            pContext: context.as_mut_ptr(),
            ulContextLen: context.len() as CK_ULONG,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_ML_DSA,
            pParameter: ptr::addr_of_mut!(params).cast(),
            ulParameterLen: size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() as CK_ULONG,
        };
        let sign_init = list.C_SignInit.unwrap();
        assert_eq!(
            unsafe { sign_init(second, &mut mechanism, pq_private) },
            CKR_OK
        );
        let mut signature = vec![0u8; 3309];
        let mut len = signature.len() as CK_ULONG;
        let mut message = *b"with context";
        let rv = unsafe {
            list.C_Sign.unwrap()(
                second,
                message.as_mut_ptr(),
                12,
                signature.as_mut_ptr(),
                &mut len,
            )
        };
        assert_eq!((rv, len), (CKR_OK, 3309));
        assert!(verifying.verify_with_context(b"with context", b"issuer", &parse(&signature)));
        assert!(!verifying.verify_with_context(b"with context", b"", &parse(&signature)));

        // Deterministic signing is not offered.
        let params = mechanism.pParameter.cast::<CK_SIGN_ADDITIONAL_CONTEXT>();
        unsafe { (*params).hedgeVariant = CKH_DETERMINISTIC_REQUIRED };
        assert_eq!(
            unsafe { sign_init(second, &mut mechanism, pq_private) },
            CKR_MECHANISM_PARAM_INVALID
        );
    }
    // Each algorithm signs only with its own keys.
    assert_eq!(
        sign(second, CKM_ECDSA, pq_private, &[0; 48]),
        Err(CKR_KEY_TYPE_INCONSISTENT)
    );
    assert_eq!(
        sign(second, CKM_ML_DSA, private, b"m"),
        Err(CKR_KEY_TYPE_INCONSISTENT)
    );
    assert_eq!(
        sign(second, CKM_ML_DSA, pq_public, b"m"),
        Err(CKR_KEY_TYPE_INCONSISTENT)
    );
    // A message too long for one request to the device is sent in parts.
    {
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(pq_key.as_slice()).unwrap();
        let verifying = VerifyingKey::<MlDsa65>::decode(&encoded);
        for len in [12 * 1024, 12 * 1024 + 1, 24 * 1024, 100_000] {
            let message: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
            let signature = sign(second, CKM_ML_DSA, pq_private, &message).unwrap();
            let encoded = EncodedSignature::<MlDsa65>::try_from(signature.as_slice()).unwrap();
            let signature = Signature::<MlDsa65>::decode(&encoded).unwrap();
            assert!(
                verifying.verify_with_context(&message, b"", &signature),
                "{len} bytes"
            );
        }
    }
    // Signing in several calls: the parts are signed as one message.
    {
        let sign_parts = |mechanism, key, parts: &[&[u8]]| -> Result<Vec<u8>, CK_RV> {
            let mut mechanism = CK_MECHANISM {
                mechanism,
                pParameter: ptr::null_mut(),
                ulParameterLen: 0,
            };
            match unsafe { list.C_SignInit.unwrap()(second, &mut mechanism, key) } {
                CKR_OK => {}
                code => return Err(code),
            }
            for part in parts {
                let (data, len) = (part.as_ptr().cast_mut(), part.len() as CK_ULONG);
                match unsafe { list.C_SignUpdate.unwrap()(second, data, len) } {
                    CKR_OK => {}
                    code => return Err(code),
                }
            }
            let finish = list.C_SignFinal.unwrap();
            let mut needed = 0;
            match unsafe { finish(second, ptr::null_mut(), &mut needed) } {
                CKR_OK => {}
                code => return Err(code),
            }
            let mut signature = vec![0u8; needed as usize];
            // One byte short first: the operation must survive that.
            let mut available = needed - 1;
            let rv = unsafe { finish(second, signature.as_mut_ptr(), &mut available) };
            assert_eq!((rv, available), (CKR_BUFFER_TOO_SMALL, needed));
            match unsafe { finish(second, signature.as_mut_ptr(), &mut needed) } {
                CKR_OK => Ok(signature),
                code => Err(code),
            }
        };
        let message: Vec<u8> = (0..30_000).map(|i| (i % 251) as u8).collect();
        let parts: Vec<&[u8]> = vec![&message[..1], &message[1..1025], &[], &message[1025..]];

        use p384::ecdsa::signature::Verifier;
        let signature = sign_parts(CKM_ECDSA_SHA384, private, &parts).unwrap();
        let parsed = p384::ecdsa::Signature::from_slice(&signature).unwrap();
        assert!(verifying.verify(&message, &parsed).is_ok());
        // No parts at all signs the empty message.
        let signature = sign_parts(CKM_ECDSA_SHA384, private, &[]).unwrap();
        let parsed = p384::ecdsa::Signature::from_slice(&signature).unwrap();
        assert!(verifying.verify(b"", &parsed).is_ok());

        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(pq_key.as_slice()).unwrap();
        let pq_verifying = VerifyingKey::<MlDsa65>::decode(&encoded);
        let signature = sign_parts(CKM_ML_DSA, pq_private, &parts).unwrap();
        let encoded = EncodedSignature::<MlDsa65>::try_from(signature.as_slice()).unwrap();
        let signature = Signature::<MlDsa65>::decode(&encoded).unwrap();
        assert!(pq_verifying.verify_with_context(&message, b"", &signature));

        // Two sessions can sign long messages at once: each keeps its own
        // hash, and the device sees only the result.
        let third = api.open(RO).unwrap();
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_ML_DSA,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        let other: Vec<u8> = (0..30_000).map(|i| (i % 241) as u8).collect();
        for session in [second, third] {
            assert_eq!(
                unsafe { list.C_SignInit.unwrap()(session, &mut mechanism, pq_private) },
                CKR_OK
            );
        }
        for (mine, theirs) in message.chunks(7_000).zip(other.chunks(7_000)) {
            for (session, part) in [(second, mine), (third, theirs)] {
                let (data, len) = (part.as_ptr().cast_mut(), part.len() as CK_ULONG);
                assert_eq!(
                    unsafe { list.C_SignUpdate.unwrap()(session, data, len) },
                    CKR_OK
                );
            }
        }
        for (session, signed) in [(third, &other), (second, &message)] {
            let mut signature = vec![0u8; 3309];
            let mut len = signature.len() as CK_ULONG;
            let rv =
                unsafe { list.C_SignFinal.unwrap()(session, signature.as_mut_ptr(), &mut len) };
            assert_eq!(rv, CKR_OK);
            let encoded = EncodedSignature::<MlDsa65>::try_from(signature.as_slice()).unwrap();
            let signature = Signature::<MlDsa65>::decode(&encoded).unwrap();
            assert!(pq_verifying.verify_with_context(signed, b"", &signature));
        }
        assert_eq!(api.close(third), CKR_OK);

        // Plain ECDSA takes a digest, in one piece. The refusal ends the
        // operation.
        assert_eq!(
            sign_parts(CKM_ECDSA, private, &[&[0; 48]]),
            Err(CKR_FUNCTION_NOT_SUPPORTED)
        );
        let mut len = 0;
        assert_eq!(
            unsafe { list.C_SignFinal.unwrap()(second, ptr::null_mut(), &mut len) },
            CKR_OPERATION_NOT_INITIALIZED
        );
        assert_eq!(
            unsafe { list.C_SignUpdate.unwrap()(second, ptr::null_mut(), 0) },
            CKR_OPERATION_NOT_INITIALIZED
        );
    }
    // Signs with a mechanism that may carry parameters, with the two-call
    // convention.
    let sign_with = |session, mechanism: &mut CK_MECHANISM, key, data: &[u8]| {
        match unsafe { list.C_SignInit.unwrap()(session, mechanism, key) } {
            CKR_OK => {}
            code => return Err(code),
        }
        let run = list.C_Sign.unwrap();
        let (data_ptr, len) = (data.as_ptr().cast_mut(), data.len() as CK_ULONG);
        let mut needed = 0;
        match unsafe { run(session, data_ptr, len, ptr::null_mut(), &mut needed) } {
            CKR_OK => {}
            code => return Err(code),
        }
        let mut signature = vec![0u8; needed as usize];
        match unsafe { run(session, data_ptr, len, signature.as_mut_ptr(), &mut needed) } {
            CKR_OK => Ok(signature),
            code => Err(code),
        }
    };
    let generate_pair = |mechanism, public: &mut [CK_ATTRIBUTE], private: &mut [CK_ATTRIBUTE]| {
        let mut mechanism = CK_MECHANISM {
            mechanism,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        let (mut public_key, mut private_key) = (0, 0);
        let rv = unsafe {
            list.C_GenerateKeyPair.unwrap()(
                session,
                &mut mechanism,
                public.as_mut_ptr(),
                public.len() as CK_ULONG,
                private.as_mut_ptr(),
                private.len() as CK_ULONG,
                &mut public_key,
                &mut private_key,
            )
        };
        assert_eq!(rv, CKR_OK);
        (public_key, private_key)
    };

    // RSA: a 3072-bit pair that signs and decrypts. Each padding is checked
    // in software with the public key the token gives out.
    {
        use rsa::{BoxedUint, Oaep, Pkcs1v15Sign, Pss};
        use sha2::{Digest, Sha256};
        let bits = (3072 as CK_ULONG).to_ne_bytes();
        let (rsa_public, rsa_private) = generate_pair(
            CKM_RSA_PKCS_KEY_PAIR_GEN,
            &mut [
                attr(CKA_TOKEN, &[CK_TRUE]),
                attr(CKA_MODULUS_BITS, &bits),
                attr(CKA_PUBLIC_EXPONENT, &[1, 0, 1]),
                attr(CKA_VERIFY, &[CK_TRUE]),
                attr(CKA_ENCRYPT, &[CK_TRUE]),
                attr(CKA_LABEL, b"tls"),
            ],
            &mut [
                attr(CKA_TOKEN, &[CK_TRUE]),
                attr(CKA_SIGN, &[CK_TRUE]),
                attr(CKA_DECRYPT, &[CK_TRUE]),
            ],
        );
        assert_eq!(
            api.get(second, rsa_private, CKA_KEY_TYPE),
            Ok(CKK_RSA.to_ne_bytes().to_vec())
        );
        assert_eq!(
            api.get(second, rsa_public, CKA_PUBLIC_EXPONENT),
            Ok(vec![1, 0, 1])
        );
        assert_eq!(
            api.get(second, rsa_private, CKA_PRIME_1),
            Err(CKR_ATTRIBUTE_SENSITIVE)
        );
        let modulus = api.get(second, rsa_public, CKA_MODULUS).unwrap();
        assert_eq!(modulus.len(), 384);
        let verifying = rsa::PublicKey::new(
            BoxedUint::from_be_slice(&modulus, 3072).unwrap(),
            BoxedUint::from(65_537u32),
        )
        .unwrap();

        // PKCS#1 v1.5 with SHA-256: the module hashes and builds the
        // DigestInfo. This padding has no randomness, so the application
        // building the DigestInfo itself gets the same signature.
        let digest = Sha256::digest(b"a certificate");
        let mut info = vec![
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        info.extend_from_slice(&digest);
        let signature = sign(second, CKM_SHA256_RSA_PKCS, rsa_private, b"a certificate").unwrap();
        assert_eq!(signature.len(), 384);
        assert!(
            verifying
                .verify(Pkcs1v15Sign::new_unprefixed(), &info, &signature)
                .is_ok()
        );
        assert_eq!(
            sign(second, CKM_RSA_PKCS, rsa_private, &info),
            Ok(signature)
        );
        assert_eq!(
            sign(second, CKM_RSA_PKCS, rsa_private, &[0; 374]),
            Err(CKR_DATA_LEN_RANGE)
        );

        // PSS, hashed by the module and by the application.
        let mut pss = CK_RSA_PKCS_PSS_PARAMS {
            hashAlg: CKM_SHA256,
            mgf: CKG_MGF1_SHA256,
            sLen: 32,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_SHA256_RSA_PKCS_PSS,
            pParameter: ptr::addr_of_mut!(pss).cast(),
            ulParameterLen: size_of::<CK_RSA_PKCS_PSS_PARAMS>() as CK_ULONG,
        };
        let scheme = || Pss::<Sha256>::new_with_salt(32);
        let signature = sign_with(second, &mut mechanism, rsa_private, b"a certificate").unwrap();
        assert!(verifying.verify(scheme(), &digest, &signature).is_ok());
        mechanism.mechanism = CKM_RSA_PKCS_PSS;
        let signature = sign_with(second, &mut mechanism, rsa_private, &digest).unwrap();
        assert!(verifying.verify(scheme(), &digest, &signature).is_ok());
        assert_eq!(
            sign_with(second, &mut mechanism, rsa_private, &[0; 48]),
            Err(CKR_DATA_LEN_RANGE)
        );
        // The parameters must agree with the mechanism and fit the key. The
        // mechanism points at them, so they are changed through that pointer.
        let params = mechanism.pParameter.cast::<CK_RSA_PKCS_PSS_PARAMS>();
        unsafe { (*params).sLen = 384 - 32 - 1 };
        assert_eq!(
            sign_with(second, &mut mechanism, rsa_private, &digest),
            Err(CKR_MECHANISM_PARAM_INVALID)
        );
        unsafe { (*params).sLen = 0 };
        unsafe { (*params).mgf = CKG_MGF1_SHA1 };
        assert_eq!(
            sign_with(second, &mut mechanism, rsa_private, &digest),
            Err(CKR_MECHANISM_PARAM_INVALID)
        );
        unsafe { (*params).mgf = CKG_MGF1_SHA256 };
        mechanism.mechanism = CKM_SHA384_RSA_PKCS_PSS;
        assert_eq!(
            sign_with(second, &mut mechanism, rsa_private, b"m"),
            Err(CKR_MECHANISM_PARAM_INVALID)
        );

        // OAEP decryption, with SHA-256 and a label, of what the
        // application encrypted with the public key.
        let mut rng = TestRng(0);
        let ciphertext = verifying
            .encrypt(
                &mut rng,
                Oaep::<Sha256>::new_with_label(b"label".to_vec()),
                b"a data encryption key",
            )
            .unwrap();
        let mut label = *b"label";
        let mut oaep = CK_RSA_PKCS_OAEP_PARAMS {
            hashAlg: CKM_SHA256,
            mgf: CKG_MGF1_SHA256,
            source: CKZ_DATA_SPECIFIED,
            pSourceData: label.as_mut_ptr().cast(),
            ulSourceDataLen: label.len() as CK_ULONG,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_RSA_PKCS_OAEP,
            pParameter: ptr::addr_of_mut!(oaep).cast(),
            ulParameterLen: size_of::<CK_RSA_PKCS_OAEP_PARAMS>() as CK_ULONG,
        };
        let decrypt_init = list.C_DecryptInit.unwrap();
        assert_eq!(
            unsafe { decrypt_init(second, &mut mechanism, rsa_private) },
            CKR_OK
        );
        assert_eq!(
            api.crypt(second, &ciphertext, true),
            Ok(b"a data encryption key".to_vec())
        );
        // A ciphertext altered in transit, or the wrong length.
        let mut altered = ciphertext.clone();
        altered[100] ^= 1;
        assert_eq!(
            unsafe { decrypt_init(second, &mut mechanism, rsa_private) },
            CKR_OK
        );
        assert_eq!(
            api.crypt(second, &altered, true),
            Err(CKR_ENCRYPTED_DATA_INVALID)
        );
        assert_eq!(
            unsafe { decrypt_init(second, &mut mechanism, rsa_private) },
            CKR_OK
        );
        assert_eq!(
            api.crypt(second, &ciphertext[1..], true),
            Err(CKR_ENCRYPTED_DATA_LEN_RANGE)
        );
        // Decryption is the private key's; encryption is the application's.
        assert_eq!(
            unsafe { decrypt_init(second, &mut mechanism, rsa_public) },
            CKR_KEY_TYPE_INCONSISTENT
        );
        assert_eq!(
            unsafe { list.C_EncryptInit.unwrap()(second, &mut mechanism, rsa_public) },
            CKR_MECHANISM_INVALID
        );
        // A pair made without asking for decryption cannot decrypt.
        let (_, signer) = generate_pair(
            CKM_RSA_PKCS_KEY_PAIR_GEN,
            &mut [attr(CKA_TOKEN, &[CK_TRUE]), attr(CKA_MODULUS_BITS, &bits)],
            &mut [attr(CKA_TOKEN, &[CK_TRUE])],
        );
        assert_eq!(
            unsafe { decrypt_init(second, &mut mechanism, signer) },
            CKR_KEY_FUNCTION_NOT_PERMITTED
        );
        assert_eq!(
            unsafe { list.C_DestroyObject.unwrap()(session, signer) },
            CKR_OK
        );
        assert_eq!(
            sign(second, CKM_ECDSA, rsa_private, &[0; 48]),
            Err(CKR_KEY_TYPE_INCONSISTENT)
        );
        assert_eq!(
            unsafe { list.C_DestroyObject.unwrap()(session, rsa_private) },
            CKR_OK
        );
    }

    // Ed25519: the curve given by name, the public key read back as a DER
    // octet string, and the signature checked in software.
    {
        use ed25519_dalek::Verifier;
        let (ed_public, ed_private) = generate_pair(
            CKM_EC_EDWARDS_KEY_PAIR_GEN,
            &mut [
                attr(CKA_TOKEN, &[CK_TRUE]),
                attr(CKA_EC_PARAMS, b"\x13\x0cedwards25519"),
            ],
            &mut [attr(CKA_TOKEN, &[CK_TRUE]), attr(CKA_LABEL, b"ssh")],
        );
        assert_eq!(
            api.get(second, ed_public, CKA_EC_PARAMS),
            Ok(vec![0x06, 0x03, 0x2B, 0x65, 0x70])
        );
        let point = api.get(second, ed_public, CKA_EC_POINT).unwrap();
        assert_eq!(point[..2], [0x04, 32]);
        let verifying =
            ed25519_dalek::VerifyingKey::from_bytes(point[2..].try_into().unwrap()).unwrap();
        let signature = sign(second, CKM_EDDSA, ed_private, b"a certificate").unwrap();
        let parsed = ed25519_dalek::Signature::from_slice(&signature).unwrap();
        assert!(verifying.verify(b"a certificate", &parsed).is_ok());
        assert!(verifying.verify(b"another", &parsed).is_err());
        // Ed25519ph and contexts are not offered.
        let mut params = CK_EDDSA_PARAMS {
            phFlag: CK_TRUE,
            ulContextDataLen: 0,
            pContextData: ptr::null_mut(),
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_EDDSA,
            pParameter: ptr::addr_of_mut!(params).cast(),
            ulParameterLen: size_of::<CK_EDDSA_PARAMS>() as CK_ULONG,
        };
        assert_eq!(
            sign_with(second, &mut mechanism, ed_private, b"m"),
            Err(CKR_MECHANISM_PARAM_INVALID)
        );
        assert_eq!(
            sign(second, CKM_EDDSA, private, b"m"),
            Err(CKR_KEY_TYPE_INCONSISTENT)
        );
        assert_eq!(
            unsafe { list.C_DestroyObject.unwrap()(session, ed_private) },
            CKR_OK
        );
    }

    // A request too large to send at all is refused, and the sessions and
    // the login survive it.
    assert_eq!(
        sign(second, CKM_ECDSA, private, &[0; 20_000]),
        Err(CKR_DATA_LEN_RANGE)
    );
    assert_eq!(
        sign(second, CKM_ML_DSA, pq_private, b"still here").map(|s| s.len()),
        Ok(3309)
    );
    assert_eq!(
        unsafe { list.C_DestroyObject.unwrap()(session, pq_private) },
        CKR_OK
    );

    // Logging out ends every session's operations.
    {
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_ECDSA_SHA384,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        assert_eq!(
            unsafe { list.C_SignInit.unwrap()(second, &mut mechanism, private) },
            CKR_OK
        );
        let part = b"half a message";
        let (data, len) = (part.as_ptr().cast_mut(), part.len() as CK_ULONG);
        assert_eq!(
            unsafe { list.C_SignUpdate.unwrap()(second, data, len) },
            CKR_OK
        );
        assert_eq!(api.logout(session), CKR_OK);
        let mut needed = 0;
        assert_eq!(
            unsafe { list.C_SignFinal.unwrap()(second, ptr::null_mut(), &mut needed) },
            CKR_OPERATION_NOT_INITIALIZED
        );
        assert_eq!(api.login(session, CKU_USER, b"abcdef"), CKR_OK);
    }

    // Destroying goes through the private key and needs a read-write session.
    let destroy = list.C_DestroyObject.unwrap();
    assert_eq!(unsafe { destroy(second, private) }, CKR_SESSION_READ_ONLY);
    assert_eq!(unsafe { destroy(session, public) }, CKR_ACTION_PROHIBITED);
    assert_eq!(unsafe { destroy(session, private) }, CKR_OK);
    assert_eq!(
        unsafe { destroy(session, private) },
        CKR_OBJECT_HANDLE_INVALID
    );
    assert_eq!(api.find(second, &mut []), [aes]);

    // Closing the last session logs out, on the device too.
    assert_eq!(unsafe { list.C_CloseAllSessions.unwrap()(SLOT_ID) }, CKR_OK);
    assert_eq!(api.state(session), Err(CKR_SESSION_HANDLE_INVALID));
    let session = api.open(RO).unwrap();
    assert_eq!(api.state(session), Ok(CKS_RO_PUBLIC_SESSION));
    // Before login the keys cannot be seen.
    assert_eq!(api.find(session, &mut []), []);
    assert_eq!(
        api.get(session, aes, CKA_LABEL),
        Err(CKR_OBJECT_HANDLE_INVALID)
    );
    assert_eq!(api.login(session, CKU_USER, USER_PIN), CKR_PIN_INCORRECT);
    assert_eq!(api.login(session, CKU_USER, b"abcdef"), CKR_OK);
    assert_eq!(api.find(session, &mut []), [aes]);
    assert_eq!(
        unsafe { list.C_FindObjectsFinal.unwrap()(session) },
        CKR_OPERATION_NOT_INITIALIZED
    );

    // Every function in the list is callable. Unimplemented ones say so.
    assert_eq!(
        unsafe { list.C_VerifyInit.unwrap()(session, ptr::null_mut(), 0) },
        CKR_FUNCTION_NOT_SUPPORTED
    );

    // Finalising with a session open and a user logged in leaves nothing
    // behind on the device.
    assert_eq!(unsafe { list.C_Finalize.unwrap()(ptr::null_mut()) }, CKR_OK);
    assert_eq!(
        unsafe { list.C_Finalize.unwrap()(ptr::null_mut()) },
        CKR_CRYPTOKI_NOT_INITIALIZED
    );
    assert_eq!(
        unsafe { list.C_Initialize.unwrap()(ptr::null_mut()) },
        CKR_OK
    );
    let session = api.open(RO).unwrap();
    assert_eq!(api.state(session), Ok(CKS_RO_PUBLIC_SESSION));
    assert_eq!(api.login(session, CKU_USER, b"abcdef"), CKR_OK);
    assert_eq!(unsafe { list.C_Finalize.unwrap()(ptr::null_mut()) }, CKR_OK);
    let _ = std::fs::remove_file(&path);
}
