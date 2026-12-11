# PROTOCOL

## NAME

protocol - the baohsm wire protocol, token model and PKCS#11 module

## DESCRIPTION

The host module and the device exchange requests and responses over a byte stream:
USB serial (CDC) for a Dabao, or a Unix socket or pseudo-terminal for the emulator.
Requests are serialised with `postcard`, cut into frames, and each frame is
COBS-encoded with a checksum. The definitions live in `proto/`. This document
describes protocol version 1.

The host sends one request at a time and waits for its answer. The device answers
every request it can parse and never sends anything unasked.

## FRAMING

Before encoding, a frame is:

| Field | Size | Contents |
|---|---|---|
| version | 1 | Protocol version, `1`. |
| flags | 1 | Bit 0: response. Bit 1: more fragments follow. Other bits must be zero. |
| request id | 2 | Little-endian. Chosen by the host; the response carries the same id. |
| sequence | 2 | Little-endian. Fragment number within the message, from 0. |
| payload | 0 to 768 | A piece of the serialised message. |
| CRC-32 | 4 | Little-endian, IEEE polynomial, over all preceding bytes. |

The frame is COBS-encoded and followed by one zero byte. An encoded frame is at
most 1,024 bytes including the delimiter.

A message longer than 768 bytes is split across frames with the same request id and
direction, numbered from 0, with the `more` flag on every frame but the last. A
message is at most 16 KiB. The receiver rejects a fragment that is out of order,
belongs to another message, or would make the message too long, and then starts
afresh with the next fragment numbered 0.

A zero byte with nothing before it is not a frame and is skipped anywhere, including
between the fragments of one message. A frame that fails to decode or whose checksum
does not match is dropped without an answer.

## ENCODING

Message bodies use `postcard`. In short: an enum is a varint of the variant's
position, counted from 0, followed by its fields; `u16` and `u32` are varints;
`u8` and `bool` are one byte; byte strings and UTF-8 strings are a varint length and
the bytes; `Option` is a byte 0 or 1 and then the value; struct fields follow in
order. Variant positions are part of the protocol, so new variants are only added at
the end.

## REQUESTS

| # | Request | Fields | Needs |
|---|---|---|---|
| 0 | `Hello` | | nothing |
| 1 | `Status` | | nothing |
| 2 | `GetRandom` | `len: u16`, at most 1,024 | nothing |
| 3 | `InitToken` | `so_pin: bytes`, `label: string` | see TOKEN |
| 4 | `InitPin` | `pin: bytes` | officer |
| 5 | `SetPin` | `old: bytes`, `new: bytes` | see TOKEN |
| 6 | `Login` | `role: Role`, `pin: bytes` | nothing |
| 7 | `Logout` | | a login |
| 8 | `GenerateKey` | `kind: KeyKind`, `label: string`, `key_id: bytes`, `usage: Usage` | user |
| 9 | `ListObjects` | | user |
| 10 | `GetObject` | `handle: u32` | user |
| 11 | `DestroyObject` | `handle: u32` | user |
| 12 | `AesGcmEncrypt` | `handle: u32`, `nonce: bytes`, `aad: bytes`, `plaintext: bytes` | user |
| 13 | `AesGcmDecrypt` | `handle: u32`, `nonce: bytes`, `aad: bytes`, `ciphertext: bytes` | user |
| 14 | `EcdsaSign` | `handle: u32`, `digest: bytes` | user |
| 15 | `MlDsaSign` | `handle: u32`, `context: bytes`, `message: bytes` | user |
| 16 | `MlDsaSignInit` | `handle: u32`, `context: bytes` | user |
| 17 | `MlDsaSignUpdate` | `data: bytes` | user |
| 18 | `MlDsaSignFinal` | | user |
| 19 | `Reset` | | nothing |
| 20 | `SetBackupPassphrase` | `old: bytes`, `new: bytes` | officer |
| 21 | `BackupRead` | `offset: u32` | officer |
| 22 | `RestoreWrite` | `offset: u32`, `data: bytes` | officer |
| 23 | `RestoreFinish` | `passphrase: bytes` | officer |
| 24 | `MlDsaSignMu` | `handle: u32`, `mu: bytes` | user |

`Reset` ends any login and any operation in progress, as closing the link would.

## RESPONSES

| # | Response | Contents |
|---|---|---|
| 0 | `Hello` | `HelloInfo` |
| 1 | `Status` | `StatusInfo` |
| 2 | `Random` | bytes |
| 3 | `Error` | `ErrorCode` |
| 4 | `Ok` | nothing |
| 5 | `Object` | `ObjectInfo` |
| 6 | `ObjectHandles` | list of `u32` |
| 7 | `Data` | bytes: ciphertext, plaintext or a signature |

## TYPES

- `Role`: 0 `User`, 1 `SecurityOfficer`.
- `KeyKind`: 0 `Aes256`, 1 `EcP256`, 2 `EcP384`, 3 `MlDsa44`, 4 `MlDsa65`,
  5 `MlDsa87`, 6 `EcP521`.
- `Usage`: six `bool`s, in order `encrypt`, `decrypt`, `sign`, `verify`, `wrap`,
  `unwrap`. Fixed when the key is generated.
- `HelloInfo`: `protocol: u8`, `firmware: (u8, u8, u8)`, `model: string`,
  `serial: string`, `developer: bool`. `developer` is true when the device cannot keep
  a secret: a chip in developer mode, or the emulator.
- `StatusInfo`: `initialized: bool`, `label: string`, `user_pin_set: bool`,
  `login: Option<Role>`, `user_tries_left: u8`, `so_tries_left: u8`, `objects: u16`.
  `objects` is 0 unless the user is logged in.
- `ObjectInfo`: `handle: u32`, `kind: KeyKind`, `label: string`, `key_id: bytes`,
  `usage: Usage`, `public: bytes`. `public` is the uncompressed SEC1 point of an EC
  key, the encoded public key of an ML-DSA key, and empty for an AES key.

Limits: a PIN is 6 to 64 bytes; a backup passphrase 16 to 256; a token label at most
32 bytes; an object label at most 64; a key id at most 32.

## ERRORS

| # | Code | Meaning | PKCS#11 |
|---|---|---|---|
| 0 | `Malformed` | The request could not be decoded. | `CKR_DEVICE_ERROR` |
| 1 | `InvalidArgument` | A field is out of range. | `CKR_ARGUMENTS_BAD` |
| 2 | `Device` | Internal failure. | `CKR_DEVICE_ERROR` |
| 3 | `PinIncorrect` | Wrong PIN; the attempt has been counted. | `CKR_PIN_INCORRECT` |
| 4 | `PinLocked` | Too many wrong attempts. | `CKR_PIN_LOCKED` |
| 5 | `PinLength` | PIN too short or too long. | `CKR_PIN_LEN_RANGE` |
| 6 | `NotLoggedIn` | Needs a login, or another role. | `CKR_USER_NOT_LOGGED_IN` |
| 7 | `AlreadyLoggedIn` | This role is logged in already. | `CKR_USER_ALREADY_LOGGED_IN` |
| 8 | `AnotherRoleLoggedIn` | The other role is logged in. | `CKR_USER_ANOTHER_ALREADY_LOGGED_IN` |
| 9 | `TokenNotInitialized` | No officer PIN yet. | `CKR_USER_PIN_NOT_INITIALIZED` |
| 10 | `UserPinNotSet` | No user PIN yet. | `CKR_USER_PIN_NOT_INITIALIZED` |
| 11 | `StorageCorrupt` | Storage holds data the device cannot read. | `CKR_DEVICE_ERROR` |
| 12 | `ObjectNotFound` | No object has that handle. | `CKR_OBJECT_HANDLE_INVALID` |
| 13 | `StorageFull` | No room for another key. | `CKR_DEVICE_MEMORY` |
| 14 | `KeyTypeMismatch` | Wrong kind of key for the operation. | `CKR_KEY_TYPE_INCONSISTENT` |
| 15 | `KeyNotPermitted` | The key's usage flags forbid it. | `CKR_KEY_FUNCTION_NOT_PERMITTED` |
| 16 | `DecryptFailed` | The tag did not verify. | `CKR_ENCRYPTED_DATA_INVALID` |
| 17 | `NoOperation` | No multi-part operation to continue. | `CKR_DEVICE_ERROR` |
| 18 | `NoBackupPassphrase` | No backup passphrase is set. | `CKR_FUNCTION_FAILED` |
| 19 | `PassphraseIncorrect` | Wrong passphrase, or a damaged backup. | `CKR_PIN_INCORRECT` |
| 20 | `TokenNotEmpty` | Keys have been made since initialisation. | `CKR_FUNCTION_FAILED` |

## TOKEN

The device holds one token with two roles: the security officer, who sets the token
up, manages the user PIN and takes backups, and the user, who creates and uses keys.
The officer is refused every key operation. One login exists per link; it lasts until `Logout`,
`Reset`, or the link closing.

- `InitToken` on a fresh token sets the officer PIN and the label. On an initialised
  token it needs the officer PIN and then destroys every key and the user PIN. On a
  token whose storage cannot be read it needs no PIN, since none can be checked, and
  starts again from nothing; the host module reports such a token as uninitialised.
- `InitPin` sets or replaces the user PIN, which also clears a locked user PIN.
- `SetPin` changes the PIN of the role logged in, or the user PIN if nobody is.
- The user PIN locks after 5 wrong attempts in a row and the officer PIN after 10.
  Nothing clears a locked officer PIN: re-initialising needs it too.
- Attempts are counted on the chip's one-way counters (see PIN ATTEMPTS), so neither
  cutting power nor putting back an older copy of storage buys a free guess.

## PIN ATTEMPTS

- Each role has a bank of 16 one-way counters: application counters 0 to 15 for the
  user, 16 to 31 for the officer. A PIN record names one counter and a baseline,
  the counter's value when the PIN was set or last worked. Attempts used are the
  counter less the baseline.
- An attempt raises the counter before the PIN is tried. A PIN that works sets the
  baseline to the counter and writes the token state once.
- Setting a PIN sets its baseline 5 (user) or 10 (officer) past the counter, writes
  the token state, then raises the counter to meet it. Every older record of the role,
  including those holding the PINs replaced, then reads as locked. If power fails
  before the counter is raised, the next attempt raises it first.
- A counter wears out at 10,000. When a PIN works and its counter is at 9,000 or more,
  the role moves to the next counter in its bank, set up as for a new PIN. A record
  whose counter's successor has moved reads as locked, so the move retires the old
  counter. The bank lasts about 144,000 attempts per role.
- Counter values are not secret and are readable by other firmware on the chip, which
  can also raise them. That can lock a PIN, never unlock one.

## KEY HIERARCHY

- Every key record is encrypted with AES-256-GCM under one random 32-byte token key.
  The token key is never stored in the clear and is held in memory only while the
  user is logged in.
- Each PIN has a record holding the token key encrypted under a key derived from that
  PIN: HKDF-SHA-256 with a 32-byte device secret as salt, the PIN as input, and
  `baohsm.pin.v2`, a role byte (1 user, 2 officer) and a 16-byte random salt as info.
  Checking a PIN means opening its record; there is no stored hash to compare.
- The device secret is part of the token state, which the platform wraps under its
  root key. Guessing a PIN offline therefore needs the chip's root key as well as a
  copy of its storage.
- The officer's record also holds the token key, which is what lets the officer
  replace a lost user PIN without losing keys. The two roles are separated by
  firmware policy, not by cryptography.
- Changing a PIN re-encrypts one record. Initialising the token draws a new token key
  and device secret, forgets the backup passphrase and raises both roles' counters,
  so old storage is useless afterwards.
- On a Dabao the root key is the Xous keystore's master key. On a chip in OEM mode the
  patched keystore mixes the chip's collateral keys into it, and boot0 erases those
  keys when a boot1 not signed by the third party is loaded. On a chip in developer
  mode, and in the emulator, the root key is not secret.

## STORAGE

The device stores everything in fixed 32-byte slots; a Dabao has 1,536.

- Slots 0 to 31 hold the token state as two copies of 16 slots. Each copy is a 2-byte
  length followed by the wrapped `sequence (u32, LE) | state`, in the domain
  `baohsm.token-state.v3`. A save overwrites the older copy, so a write cut short
  leaves the previous state readable. If the slots hold data but neither copy can be
  read, the token reports `StorageCorrupt`; it never falls back to looking fresh.
- Each key takes the next free run of 8 slots: a 2-byte length, a 12-byte random
  nonce, and the AES-256-GCM ciphertext and tag of the serialised record, with
  `baohsm.object.v2` as additional data. A Dabao has room for 188 keys.
- A key record is written once and destroyed by overwriting; it is never changed in
  place. A run of slots that does not decrypt is treated as free.
- ML-DSA keys are stored as their 32-byte seed. EC keys are stored as their scalar.
- The index of keys is built at the first user login after power-up, by decrypting
  every record and recomputing each public key, and kept until power is lost.
- Handles count up and are not reused until the token is initialised again.

## OPERATIONS

**AES-GCM.** One request carries the whole message: at most 12 KiB of data and 1 KiB
of additional data. The nonce must be 12 bytes and the tag is always 16. The caller
supplies the nonce and must never repeat one under the same key; the device does not
check. Encryption returns ciphertext followed by the tag. Decryption returns nothing
unless the tag verifies.

**ECDSA.** The device signs a digest of 20 to 64 bytes that the host computed, with
P-256, P-384 or P-521, and returns `r` followed by `s`, each as wide as the curve's
field. The per-signature nonce is derived from the key and the digest (RFC 6979).

**ML-DSA.** The pure form of FIPS 204: the device signs the message, not a digest. A
message of up to 12 KiB goes in one `MlDsaSign`. A longer one goes as
`MlDsaSignInit`, any number of `MlDsaSignUpdate` of up to 12 KiB, and
`MlDsaSignFinal`, which returns the signature. The device keeps only a running hash,
so length is unlimited. It holds one such operation at a time; starting another drops
the first, and the operation ends with the login. The context string is up to 255
bytes. Every signature mixes in 32 fresh random bytes; deterministic signing is not
offered.

`MlDsaSignMu` signs a value the host has already computed: mu, the 64-byte hash FIPS
204 makes of the public key, the context and the message,

```
tr = SHAKE256(public key, 64 bytes)
mu = SHAKE256(tr || 0x00 || len(context) || context || message, 64 bytes)
```

The signature is the one the device would make over the message, and verifies the
same way. The device never sees the message, so it holds nothing between requests
and any number of signatures can be under way at once. FIPS 204 allows mu to be
computed outside the module that holds the key.

No request returns a secret, except inside a backup sealed under the officer's
passphrase (see BACKUP).

## BACKUP

A backup holds every key on the token with its label, id and usage, and the last
handle given out. It holds no PIN, token label or device secret, so it can be
restored onto any baohsm token, which keeps its own PINs.

- The officer sets the passphrase with `SetBackupPassphrase`. Replacing one needs
  the current one in `old`; while none is set `old` is ignored. The token keeps the
  key derived from the passphrase, not the passphrase, so taking a backup needs only
  the officer's login, but the officer cannot choose what it is sealed under without
  knowing the passphrase already.
- The key is Argon2id (version 0x13, one lane) over the passphrase with a 16-byte
  random salt, 256 KiB of memory and 64 passes, about 2 s on a Dabao. Cost and salt
  are kept with the key and written into every backup.
- `BackupRead` at offset 0 seals a new backup and returns its first 12 KiB; later
  offsets read on in the same backup. An answer shorter than 12 KiB is the last.
- `RestoreWrite` sends a backup in pieces of up to 12 KiB, each at the offset where
  the last ended; offset 0 starts afresh. A backup is at most 64 KiB.
  `RestoreFinish` opens it and stores its keys under their original handles. Only a
  token on which no key has been made since initialisation takes a restore; if
  power cuts one short, running it again finishes it. A token with no backup
  passphrase takes on the one that opened the backup.
- A backup in progress ends with the login.

The file, integers little-endian:

| Field | Size |
|---|---|
| magic `BAOHSMBK` | 8 |
| format, `1` | 1 |
| Argon2id memory, KiB | 4 |
| Argon2id passes | 4 |
| salt | 16 |
| nonce | 12 |
| AES-256-GCM ciphertext and tag | rest |

The header is the additional data. The plaintext is the `postcard` encoding of
`last_handle: u32` and a list of keys, each `handle: u32`, `kind: KeyKind`,
`label: string`, `key_id: bytes`, `usage: Usage` and `secret: bytes`, the secret as
stored (see STORAGE). A device refuses a backup that asks for more than 512 KiB or
256 passes, and any key it could not have made itself.

The `baohsm` command (`host/tool`) drives these requests:

```sh
baohsm backup-passphrase     # officer PIN, current passphrase, new one twice
baohsm backup FILE           # officer PIN; never overwrites FILE
baohsm restore FILE          # officer PIN, passphrase
```

It reads PINs and passphrases from the terminal without echo, or a line each from
standard input, and finds the device as the PKCS#11 module does.

## TRANSPORT

- `BAOHSM_DEVICE` names a serial device. Without it the module connects to the
  emulator's socket, at `BAOHSM_SOCKET` or its default path.
- The module opens the port in raw mode without waiting for a carrier and takes an
  exclusive `flock`, waiting up to 10 seconds. Programs using the module take turns;
  one that stays logged in keeps the others out. The lock is advisory.
- A serial port does not tell the device when the host closes it, so the module sends
  `Reset` when it opens the port and when it releases it. Before the first it sends a
  zero byte to end any partial frame, and discards anything that arrives before the
  answer.
- While waiting for an answer on a serial port the module sends a lone zero byte after
  5 ms and then at growing intervals up to 250 ms. The Xous USB serial service hands
  received bytes to the application only when more bytes arrive, so without this a
  request could go unseen.
- The module gives up on an answer after 10 seconds and closes its sessions. Nothing
  is retried. A request too large for one message is refused with
  `CKR_DATA_LEN_RANGE` and changes nothing.

## PKCS#11 MODULE

`host/pkcs11` builds a Cryptoki 3.2 `cdylib` with one slot and one token.

Functions: `C_Initialize`, `C_Finalize`, `C_GetInfo`, `C_GetFunctionList`,
`C_GetSlotList`, `C_GetSlotInfo`, `C_GetTokenInfo`, `C_GetMechanismList`,
`C_GetMechanismInfo`, `C_InitToken`, `C_InitPIN`, `C_SetPIN`, `C_OpenSession`,
`C_CloseSession`, `C_CloseAllSessions`, `C_GetSessionInfo`, `C_Login`, `C_Logout`,
`C_GenerateRandom`, `C_GenerateKey`, `C_GenerateKeyPair`, `C_DestroyObject`,
`C_GetAttributeValue`, `C_FindObjectsInit`, `C_FindObjects`, `C_FindObjectsFinal`,
`C_EncryptInit`, `C_Encrypt`, `C_EncryptUpdate`, `C_EncryptFinal`, `C_DecryptInit`,
`C_Decrypt`, `C_DecryptUpdate`, `C_DecryptFinal`, `C_SignInit`, `C_Sign`,
`C_SignUpdate`, `C_SignFinal`. Everything else returns `CKR_FUNCTION_NOT_SUPPORTED`.
There is no `C_Verify`: verification needs only the public key.

Mechanisms:

- `CKM_AES_KEY_GEN`, `CKM_AES_GCM`. Both layouts of `CK_GCM_PARAMS`, with and without
  `ulIvBits`, are accepted. The update calls return nothing and the whole result comes
  from the final call, within the 12 KiB limit.
- `CKM_EC_KEY_PAIR_GEN`, `CKM_ECDSA`, `CKM_ECDSA_SHA256`, `CKM_ECDSA_SHA384`,
  `CKM_ECDSA_SHA512`. With a hashing mechanism the module hashes, so the message may
  arrive in parts; `CKM_ECDSA` takes its digest in one piece.
- `CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA`. The parameter set comes from
  `CKA_PARAMETER_SET`. The context comes from `CK_SIGN_ADDITIONAL_CONTEXT`, and
  `CKH_DETERMINISTIC_REQUIRED` is refused. The module computes mu as the message
  arrives and `C_SignFinal` sends it with `MlDsaSignMu`, so a session keeps only a
  running hash, however long the message.

Objects: an AES key is one secret key object; a key pair is a private and a public key
object, and destroying the private key destroys the pair. Every key is a token object
that is private, sensitive and not extractable. `CKA_VALUE` of an ML-DSA public key is
its encoding; the private `CKA_VALUE` and `CKA_SEED` cannot be read. A template that
asks for something the token cannot do (extractable, a session object) is refused.
One that only asks for weaker protection (not sensitive, not private) is accepted and
the key is protected anyway. `CKA_DERIVE` true, which `pkcs11-tool` asks for on every
EC key, is accepted and ignored; the key cannot derive and `CKA_DERIVE` reads false. Set `BAOHSM_DEBUG=1` to see which attribute
a refusal was about.

## SECURITY CONSIDERATIONS

- PINs cross the link in the clear. A host that can read the link can usually read
  the PIN where it is typed as well, but the cable is not protected.
- A program that exits without sending `Reset` leaves the device logged in until the
  next user of the module resets it. Meanwhile anything that can open the port has
  that login. The device does not yet notice the host going away.
- The PIN key is one HKDF step with no work factor. A short PIN falls quickly to
  anyone who has the device secret.
- The device does not detect AES-GCM nonce reuse.
- With `MlDsaSignMu`, as with ECDSA, the device signs a hash it cannot check against a
  message. A host that can ask for signatures can ask for one over any message, so
  this gives the host nothing new, but the device cannot log or filter what it signs.
- Each login attempt raises a one-way counter and each successful one writes the
  token state, which spends the chip's write endurance. See PIN ATTEMPTS for the
  counters' lifetime.
- Putting back an older copy of storage never gives back attempts, but it can bring
  back destroyed keys for anyone who knows the PIN. If power fails between storing a
  new PIN and raising its counter, the record it replaced keeps its remaining
  attempts until the new PIN is next tried.
- A backup is only as strong as its passphrase. Argon2id at 256 KiB is a modest cost
  for a determined attacker with a copy of the file; use a long random passphrase.
- The backup passphrase crosses the link in the clear, as PINs do. Someone with the
  officer PIN can take a backup, and test guesses at the passphrase on the device at
  the speed of one Argon2id run each, no faster than offline.
- Damaged key records are reused silently, and buffers that held a PIN are not zeroed.
- The cryptography is RustCrypto (`aes-gcm`, `p256`, `p384`, `p521`, `ml-dsa`). None of
  it has been audited for this use, and its timing and power behaviour on the chip
  have not been measured.

## SEE ALSO

[README.md](../README.md), [DEVELOPMENT.md](../DEVELOPMENT.md).
