# PROTOCOL

## NAME

protocol - the baohsm wire protocol

## DESCRIPTION

The host and the device exchange requests and responses over a byte stream: USB
serial (CDC) for a Dabao; for the emulator, a Unix socket, a pseudo-terminal, or on
Windows a named pipe. Messages are serialised with `postcard`, cut into frames, and
each frame is COBS-encoded with a checksum. The definitions live in `proto/`. This
document describes protocol version 1. The token behind it is described in
[token.md](token.md), and the host side in [pkcs11.md](pkcs11.md).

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
belongs to another message, would make the message too long, or is empty with the
`more` flag set, and starts afresh with the next fragment numbered 0.

A zero byte with nothing before it is not a frame and is skipped anywhere, including
between the fragments of one message. A frame that fails to decode or whose checksum
does not match is dropped without an answer.

## ENCODING

Message bodies use `postcard`. An enum is a varint of the variant's position,
counted from 0, followed by its fields; `u16` and `u32` are varints; `u8` and `bool`
are one byte; byte strings and UTF-8 strings are a varint length and the bytes;
`Option` is a byte 0 or 1 and then the value; struct fields follow in order. Variant
positions are part of the protocol, so new variants go only at the end.

## REQUESTS

| # | Request | Fields | Needs |
|---|---|---|---|
| 0 | `Hello` | | nothing |
| 1 | `Status` | | nothing |
| 2 | `GetRandom` | `len: u16`, at most 1,024 | nothing |
| 3 | `InitToken` | `so_pin: bytes`, `label: string` | see [token.md](token.md) |
| 4 | `InitPin` | `pin: bytes` | officer |
| 5 | `SetPin` | `old: bytes`, `new: bytes` | see [token.md](token.md) |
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
| 25 | `RsaPkcs1Sign` | `handle: u32`, `data: bytes` | user |
| 26 | `RsaPssSign` | `handle: u32`, `hash: HashAlg`, `salt_len: u16`, `digest: bytes` | user |
| 27 | `RsaOaepDecrypt` | `handle: u32`, `hash: HashAlg`, `label: bytes`, `ciphertext: bytes` | user |
| 28 | `Ed25519Sign` | `handle: u32`, `message: bytes` | user |
| 29 | `Collateral` | | nothing |

`Reset` ends any login and any operation in progress, as closing the link would.
`Collateral` reports what the chip shows about its collateral keys, which Baochip
asks to see before it signs a third-party boot1; [oem-signing.md](oem-signing.md)
has the procedure. The emulator answers it with `Unsupported`.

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
| 7 | `Data` | bytes: ciphertext, plaintext, a signature or a piece of a backup |
| 8 | `Collateral` | `CollateralInfo` |

## TYPES

- `Role`: 0 `User`, 1 `SecurityOfficer`.
- `KeyKind`: 0 `Aes256`, 1 `RetiredEcP256`, 2 `EcP384`, 3 `MlDsa44`, 4 `MlDsa65`,
  5 `MlDsa87`, 6 `EcP521`, 7 `Rsa3072`, 8 `Rsa4096`, 9 `Ed25519`. Number 1 is
  reserved so that no other kind moves; the device refuses to make or use a P-256
  key.
- `HashAlg`: 0 `Sha1`, 1 `Sha224`, 2 `Sha256`, 3 `Sha384`, 4 `Sha512`.
- `Usage`: six `bool`s, in order `encrypt`, `decrypt`, `sign`, `verify`, `wrap`,
  `unwrap`. Fixed when the key is generated.
- `HelloInfo`: `protocol: u8`, `firmware: (u8, u8, u8)`, `model: string`,
  `serial: string`, `developer: bool`. `developer` is true on the emulator, on a chip
  in developer mode, in OEM mode without all secret collateral slots keyed, or if
  the chip cannot report the developer counter or collateral state. A false value
  alone does not establish that the boot chain is secure.
- `StatusInfo`: `initialized: bool`, `label: string`, `user_pin_set: bool`,
  `login: Option<Role>`, `user_tries_left: u8`, `so_tries_left: u8`, `objects: u16`.
  A tries count is 0 for a PIN that is locked or not set. `objects` is 0 unless the
  user is logged in.
- `ObjectInfo`: `handle: u32`, `kind: KeyKind`, `label: string`, `key_id: bytes`,
  `usage: Usage`, `public: bytes`. `public` is the uncompressed SEC1 point of an EC
  key, the modulus of an RSA key (big-endian, as long as the key; the public exponent
  is always 65537), the 32-byte public key of an Ed25519 key, the encoded public key
  of an ML-DSA key, and empty for an AES key.
- `CollateralInfo`: `oem_mode: u32`, `secret: CollateralState`, `public: [u8; 32]`.
  `oem_mode` is the chip's OEM_MODE one-way counter. `secret` says what the three
  secret collateral slots hold, without reading them out: 0 `Keyed` (each holds
  something other than all zeros or all erase value), 1 `Erased` (all erase value),
  2 `Mixed` (anything else). `public` is the fourth slot, which exists to be
  disclosed.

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
| 5 | `PinLength` | PIN or backup passphrase too short or too long. | `CKR_PIN_LEN_RANGE` |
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
| 16 | `DecryptFailed` | The tag or the OAEP padding did not verify. | `CKR_ENCRYPTED_DATA_INVALID` |
| 17 | `NoOperation` | No multi-part operation to continue. | `CKR_DEVICE_ERROR` |
| 18 | `NoBackupPassphrase` | No backup passphrase is set. | `CKR_FUNCTION_FAILED` |
| 19 | `PassphraseIncorrect` | Wrong passphrase, or a damaged backup. | `CKR_PIN_INCORRECT` |
| 20 | `TokenNotEmpty` | Keys have been made since initialisation. | `CKR_FUNCTION_FAILED` |
| 21 | `Unsupported` | The device cannot answer this request. | `CKR_FUNCTION_NOT_SUPPORTED` |

## OPERATIONS

**AES-GCM.** One request carries the whole message: at most 12 KiB of data and 1 KiB
of additional data. The nonce must be 12 bytes and the tag is always 16. The caller
supplies the nonce and must never repeat one under the same key; the device does not
check. Encryption returns ciphertext followed by the tag. Decryption returns nothing
unless the tag verifies. On a Dabao the counter mode runs on the chip's AES engine
when it passes its start-up check; 12 KiB takes 25 ms there, against 28 ms in
software.

**ECDSA.** The device signs a digest of 20 to 64 bytes that the host computed, with
P-384 or P-521, and returns `r` followed by `s`, each as wide as the curve's field.
The per-signature nonce is derived from the key and the digest (RFC 6979). On a
Dabao a signature takes 21 ms with P-384 and 37 ms with P-521, with the nonce times
the base point worked out on the chip's public-key engine; in software, used if the
engine is not working, it takes 0.31 s and 0.64 s. Making a key takes about 0.15 s
and 0.32 s: its public key is always worked out in software.

**RSA.** Keys are 3072 or 4096 bits with public exponent 65537. On a Dabao, making
one takes 5 to 7 s for 3072 bits and 10 to 17 s for 4096, with the public-key engine
turning down candidates that are not prime; in software it takes 30 to 80 s and 20 s
to 8 minutes. The time varies with how long the search for primes runs. A private
operation takes 0.08 s with a 3072-bit key and 0.17 s with a 4096-bit one on the
engine, and about twice that for the first after a login and every 32nd after it; in
software it takes 1.5 s and 3.2 s.

`RsaPkcs1Sign` pads `data` as RSASSA-PKCS1-v1_5 (RFC 8017) and signs it; the host
supplies the `DigestInfo`, or any data at least 11 bytes shorter than the key.
`RsaPssSign` signs a digest of the named hash with RSASSA-PSS, MGF1 on the same hash
and a fresh salt of `salt_len` bytes; SHA-1 is refused. `RsaOaepDecrypt` takes a
ciphertext as long as the key and returns the message, or `DecryptFailed` without
saying which check failed. The label is at most 1 KiB and MGF1 uses the named hash.
There is no RSA encryption or verification request: both need only the public key.

**Ed25519.** The pure form of RFC 8032: the device signs a message of up to 12 KiB
in one request and returns the 64-byte signature. Ed25519ph and contexts are not
offered.

**ML-DSA.** The pure form of FIPS 204: the device signs the message, not a digest. A
message of up to 12 KiB goes in one `MlDsaSign`. A longer one goes as
`MlDsaSignInit`, any number of `MlDsaSignUpdate` of up to 12 KiB each, and
`MlDsaSignFinal`, which returns the signature. The device keeps only a running hash,
so length is unlimited. It holds one such operation at a time; starting another drops
the first, and the operation ends with the login. The context string is up to 255
bytes. Every signature mixes in 32 fresh random bytes; deterministic signing is not
offered.

While someone is logged in, the device keeps the keys it last signed with in their
expanded form, up to about 160 KiB of them, which saves 39 to 107 ms on each later
signature with the same key; it forgets them at logout and whenever a key is
destroyed. A signature takes a varying number of attempts: on a Dabao the median is
66 ms, 100 ms and 109 ms for ML-DSA-44, 65 and 87, and a few take 300 to 450 ms.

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
passphrase (see BACKUP in [token.md](token.md)).

## SECURITY CONSIDERATIONS

- Everything crosses the link in the clear, with a checksum and no authentication:
  PINs, the backup passphrase, and the plaintext going into AES-GCM and coming out
  of AES-GCM and OAEP decryption. A host that can read the link can usually read
  the PIN where it is typed as well, but the cable is not protected.
- A login belongs to the link, not to a program. The device cannot tell who is
  writing to the port, and a serial port does not tell it when the host closes it:
  the login lasts until `Logout`, `Reset` or power loss.
- The device does not detect AES-GCM nonce reuse.
- With `MlDsaSignMu`, as with ECDSA and RSA, the device signs a hash it cannot check
  against a message. A host that can ask for signatures can ask for one over any
  message, so this gives the host nothing new, but the device cannot log or filter
  what it signs.

## SEE ALSO

[token.md](token.md), [pkcs11.md](pkcs11.md),
[README.md](../README.md), [development.md](development.md).
