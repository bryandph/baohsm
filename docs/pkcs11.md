# PKCS11

## NAME

pkcs11 - the baohsm PKCS#11 module and its link to the device

## DESCRIPTION

`host/pkcs11` is the PKCS#11 module programs load to use the token. It and the
`baohsm` command reach the device through `host/link`, which speaks the protocol in
[protocol.md](protocol.md).

## MODULE

`host/pkcs11` builds a Cryptoki 3.2 `cdylib` with one slot and one token.

Functions: `C_Initialize`, `C_Finalize`, `C_GetInfo`, `C_GetFunctionList`,
`C_GetSlotList`, `C_GetSlotInfo`, `C_GetTokenInfo`, `C_GetMechanismList`,
`C_GetMechanismInfo`, `C_InitToken`, `C_InitPIN`, `C_SetPIN`, `C_OpenSession`,
`C_CloseSession`, `C_CloseAllSessions`, `C_GetSessionInfo`, `C_Login`, `C_Logout`,
`C_GenerateRandom`, `C_GenerateKey`, `C_GenerateKeyPair`, `C_DestroyObject`,
`C_GetAttributeValue`, `C_FindObjectsInit`, `C_FindObjects`, `C_FindObjectsFinal`,
`C_EncryptInit`, `C_Encrypt`, `C_EncryptUpdate`, `C_EncryptFinal`, `C_DecryptInit`,
`C_Decrypt`, `C_DecryptUpdate`, `C_DecryptFinal`, `C_SignInit`, `C_Sign`,
`C_SignUpdate`, `C_SignFinal`, `C_GetInterfaceList`, `C_GetInterface`. Everything
else returns `CKR_FUNCTION_NOT_SUPPORTED`. There is no `C_Verify`: verification needs
only the public key.

Interfaces: `C_GetInterfaceList` offers three, all named `PKCS 11` with no flags,
whose function lists are versions 3.2, 3.0 and 2.40. `C_GetInterface` with no name
and no version gives 3.2; the 2.40 list is the one `C_GetFunctionList` gives. Each
list holds the same functions, and the functions new in 3.0 and 3.2 return
`CKR_FUNCTION_NOT_SUPPORTED`, apart from the two above. `C_GetInfo` reports
Cryptoki 2.40 whichever list it came from, because NSS takes the version from
`C_GetInfo` rather than from the list, and would otherwise look for 3.x functions
past the end of the 2.40 list.

Mechanisms:

- `CKM_AES_KEY_GEN`, `CKM_AES_GCM`. Both layouts of `CK_GCM_PARAMS`, with and without
  `ulIvBits`, are accepted. The update calls return nothing and the whole result comes
  from the final call, within the 12 KiB limit. A null output pointer only
  queries the length. Submit the part again with a non-null buffer, even when
  the reported length is zero. Final returns CKR_ARGUMENTS_BAD if a nonempty
  query is still pending. AES key generation refuses CKA_WRAP or CKA_UNWRAP
  set to true.
- `CKM_EC_KEY_PAIR_GEN`, `CKM_ECDSA`, `CKM_ECDSA_SHA256`, `CKM_ECDSA_SHA384`,
  `CKM_ECDSA_SHA512`, on P-384 and P-521. With a hashing mechanism the module hashes,
  so the message may arrive in parts; `CKM_ECDSA` takes its digest in one piece.
- `CKM_RSA_PKCS_KEY_PAIR_GEN`, with `CKA_MODULUS_BITS` 3072 or 4096 and
  `CKA_PUBLIC_EXPONENT` 65537 or left out. Both halves show `CKA_MODULUS`,
  `CKA_MODULUS_BITS` and `CKA_PUBLIC_EXPONENT`.
- `CKM_RSA_PKCS` and `CKM_SHA224_RSA_PKCS` to `CKM_SHA512_RSA_PKCS`, for signing only.
  With a hash the module builds the `DigestInfo`; `CKM_RSA_PKCS` signs the data it is
  given, in one piece.
- `CKM_RSA_PKCS_PSS` and `CKM_SHA224_RSA_PKCS_PSS` to `CKM_SHA512_RSA_PKCS_PSS`. MGF1
  must use the mechanism's hash, and the salt must fit beside it in the key.
  `CKM_RSA_PKCS_PSS` takes a digest in one piece.
- `CKM_RSA_PKCS_OAEP`, for `C_Decrypt` with the private key only. The hash is SHA-1 to
  SHA-512, MGF1 uses the same, and a label of up to 1 KiB comes as
  `CKZ_DATA_SPECIFIED` (with no label the source may be left 0). Encryption is left
  to the application, which has the public key; `C_EncryptInit` refuses the
  mechanism. An RSA pair can sign, decrypt or both, but not wrap or unwrap.
- `CKM_EC_EDWARDS_KEY_PAIR_GEN`, `CKM_EDDSA`, for Ed25519 in its pure form.
  `CKA_EC_PARAMS` may be the curve's OID or its name `edwards25519`, as a printable
  string or bare, and reads back as the OID. `CKA_EC_POINT` is the 32-byte key in a
  DER octet string. The message may arrive in parts up to 12 KiB in all; Ed25519ph
  and contexts are refused.
- `CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA`. The parameter set comes from
  `CKA_PARAMETER_SET`. The context comes from `CK_SIGN_ADDITIONAL_CONTEXT`, and
  `CKH_DETERMINISTIC_REQUIRED` is refused. The module computes mu as the message
  arrives and `C_SignFinal` sends it with `MlDsaSignMu`, so a session keeps only a
  running hash, however long the message.

Objects: an AES key is one secret key object; a key pair is a private and a public key
object, and destroying the private key destroys the pair. Every key is a token object
that is private, sensitive and not extractable. The private exponent and primes of an
RSA key cannot be read. `CKA_VALUE` of an ML-DSA public key is its encoding; the
private `CKA_VALUE` and `CKA_SEED` cannot be read. A template that asks for something
the token cannot do (extractable, a session object) is refused. One that only asks
for weaker protection (not sensitive, not private) is accepted and the key is
protected anyway. `CKA_DERIVE` true, which `pkcs11-tool` asks for on every EC key, is
accepted and ignored; the key cannot derive and `CKA_DERIVE` reads false. Set
`BAOHSM_DEBUG` to see which attribute a refusal was about.

`CKA_EXTRACTABLE`, `CKA_NEVER_EXTRACTABLE` and `CKA_LOCAL` describe what PKCS#11 can
do with a key, and no more. No PKCS#11 function takes a key off the token, but the
security officer can export every key in a backup sealed under the backup passphrase
(see [token.md](token.md)), and a key restored from one onto another token still
reads as local and never extractable there.

What the device says of an object is checked before it is passed on: the object must
be the one asked for, its label and identifier within their limits, and its public
key the length a key of its kind has. A device that lists more than 256 objects, or
fails these checks, gets `CKR_DEVICE_ERROR`.

Login state is the device's. If the device answers that nobody is logged in, the
module forgets the login it believed in, so the application can log in again.
`C_Logout` forgets it whatever the device answers.

A null pointer is accepted for any byte string or list whose length is zero, except
a PIN, since the device has no PIN pad. A length that no allocation could have is
`CKR_ARGUMENTS_BAD`, and is refused before anything is read. An encryption or
decryption whose input is too long fails with the length error before any output
length is offered.

After `fork`, the child has no module: what it inherited is dropped without a word
to the device, the parent's link and login are left alone, and every call returns
`CKR_CRYPTOKI_NOT_INITIALIZED` until the child calls `C_Initialize` itself. On Unix,
`C_Initialize` registers `pthread_atfork` handlers so that `fork` waits for any other
thread to leave the module and the child starts with the module unlocked. A fork
therefore waits for a call in progress, which for RSA-4096 key generation can take
up to the module's one-hour limit.

PINs, the requests that carry them, data to encrypt and decrypted answers are zeroed
in the module's memory once used. Copies the application holds are its own.

## TRANSPORT

- `BAOHSM_DEVICE` names a serial device. Without it, `BAOHSM_SOCKET` names the
  emulator's socket. An empty value counts as unset. With neither set there is no
  token: the module reports `CKR_TOKEN_NOT_PRESENT` and the `baohsm` command stops
  with an error. No default path is tried, because whoever could create a socket
  there would be taken for the token and given the PIN.
- `BAOHSM_SERIAL`, if set, is the serial number the device must report, as
  `C_GetTokenInfo` shows it. The module and the `baohsm` command ask the device for it
  each time they connect, before anything else, and treat a device with another
  number as absent, so it is never sent a PIN. The device is not authenticated: this
  catches a different device turning up at the same path, not one that lies.
- On Unix, the module opens the port in raw mode without waiting for a carrier, takes
  an exclusive `flock`, and makes the port exclusive with `TIOCEXCL`, waiting up to
  10 seconds for another program to let go of it. Programs using the module take
  turns; one that stays logged in keeps the others out. The `flock` is advisory.
  Where the driver enforces `TIOCEXCL`, it blocks new unprivileged opens. Existing
  descriptors still work. A forked child closes its inherited descriptor without
  resetting the device or clearing the parent's exclusivity. The owner clears it
  with `TIOCNXCL` before closing the port, because Linux keeps a terminal
  exclusive after its last close for as long as the terminal lives, which for a
  pseudo-terminal is as long as its other end is open.
- On Windows, `BAOHSM_DEVICE` names a COM port, as `COM5` or `\\.\COM5`; a name that
  does not start with `\\` is opened as `\\.\` followed by the name, the only form
  that reaches `COM10` and above. `BAOHSM_SOCKET` names the emulator's named pipe,
  such as `\\.\pipe\baohsm-emu`. Windows gives a COM port to one handle at a time,
  whoever asks, administrators included, so the module needs no lock: another
  program holding the port makes the open fail, and the module tries again for up to
  10 seconds before reporting the port in use. It sets the port to eight data bits,
  no parity and no flow control, raises DTR and RTS as opening a terminal does on
  Unix, and discards what is waiting in either direction. A pipe whose instances are
  all busy is waited for, also up to 10 seconds. Reads and writes are overlapped,
  and one still going at the deadline is cancelled. The pipe is opened at the
  identification level, so whatever serves it can learn who the client is but
  cannot act as it. Pipe names are global on a machine, and the module does not
  check who serves the pipe: use the emulator only where no other user could create
  a pipe of that name first.
- A serial port does not tell the device when the host closes it, so the module sends
  `Reset` when it opens the port and when it releases it, which it does once the
  last session closes. Before the first `Reset` it sends a zero byte to end any
  partial frame, and discards anything that arrives before the answer.
- The device firmware needs the [Xous USB serial fixes](development.md#xous-application).
  Before [#1031](https://github.com/betrusted-io/xous-core/pull/1031), bytes that
  arrived while the application was busy waited for more input. A request could
  go unseen until the module gave up.
- The module gives up on an answer after 10 seconds, or 30 for an RSA signature or
  decryption, 15 minutes for making an RSA-3072 key and an hour for an RSA-4096 key.
  The limit covers the whole exchange, sending the request included, however the
  answer trickles in. Nothing is retried: the module drops the link and closes its
  sessions, and the call returns `CKR_DEVICE_REMOVED`, or `CKR_TOKEN_NOT_PRESENT` if
  no session was open. Making an RSA-4096 key takes about 14 s on a Dabao, or up to
  8 minutes without the public-key engine, and the port stays locked meanwhile.
- A request too large for one message is refused with `CKR_DATA_LEN_RANGE` and
  changes nothing.
- A panic in the module, which would be a bug, does not reach the application: the
  call returns `CKR_GENERAL_ERROR`, and the module drops the link and closes its
  sessions as if the link had failed, since the panic may have come in the middle
  of an exchange. The panic's message goes to standard error.

## CONFORMANCE

OpenSC's `p11test` passes against the module (see [development.md](development.md)),
apart from these departures:

- `C_WaitForSlotEvent` returns `CKR_FUNCTION_NOT_SUPPORTED`, so `wait_test` is
  skipped. The one slot always holds the token; a device that goes away is seen at
  the next call that reaches it.
- PSS signing refuses SHA-1, and PSS and OAEP refuse an MGF1 hash other than the
  mechanism's. `p11test` tries every pair and shows these as not working.
- The module offers no `CKM_ECDH1_DERIVE`, wrapping or unwrapping, and no secret
  key other than AES, so the derive, wrap and secret key tests find nothing to do
  beyond AES encryption.

## SECURITY CONSIDERATIONS

- A program that exits without sending `Reset` leaves the device logged in until the
  next user of the module resets it. Meanwhile anything that can open the port has
  that login. The device does not notice the host going away.
- If the device does not answer the `Reset` sent when the last session closes,
  `C_CloseSession`, `C_CloseAllSessions` and `C_Finalize` return `CKR_DEVICE_ERROR`:
  the session is closed and the port released all the same, but the device may still
  be logged in.
- The link is neither encrypted nor authenticated. PINs, backup passphrases, data to
  encrypt and decrypted data cross it in the clear, and `BAOHSM_SERIAL` is all that
  tells one device from another. Name the device by a path that follows the device,
  such as `/dev/serial/by-id/...` on Linux, not by the order it was plugged in.

## SEE ALSO

[protocol.md](protocol.md), [token.md](token.md), [ksp.md](ksp.md),
[README.md](../README.md), [development.md](development.md).
