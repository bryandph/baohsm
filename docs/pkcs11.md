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
EC key, is accepted and ignored; the key cannot derive and `CKA_DERIVE` reads false.
Set `BAOHSM_DEBUG=1` to see which attribute a refusal was about.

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
- The device firmware needs the fork's USB serial fixes (see
  [DEVELOPMENT.md](../DEVELOPMENT.md)). Without xous-core pull request 1032, bytes
  that arrive while the application is busy wait until more bytes follow, and a
  request can go unseen until the module gives up.
- The module gives up on an answer after 10 seconds and closes its sessions. Nothing
  is retried. A request too large for one message is refused with
  `CKR_DATA_LEN_RANGE` and changes nothing.

## SECURITY CONSIDERATIONS

- A program that exits without sending `Reset` leaves the device logged in until the
  next user of the module resets it. Meanwhile anything that can open the port has
  that login. The device does not yet notice the host going away.

## SEE ALSO

[protocol.md](protocol.md), [token.md](token.md),
[README.md](../README.md), [DEVELOPMENT.md](../DEVELOPMENT.md).
