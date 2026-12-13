# KSP

## NAME

ksp - the baohsm CNG key storage provider for Windows

## DESCRIPTION

`host/ksp` builds `baohsm_ksp.dll`, a key storage provider for Windows' CNG,
registered as `baohsm Key Storage Provider`. Programs that use CNG, such as
`certutil`, `certreq`, `signtool`, .NET's `CngKey` and the certificate store, reach
a key through the provider that holds it; this one holds the token's. It reaches
the device through `host/link`, as the PKCS#11 module does (see
[pkcs11.md](pkcs11.md)).

## INSTALLING

From an elevated prompt:

```text
copy baohsm_ksp.dll %SystemRoot%\System32\
regsvr32 %SystemRoot%\System32\baohsm_ksp.dll
```

This registers the provider for every user of the machine. CNG records only the
DLL's file name and loads it from System32, as it does its own providers, so
`DllRegisterServer` refuses a copy anywhere else ("The specified path is invalid").
Registering again is harmless. `regsvr32 /u` with the same path removes the
provider; keys stay on the device.

To update the provider, rename the old DLL and copy the new one in its place.
Windows will not overwrite a DLL that a program has loaded, but will rename it:

```text
move %SystemRoot%\System32\baohsm_ksp.dll %SystemRoot%\System32\baohsm_ksp.dll.old
copy baohsm_ksp.dll %SystemRoot%\System32\
```

Programs that have the old DLL loaded, the certificate manager among them, keep it
until they restart; delete the `.old` file once none does. The provider need not be
registered again.

The provider finds the device from `BAOHSM_DEVICE` (a COM port), or the emulator
from `BAOHSM_SOCKET` (a named pipe), and checks `BAOHSM_SERIAL` if it is set, as
[pkcs11.md](pkcs11.md) describes. Each program reads its own environment, so set
these for the user, for example with `setx BAOHSM_DEVICE COM4`, rather than in one
prompt.

## KEYS

The provider offers the token's RSA-3072, RSA-4096, ECDSA P-384, ECDSA P-521 and
ML-DSA-44, -65 and -87 keys. A key's CNG name is its label, which the PKCS#11
module shows as `CKA_LABEL`; a key with no label is not listed. `NCryptOpenKey`
returns `NTE_BAD_KEYSET` for a name that no key has, and also for one that two keys
share, since the wrong one could sign. AES and Ed25519 keys are not offered: CNG's
key storage interface has no place for them.

`NCryptCreatePersistedKey` takes these algorithms:

- `RSA`. The key is 3072 bits unless `Length` is set to 4096; other sizes are
  refused.
- `ECDSA_P384` and `ECDSA_P521`, or `ECDSA` with the curve chosen by
  `ECCCurveName` (`nistP384` or `nistP521`) or by `Length` (384 or 521).
- `ML-DSA`, with the parameter set chosen by `ParameterSetName` (`44`, `65` or
  `87`), as Microsoft's providers ask. As in Microsoft's providers, an ML-DSA key's
  `Length` is the size of its encoded public key in bits, 10496, 15616 or 20736,
  and setting it also chooses the parameter set.

For `ECDSA` and `ML-DSA`, `NCryptFinalizeKey` returns `NTE_BAD_KEY_STATE` until a
curve or parameter set is chosen. Once chosen, it cannot be changed.

- The name is 1 to 64 bytes. A key without a name would be ephemeral, which a key
  on the device cannot be; it is refused with `NTE_NOT_SUPPORTED`.
- An RSA key signs and decrypts unless `Key Usage` limits it to one. ECDSA and
  ML-DSA keys only sign; asking for key agreement is refused.
- The device makes the key at `NCryptFinalizeKey`, and the call waits for it. On a
  Dabao an RSA-3072 key takes about 6 s and an RSA-4096 key about 14 s, longer when
  the search for primes runs long (see [benchmark.md](benchmark.md)); the other
  kinds take well under a second.
- A name in use is refused with `NTE_EXISTS`. With `NCRYPT_OVERWRITE_KEY_FLAG` the
  old key is destroyed once the new one exists.
- The new key's `CKA_ID` is 16 random bytes from the device.
- `Export Policy` is always 0, and setting anything else is refused: the private
  half never leaves the device. `NCryptImportKey` is refused.
- `UI Policy` (`NCRYPT_UI_POLICY`), which the certificate enrolment wizard sets on
  every key it makes, is accepted before `NCryptFinalizeKey` with no flags or with
  `NCRYPT_UI_PROTECT_KEY_FLAG`, which the provider always enforces: no key is used
  without the PIN. Its title, friendly name and description go in the PIN dialog.
  `NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG` and other flags are refused with
  `NTE_NOT_SUPPORTED`, since the PIN is kept for the process and the provider
  cannot ask at every use. Read back, every key's policy is
  `NCRYPT_UI_PROTECT_KEY_FLAG`, without the strings, which the device does not
  keep.

## OPERATIONS

On the device:

- `NCryptSignHash` with ECDSA, over a hash of 20 to 64 bytes. The signature is `r`
  then `s`, each as wide as the field, which is CNG's form.
- `NCryptSignHash` with RSA, padded with PKCS#1 v1.5 (`BCRYPT_PAD_PKCS1`) or PSS
  (`BCRYPT_PAD_PSS`), over SHA-256, SHA-384 or SHA-512. PKCS#1 v1.5 without a hash
  algorithm signs the `DigestInfo` the program built. SHA-1 is refused.
- `NCryptSignHash` with ML-DSA (FIPS 204). Without padding the input is the message
  and the context is empty. With `NCRYPT_PAD_PQDSA_FLAG` and a
  `BCRYPT_PQDSA_PADDING_INFO`, the context is up to 255 bytes, and a
  `pszPrehashAlgId` of `SHA256`, `SHA384` or `SHA512` selects HashML-DSA, whose
  input is the message's hash. The provider computes mu, the value ML-DSA signs,
  from the public key, so a message of any length reaches the device as 64 bytes.
  BCrypt's flag for a mu the program computed, `BCRYPT_MLDSA_EXTERNAL_MU`, is not
  offered: to a key storage provider its value means `NCRYPT_SILENT_FLAG`.
- `NCryptDecrypt` with RSA-OAEP over SHA-1, SHA-256, SHA-384 or SHA-512, with a
  label of up to 1024 bytes. PKCS#1 v1.5 decryption is refused, as the device does
  not do it.

With the public key, by Windows' own primitives: `NCryptEncrypt` (RSA) and
`NCryptVerifySignature`. ML-DSA verification needs a Windows that has ML-DSA,
Windows 11 24H2 or Server 2025 and later. `NCryptExportKey` gives the public half
as `RSAPUBLICBLOB`, `ECCPUBLICBLOB`, `PQDSAPUBLICBLOB` or `PUBLICBLOB`.

Not offered: ECDH (`NCryptSecretAgreement`, `NCryptDeriveKey`), `NCryptPromptUser`,
`NCryptNotifyChangeKey`, and the key derivation and claim functions of version 2
of the interface.

## PIN

The provider logs in at the first call that needs the keys, including listing them.

- A program may give the user PIN itself, as the `SmartCardPin` property
  (`NCRYPT_PIN_PROPERTY`) of the provider or of a key. Setting it logs in at once,
  so a wrong PIN is reported then, as `SCARD_W_WRONG_CHV`, and a blocked one as
  `SCARD_W_CHV_BLOCKED`.
- Otherwise the provider asks the user in a dialog of its own. The dialog shows the
  text the program set as `Use Context` and is owned by the window the program set
  as `HWND Handle`; for a key being made, the key's `UI Policy` titles it and names
  the key. While the PIN is wrong the dialog asks again, saying so; the device
  counts each wrong PIN. A PIN outside 6 to 64 bytes is not sent, so it is not
  counted. Cancel returns `SCARD_W_CANCELLED_BY_USER`.
- A call made with `NCRYPT_SILENT_FLAG` never asks: without a PIN it returns
  `NTE_SILENT_CONTEXT`.
- A program whose window station is not visible, such as a service, is never shown
  the dialog, which nobody could answer: the call returns
  `SCARD_W_CARD_NOT_AUTHENTICATED`.

The provider keeps the PIN, given or typed, for the life of the process, as
Windows' smart card provider does: programs such as `certreq` free the provider and
open it again several times in one task, and would otherwise ask each time. A kept
PIN that turns out wrong, as when it was changed elsewhere, is forgotten, and the
user is asked for the new one. The PIN is held in memory that is zeroed when
dropped, and the dialog's text box is cleared as it closes.

`cargo test -p baohsm-ksp -- --ignored the_dialog_shows` shows the dialog.

## TRANSPORT

One program has one link to the device, however many provider handles it opens:
the device logs in per link, and a serial port takes one program at a time. The
link opens at the first call that needs it and closes when the last provider handle
is freed. While it is open, other programs cannot reach a device on a serial port.

A link that fails is dropped, and the call returns `NTE_DEVICE_NOT_READY`; the next
call opens it again and logs in with the kept PIN. A device that has forgotten the
login, as after a reset, is logged in again the same way.

## CERTIFICATES

To have a certificate authority issue a certificate for a key on the token, enrol
through this provider in any of Windows' usual ways:

- The certificate manager's enrolment wizard (`certmgr.msc`, then All Tasks,
  Request New Certificate). Under the template's Details, Properties, Private Key,
  Cryptographic Service Provider, choose `baohsm Key Storage Provider` and only it,
  with a key length and algorithm the template allows. Otherwise the wizard makes
  the key in the Microsoft Software Key Storage Provider.
- `certreq -new` with an INF that names the provider:

  ```text
  [NewRequest]
  Subject = "CN=example"
  ProviderName = "baohsm Key Storage Provider"
  KeyAlgorithm = ECDSA_P384
  KeyLength = 384
  RequestType = PKCS10
  ```

  then `certreq -submit` and `certreq -accept`.

An Active Directory Certificate Services template must let the requester choose
the provider: one that lists its own providers ("Requests must use one of the
following providers") does not offer this one. The wizard asks for the PIN once,
with the title the template gives the key, and the certificate it installs in the
user's store points at the key on the token.

`certutil -user -store My` tests each certificate's key with a signature, and so
asks for the PIN; `certutil -user -silent -store My` lists without asking.

ML-DSA certificates need a certificate authority whose Windows knows ML-DSA;
Windows Server 2022 does not.

## SECURITY CONSIDERATIONS

- The provider runs inside each program that opens it, with that program's rights,
  and the PIN passes through the program's memory.
- As with the PKCS#11 module, the link is neither encrypted nor authenticated.
- Any program that opens the provider loads whatever `baohsm_ksp.dll` is in
  System32. Only an administrator can put it there or register it.

## SEE ALSO

[pkcs11.md](pkcs11.md), [token.md](token.md), [benchmark.md](benchmark.md),
[development.md](development.md), [README.md](../README.md).
