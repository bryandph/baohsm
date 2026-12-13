# KSP

## NAME

ksp - the baohsm CNG key storage provider for Windows

## DESCRIPTION

`host/ksp` builds `baohsm_ksp.dll`, a key storage provider for Windows' CNG.
Programs that use CNG, such as `certutil`, `certreq`, `signtool`, .NET's `CngKey`
and the certificate store, reach a key through the provider that holds it; this
one holds the token's. It reaches the device through `host/link`, as the PKCS#11
module does (see [pkcs11.md](pkcs11.md)).

The provider is named `baohsm Key Storage Provider`.

## INSTALLING

From an elevated prompt:

```text
copy baohsm_ksp.dll %SystemRoot%\System32\
regsvr32 %SystemRoot%\System32\baohsm_ksp.dll
```

registers the provider for every user of the machine. CNG records only the DLL's
file name and loads it from System32, as it does its own providers, so
`DllRegisterServer` refuses a copy anywhere else ("The specified path is invalid")
rather than register one that would never be found. `regsvr32 /u` with the same
path removes the provider; keys stay on the device.

To update the provider, rename the old DLL and copy the new one in its place:
Windows will not overwrite a DLL that a program has loaded, but will rename it.

```text
move %SystemRoot%\System32\baohsm_ksp.dll %SystemRoot%\System32\baohsm_ksp.dll.old
copy baohsm_ksp.dll %SystemRoot%\System32\
```

Programs that have the old one loaded, the certificate manager among them, keep it
until they restart; delete the `.old` file once none does. There is no need to
register the provider again.

The provider finds the device from `BAOHSM_DEVICE`, or the emulator from
`BAOHSM_SOCKET`, and checks `BAOHSM_SERIAL` if it is set, as
[pkcs11.md](pkcs11.md) describes. Each program reads its own environment, so set
these for the user, with `setx BAOHSM_DEVICE COM4` for example, rather than in one
prompt.

## KEYS

The provider offers the token's RSA-3072, RSA-4096, ECDSA P-384, ECDSA P-521 and
ML-DSA-44, -65 and -87 keys. A key's CNG name is its label, which the PKCS#11
module shows as `CKA_LABEL`; a key with no label is not listed. Two keys with the
same label cannot be opened by name, since the wrong one would sign;
`NCryptOpenKey` refuses both with `NTE_BAD_KEYSET`. AES and Ed25519 keys stay out
of sight: CNG's key storage interface has no place for them yet.

Algorithms for `NCryptCreatePersistedKey`: `RSA`, `ECDSA_P384`, `ECDSA_P521`,
`ECDSA` with the `ECCCurveName` property set to `nistP384` or `nistP521`, and
`ML-DSA` with the `ParameterSetName` property set to `44`, `65` or `87`, as
Microsoft's providers ask; until it is set, `NCryptFinalizeKey` returns
`NTE_BAD_KEY_STATE`. As in Microsoft's providers, an ML-DSA key's `Length` is the
size of its encoded public key in bits: 10496, 15616 or 20736.

- An RSA key is 3072 bits unless `Length` says 4096. Other sizes are refused.
- An RSA key signs and decrypts unless `Key Usage` says one of them. An ECDSA key
  only signs.
- The device makes the key at `NCryptFinalizeKey`, and the call waits for it. On a
  Dabao an RSA-3072 key takes about 5 s and an RSA-4096 key about 14 s, longer when
  the search for primes runs long (see [benchmark.md](benchmark.md)); the other
  kinds take well under a second.
- A name in use is refused with `NTE_EXISTS`. With `NCRYPT_OVERWRITE_KEY_FLAG`
  the old key is destroyed, after the new one exists.
- The new key's `CKA_ID` is 16 random bytes from the device.
- A key without a name would be ephemeral, which a key on the device cannot be;
  it is refused with `NTE_NOT_SUPPORTED`.
- `Export Policy` is always 0: the private half never leaves the device.
  `NCryptImportKey` is refused.
- `UI Policy` (`NCRYPT_UI_POLICY`), which the certificate enrolment wizard sets on
  every key it makes, is taken before `NCryptFinalizeKey` with no flags or
  `NCRYPT_UI_PROTECT_KEY_FLAG`: no key is used without the PIN. Its title, friendly
  name and description go in the PIN dialog. `NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG`
  and the other flags are refused with `NTE_NOT_SUPPORTED`, since the PIN is kept
  for the process and the device cannot ask at every use. Read back, every key's
  policy is `NCRYPT_UI_PROTECT_KEY_FLAG`, without the strings, which the device does
  not keep.

## OPERATIONS

On the device:

- `NCryptSignHash` with ECDSA, over a hash of 20 to 64 bytes. The signature is `r`
  then `s`, each as wide as the field, which is CNG's form.
- `NCryptSignHash` with RSA, padded with PKCS#1 v1.5 (`BCRYPT_PAD_PKCS1`) or PSS
  (`BCRYPT_PAD_PSS`), over SHA-256, SHA-384 or SHA-512. PKCS#1 v1.5 without a
  hash signs the `DigestInfo` the program built. SHA-1 is refused.
- `NCryptSignHash` with ML-DSA (FIPS 204). Without padding the input is the message
  and the context is empty. With `NCRYPT_PAD_PQDSA_FLAG` and a
  `BCRYPT_PQDSA_PADDING_INFO`, the context is up to 255 bytes, and a
  `pszPrehashAlgId` of `SHA256`, `SHA384` or `SHA512` makes it HashML-DSA, whose
  input is the message's hash. The provider works out mu, the value ML-DSA signs,
  from the public key, so a message of any length goes to the device as 64 bytes.
  BCrypt's flag for a mu the program worked out, `BCRYPT_MLDSA_EXTERNAL_MU`, is not
  offered: to a key storage provider its value is `NCRYPT_SILENT_FLAG`.
- `NCryptDecrypt` with RSA-OAEP over SHA-1, SHA-256, SHA-384 or SHA-512, with a
  label of up to 1024 bytes. PKCS#1 v1.5 decryption is refused, as the device does
  not do it.

With the public key, by Windows' own primitives: `NCryptEncrypt` and
`NCryptVerifySignature`; for ML-DSA that needs a Windows that has it, Windows 11
24H2 or Server 2025 on. `NCryptExportKey` gives the public half as
`RSAPUBLICBLOB`, `ECCPUBLICBLOB`, `PQDSAPUBLICBLOB` or `PUBLICBLOB`.

Not offered: ECDH (`NCryptSecretAgreement`, `NCryptDeriveKey`), `NCryptPromptUser`,
`NCryptNotifyChangeKey`, and the key derivation and claim functions of version 2
of the interface.

## PIN

The provider logs in when a call first needs the keys, listing them included.

- A program may give the user PIN itself, as the `SmartCardPin` property
  (`NCRYPT_PIN_PROPERTY`) of the provider or of a key. Setting it logs in at once,
  so a wrong PIN is reported then, as `SCARD_W_WRONG_CHV`, and a blocked one as
  `SCARD_W_CHV_BLOCKED`.
- Otherwise the provider asks the user in a dialog of its own. It shows the text the
  program set as `Use Context`, and is owned by the window the program set as
  `HWND Handle`. For a key being made, the key's `UI Policy` titles it and names the
  key. While the PIN is wrong it asks again, saying so; the device counts
  each wrong PIN. A PIN shorter than 6 or longer than 64 characters is not sent, so
  it is not counted. Cancel returns `SCARD_W_CANCELLED_BY_USER`.
- A call made with `NCRYPT_SILENT_FLAG` never asks: without a PIN it returns
  `NTE_SILENT_CONTEXT`.
- A program whose window station the user cannot see, such as a service, is never
  shown the dialog, which nobody could answer: the call returns
  `SCARD_W_CARD_NOT_AUTHENTICATED`.

The dialog's text box is cleared as it closes, and the PIN read from it is kept in
memory that is zeroed when dropped.

`cargo test -p baohsm-ksp -- --ignored the_dialog_shows` shows the dialog, to look
at.

## TRANSPORT

One program has one link to the device, however many provider handles it opens:
the device logs in per link, and a serial port takes one program at a time. The
link opens at the first call that needs it and closes when the last provider handle
is freed. The provider keeps the PIN, given or typed, for the life of the process, in memory
that is zeroed when dropped, as Windows' smart card provider does: programs such as
`certreq` free the provider and open it again several times in one task, and would
otherwise ask each time. A PIN that turns out wrong, as when it was changed
elsewhere, is forgotten, and the user is asked for the new one.

While a program holds the provider open, other programs cannot reach a device on a
serial port. A link that fails is dropped, and the call returns
`NTE_DEVICE_NOT_READY`; the next call opens it again.

## CERTIFICATES

To have a certificate authority issue a certificate for a key on the token, enrol
through this provider, by any of Windows' usual ways:

- The certificate manager's enrolment wizard (`certmgr.msc`, then All Tasks,
  Request New Certificate). Under the template's Details, Properties, Private Key,
  Cryptographic Service Provider, choose `baohsm Key Storage Provider` and only it,
  with a key length and algorithm the template allows. Without that the wizard makes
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
the provider: a template that lists providers of its own (as "Requests must use
one of the following providers") is not offered for this one. The wizard asks for
the PIN once, titled as the template's key is, and the certificate it installs in
the user's store points at the key on the token.

`certutil -user -store My` tests each certificate's key with a signature, and so
asks for the PIN; `certutil -user -silent -store My` lists without asking.

ML-DSA certificates need a certificate authority whose Windows knows ML-DSA;
Windows Server 2022's does not.

## SECURITY CONSIDERATIONS

- The provider runs inside each program that opens it, with that program's rights,
  and the PIN passes through the program's memory.
- As with the PKCS#11 module, the link is neither encrypted nor authenticated.
- Registering the provider needs an administrator, and so does putting it in
  System32, which only administrators can write to: any program that opens the
  provider loads whatever `baohsm_ksp.dll` is there.

## SEE ALSO

[pkcs11.md](pkcs11.md), [token.md](token.md), [development.md](development.md),
[README.md](../README.md).
