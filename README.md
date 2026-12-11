# baohsm

## NAME

baohsm - an open hardware security module for the Baochip-1x, with a PKCS#11 module

## SYNOPSIS

```sh
export BAOHSM_DEVICE=/dev/cu.usbmodemXXXX3
pkcs11-tool --module libbaohsm_pkcs11.dylib --login --pin <pin> --list-objects
```

## DESCRIPTION

baohsm holds private CA keys and a secrets-manager unseal key on a Dabao board, behind
PKCS#11 for software flexibility.

The device generates AES-256, EC P-256/P-384/P-521 and ML-DSA-44/65/87 keys. AES keys
encrypt and decrypt with AES-GCM, EC keys sign with ECDSA and ML-DSA keys sign with
ML-DSA. No key leaves the device except in a backup sealed under a passphrase the
security officer sets.

Every key is encrypted under a token key that only a correct PIN opens. On a chip in
OEM mode, the record that holds the token is wrapped under a master key derived from the
chip's collateral keys, which boot0 erases when a boot1 the third party did not sign is
loaded.

## STATUS

Early. Runs on the emulator and on a Dabao developer board over USB serial. On the
board, OpenBao 2.7.3 auto-unseals with a device key, runs an ML-DSA root and
intermediate CA and signs through transit. Smallstep and step-ca 0.30.2 sign and issue
certificates with P-384 and P-256 keys on it.

The collateral hierarchy has been tested with Baochip's published test key: swapping
in a stock boot1 made the token unreadable. The board's A0 silicon lets boot0 itself
be rewritten, so the device protects nothing yet. Nothing is audited.

PIN attempts are counted on the chip's one-way counters, so restoring an older copy
of storage does not give back guesses. The `baohsm` command takes a backup of every key,
sealed under an Argon2id passphrase, and restores it onto another token.

Still to come: the lockdown and countersigning boot path on A1 silicon.

## ENVIRONMENT

- `BAOHSM_DEVICE`: serial device of the board or of an emulator started with `--pty`.
- `BAOHSM_SOCKET`: emulator socket, used when `BAOHSM_DEVICE` is unset.

## FILES

- `proto/`: the framed wire protocol shared by both sides.
- `device/core/`: the HSM logic, independent of the platform it runs on.
- `device/emu/`: that logic on a Unix socket or a pseudo-terminal.
- `device/xous/`: the Xous application for the Dabao.
- `host/link/`: the host end of the link, shared by the next two.
- `host/pkcs11/`: the PKCS#11 module.
- `host/tool/`: the `baohsm` command, for backups.

## TRANSPARENCY

This project has been primarily authored through the use of AI tools. A human has reviewed the code and directed the design.

I am a solo developer and this code has not been verified or certified by any external entity.

## SECURITY

The device is meant to stop a compromised host from copying keys. It makes no claim
against an attacker with physical access and lab equipment.

No warranty or guarantee of security is given for this project. You should consider it research-grade and inappropriate for any use case outside a lab.

Cryptography is provided by the following external crates, all from the
[RustCrypto](https://github.com/RustCrypto) project. None of them has been audited for
this use, and their timing and power behaviour on the chip has not been measured.

* [aes-gcm](https://crates.io/crates/aes-gcm), with [aes](https://crates.io/crates/aes):
  AES-256-GCM for `CKM_AES_GCM`, for wrapping key records under the token key, and for
  sealing backups.
* [p256](https://crates.io/crates/p256), [p384](https://crates.io/crates/p384) and
  [p521](https://crates.io/crates/p521), with [ecdsa](https://crates.io/crates/ecdsa):
  EC key generation and ECDSA signatures on P-256, P-384 and P-521.
* [ml-dsa](https://crates.io/crates/ml-dsa): ML-DSA-44, 65 and 87 (FIPS 204) key
  generation and signatures, including signing a mu the host computed.
* [sha2](https://crates.io/crates/sha2): SHA-256, SHA-384 and SHA-512 for
  `CKM_ECDSA_SHA256`, `_SHA384` and `_SHA512`, and SHA-256 under HKDF.
* [shake](https://crates.io/crates/shake): SHAKE256, which the PKCS#11 module uses
  to compute ML-DSA's mu from the public key, context and message.
* [hkdf](https://crates.io/crates/hkdf): HKDF-SHA256, deriving the key a PIN opens
  from the PIN and the device secret.
* [argon2](https://crates.io/crates/argon2): Argon2id, deriving the backup key from
  the officer's passphrase.

On the chip, the Xous `keystore` service wraps the token's own record under its master
key (AES key wrap, and the collateral keys in OEM mode), and random numbers come from
the chip's TRNG through Xous. Both are in
[xous-core](https://github.com/betrusted-io/xous-core), used from our fork.

## Inspiration

This work is built on the shoulders of giants. With all respect to the authors of the work I drew on to develop this project:
* [nethsm-pkcs11](https://github.com/Nitrokey/nethsm-pkcs11): structure of the PKCS#11
  module.
* [kryoptic](https://github.com/latchset/kryoptic): PKCS#11 object model and ML-DSA
  interfaces.
* [trussed](https://github.com/trussed-dev/trussed): separation of key handles from key
  material.
* [tkey-libs](https://github.com/tillitis/tkey-libs): framing over USB serial.

## SEE ALSO

- [DEVELOPMENT.md](DEVELOPMENT.md): building, the emulator and flashing a board.
- [docs/protocol.md](docs/protocol.md): the wire protocol.
- [docs/token.md](docs/token.md): roles, PINs, key hierarchy, storage and backup.
- [docs/pkcs11.md](docs/pkcs11.md): the PKCS#11 module and its link to the device.

## LICENSE

Apache-2.0.
