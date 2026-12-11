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
ML-DSA. No key leaves the device.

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

Still to come: wrapped key backup, PIN retry limiting on a one-way counter, and the
lockdown and countersigning boot path on A1 silicon.

## ENVIRONMENT

- `BAOHSM_DEVICE`: serial device of the board or of an emulator started with `--pty`.
- `BAOHSM_SOCKET`: emulator socket, used when `BAOHSM_DEVICE` is unset.

## FILES

- `proto/`: the framed wire protocol shared by both sides.
- `device/core/`: the HSM logic, independent of the platform it runs on.
- `device/emu/`: that logic on a Unix socket or a pseudo-terminal.
- `device/xous/`: the Xous application for the Dabao.
- `host/pkcs11/`: the PKCS#11 module.

## SECURITY

The device is meant to stop a compromised host from copying keys. It makes no claim
against an attacker with physical access and lab equipment: the Baochip-1x is
uncertified and its side-channel hardening is unproven.

## SEE ALSO

- [DEVELOPMENT.md](DEVELOPMENT.md): building, the emulator and flashing a board.
- [docs/protocol-draft.md](docs/protocol-draft.md): the protocol, host module and key hierarchy.

## LICENSE

Apache-2.0.
