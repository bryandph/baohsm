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

The device generates AES-256, EC P-384/P-521, RSA-3072/4096, Ed25519 and
ML-DSA-44/65/87 keys. AES keys encrypt and decrypt with AES-GCM, EC keys sign with
ECDSA, RSA keys sign with PKCS#1 v1.5 or PSS and decrypt with OAEP, Ed25519 keys sign
with EdDSA and ML-DSA keys sign with ML-DSA. No key leaves the device except in a
backup sealed under a passphrase the security officer sets.

Every key is encrypted under a token key that only a correct PIN opens. On a chip in
OEM mode, the record that holds the token is wrapped under a master key derived from the
chip's collateral keys, which boot0 erases when a boot1 the third party did not sign is
loaded.

## STATUS

Early. Runs on the emulator and on a Dabao developer board over USB serial. On the
board, OpenBao 2.7.3 auto-unseals with a device key, runs an ML-DSA root and
intermediate CA and signs through transit. Smallstep and step-ca 0.30.2 sign and issue
certificates with a P-384 root and an RSA-3072 intermediate on it.

The collateral hierarchy has been tested with Baochip's published test key: swapping
in a stock boot1 made the token unreadable. The board's A0 silicon lets boot0 itself
be rewritten, so the device protects nothing yet. Nothing is audited.

PIN attempts are counted on the chip's one-way counters, so restoring an older copy
of storage does not give back guesses. The `baohsm` command takes a backup of every key,
sealed under an Argon2id passphrase, and restores it onto another token.

Still to come: the lockdown and countersigning boot path on A1 silicon.

## BUILD

With Nix (flakes enabled), from a checkout or from the repository's URL:

```sh
nix build            # the PKCS#11 module: result/lib/libbaohsm_pkcs11.so (.dylib on macOS)
nix build .#tool     # the baohsm command, for backups
```

Without Nix, `cargo build --release -p baohsm-pkcs11 -p baohsm-tool` with a stable
Rust toolchain. [docs/development.md](docs/development.md) covers the emulator, the tests and
benchmark, the firmware and board images, flashing, and the Linux packages.

To reach the board, the user running the application needs access to its serial
device, usually through the `dialout` group.

## ENVIRONMENT

- `BAOHSM_DEVICE`: serial device of the board or of an emulator started with `--pty`.
- `BAOHSM_SOCKET`: emulator socket, used when `BAOHSM_DEVICE` is unset. With neither
  set there is no token; no default path is tried.
- `BAOHSM_SERIAL`: optional. The serial number the device must report; a device with
  another is treated as absent and is never sent a PIN.

## FILES

- `proto/`: the framed wire protocol shared by both sides.
- `device/core/`: the HSM logic, independent of the platform it runs on.
- `device/emu/`: that logic on a Unix socket or a pseudo-terminal.
- `device/xous/`: the Xous application for the Dabao.
- `host/link/`: the host end of the link, shared by the next two.
- `host/pkcs11/`: the PKCS#11 module.
- `host/tool/`: the `baohsm` command, for backups and the collateral evidence.
- `scripts/`: the interoperability test, the benchmark, the OEM signing checks and the
  Linux packaging.
- `docs/`: the design, development, security and benchmark documents.
- `packaging/`: the Dockerfile and nfpm configuration for the Linux packages.
- `flake-parts/`: the Nix packages, apps and development shell.

## TRANSPARENCY

This project has been primarily authored through the use of AI tools. A human has reviewed the code and directed the design.

I am a solo developer and this code has not been verified or certified by any external entity.

## SECURITY

The device is meant to stop a compromised host from copying keys. It makes no claim
against an attacker with physical access and lab equipment. No warranty or
guarantee of security is given: consider it research-grade, and unsuitable for use
outside a lab.

The cryptography comes from RustCrypto crates and ed25519-dalek, none of them
audited for this use. RSA, ECDSA and AES-GCM run partly on the chip's public-key and
AES engines, and every engine path falls back to software if the engine fails.
[docs/security.md](docs/security.md) lists the crates and says how each engine is used and
checked.

## Inspiration

This work is built on the shoulders of giants. With all respect to the authors of the work I drew on to develop this project:
* [nethsm-pkcs11](https://github.com/Nitrokey/nethsm-pkcs11): structure of the PKCS#11
  module.
* [kryoptic](https://github.com/latchset/kryoptic): PKCS#11 object model and ML-DSA
  interfaces.
* [trussed](https://github.com/trussed-dev/trussed): separation of key handles from key
  material.
* [tkey-libs](https://github.com/tillitis/tkey-libs): framing over USB serial.
* [daric-sdk](https://github.com/crossbar-inc/daric-sdk), Crossbar's C SDK for the
  Baochip-1x: how to drive the chip's public-key and AES engines.
* [xous-core](https://github.com/betrusted-io/xous-core): the operating system the
  device runs on, and a first Rust driver for the public-key engine.

## CONTRIBUTING

Pull requests are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) says what CI checks and
how a change is merged. Report vulnerabilities privately, as
[.github/SECURITY.md](.github/SECURITY.md) describes.

## SEE ALSO

- [docs/development.md](docs/development.md): building, the emulator and flashing a board.
- [docs/protocol.md](docs/protocol.md): the wire protocol.
- [docs/token.md](docs/token.md): roles, PINs, key hierarchy, storage and backup.
- [docs/pkcs11.md](docs/pkcs11.md): the PKCS#11 module and its link to the device.
- [docs/security.md](docs/security.md): the cryptography, and how the chip's engines are used.
- [docs/benchmark.md](docs/benchmark.md): times measured on a Dabao.
- [docs/oem-signing.md](docs/oem-signing.md): Baochip's six tests for a signed third-party
  boot1, and how to show each one.
- [CONTRIBUTING.md](CONTRIBUTING.md): how pull requests are checked and merged.
- [.github/SECURITY.md](.github/SECURITY.md): reporting a vulnerability.

## LICENSE

Apache-2.0. [LICENSE.md](LICENSE.md) lists the code here that is derived from other
projects, and their licenses.
