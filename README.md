# baohsm

## NAME

baohsm - an open hardware security module for the Baochip-1x, with a PKCS#11 module
and a Windows CNG key storage provider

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

Version 0.2.0. Everything described above is built and tested, on the emulator and
on a Dabao developer board over USB serial. What is missing is secrecy on real
hardware: see the last paragraph.

On the board, OpenBao 2.7.3 auto-unseals with a device key, runs an ML-DSA root and
intermediate CA, and signs through transit. Smallstep and step-ca 0.30.2 issue
certificates from a P-384 root with an RSA-3072 intermediate. The interoperability
test, 76 checks driven through OpenSSL, OpenSC, OpenBao and the Smallstep tools,
passes against the board and against the emulator. RSA, ECDSA and AES-GCM run partly
on the chip's public-key and AES engines; [docs/benchmark.md](docs/benchmark.md) has
the times.

PIN attempts are counted on the chip's one-way counters, so restoring an older copy
of storage does not give back guesses. The `baohsm` command takes a backup of every
key, sealed under an Argon2id passphrase, and restores it onto another token.

Baochip's six tests for signing a third-party boot1 have been run on the board with
its published test keys: the collateral is written, a swap to a stock boot1 and back
loses the token for good, and the collateral changes.
[docs/oem-signing.md](docs/oem-signing.md) describes the tests and how to run them.

Version 0.2.0 adds verification and the fixes it led to. A harness cuts the power
at every storage write, and Kani proves the PIN counter rules and the framing. The
protocol and the token's request handling are fuzzed, and Miri runs the PKCS#11
module's C boundary. Wycheproof, ACVP and RFC vectors run through the device's own
crypto, and OpenSC's p11test runs against the module. The chip's engines are checked
against software on the board. Timing was measured on the board: nothing depends on
a PIN, a key or a GCM tag, and ECDSA no longer gives the engine its nonce, whose
multiplication time showed it. [docs/security.md](docs/security.md) and
[docs/development.md](docs/development.md) have the details.

The PKCS#11 module, the `baohsm` command and the emulator also run on Windows, where
the board is a COM port and the emulator serves a named pipe.
`scripts/windows-check.ps1` drives the module there with OpenSC's `pkcs11-tool` and
checks every signature with OpenSSL; CI runs it and the workspace tests on Windows,
beside Linux and macOS.

On Windows the token's keys are also reached through CNG, by a key storage provider:
`certutil`, `certreq`, the certificate enrolment wizard and .NET's `CngKey` use them
as they use a smart card's. Through it, on the board, an Active Directory CA has
issued a certificate for a P-384 key the board made, with one PIN prompt in the
wizard, and the board's RSA-3072/4096, ECDSA P-384/P-521 and ML-DSA-44/65/87 keys
have signed, and RSA decrypted, with Windows' own primitives checking each result.
[docs/ksp.md](docs/ksp.md) describes it.

The board protects nothing yet. Its A0 silicon lets boot0 be rewritten, its boot0
predates the counter-signature check, and the images are signed with keys anyone
has. Secrecy needs a `-WD` (A2) part and a boot1 carrying our own keys, signed by
Baochip and counter-signed by us. `-WD` parts are expected in January 2027. Nothing is
audited.

## INSTALL

Each [release](https://github.com/bryandph/baohsm/releases) has `.deb` and `.rpm`
packages for amd64 and arm64, which need glibc 2.28 or later, and the two sets of
board images, with a `SHA256SUMS` file. Every file carries a build attestation from
GitHub Actions:

```sh
gh attestation verify baohsm_0.2.0-1_amd64.deb --repo bryandph/baohsm
sudo apt install ./baohsm_0.2.0-1_amd64.deb   # or: sudo dnf install ./baohsm-0.2.0-1.x86_64.rpm
```

The packages put the module in the distribution's PKCS#11 directory, such as
`/usr/lib/x86_64-linux-gnu/pkcs11/libbaohsm_pkcs11.so`, and the `baohsm` command in
`/usr/bin`. The board images are signed with xous-core's public test and developer
keys, for development boards only. On macOS and Windows, build from source.

## BUILD

With Nix (flakes enabled), from a checkout or from the repository's URL:

```sh
nix build            # the PKCS#11 module: result/lib/libbaohsm_pkcs11.so (.dylib on macOS)
nix build .#tool     # the baohsm command, for backups
```

Without Nix, `cargo build --release -p baohsm-pkcs11 -p baohsm-tool` with a stable
Rust toolchain; on Windows, the MSVC one, which builds `baohsm_pkcs11.dll` and
`baohsm.exe`, and with `-p baohsm-ksp` the key storage provider, `baohsm_ksp.dll`,
installed as [docs/ksp.md](docs/ksp.md) says.
[docs/development.md](docs/development.md) covers the emulator, the tests and
benchmark, the firmware and board images, flashing, the Linux packages, Windows, CI
and releases.

To reach the board, the user running the application needs access to its serial
device, usually through the `dialout` group. Windows needs no setup, but gives a COM
port to one program at a time; [docs/pkcs11.md](docs/pkcs11.md) says what the module
does when another has it.

## ENVIRONMENT

- `BAOHSM_DEVICE`: serial device of the board or of an emulator started with `--pty`;
  on Windows, a COM port such as `COM4`.
- `BAOHSM_SOCKET`: emulator socket, used when `BAOHSM_DEVICE` is unset; on Windows,
  the emulator's named pipe, such as `\\.\pipe\baohsm-emu`. With neither
  set there is no token; no default path is tried.
- `BAOHSM_SERIAL`: optional. The serial number the device must report; a device with
  another is treated as absent and is never sent a PIN.

## FILES

- `proto/`: the framed wire protocol shared by both sides.
- `device/core/`: the HSM logic, independent of the platform it runs on.
- `device/emu/`: that logic on a Unix socket or a pseudo-terminal, or on Windows a
  named pipe.
- `device/xous/`: the Xous application for the Dabao.
- `host/link/`: the host end of the link, shared by the next three.
- `host/pkcs11/`: the PKCS#11 module.
- `host/ksp/`: the CNG key storage provider for Windows.
- `host/tool/`: the `baohsm` command, for backups and the collateral evidence.
- `scripts/`: the interoperability test, the Windows check, the benchmark, the OEM
  signing checks and the Linux packaging.
- `docs/`: the design, development, security and benchmark documents.
- `packaging/`: the Dockerfile and nfpm configuration for the Linux packages.
- `flake-parts/`: the Nix packages, apps and development shell.
- `.github/`: CI, release and audit workflows, and the contribution templates.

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
- [docs/ksp.md](docs/ksp.md): the CNG key storage provider for Windows.
- [docs/security.md](docs/security.md): the cryptography, and how the chip's engines are used.
- [docs/benchmark.md](docs/benchmark.md): times measured on a Dabao.
- [docs/demo.md](docs/demo.md): a recorded terminal demo on a Dabao.
- [docs/oem-signing.md](docs/oem-signing.md): Baochip's six tests for a signed third-party
  boot1, and how to show each one.
- [CONTRIBUTING.md](CONTRIBUTING.md): how pull requests are checked and merged.
- [.github/SECURITY.md](.github/SECURITY.md): reporting a vulnerability.

## LICENSE

Apache-2.0. [LICENSE.md](LICENSE.md) lists the code here that is derived from other
projects, and their licenses.
