# baohsm

An open hardware security module for the Baochip-1x (Dabao board), with a
PKCS#11 host module.

Status: early. The wire protocol, an emulated device, a PKCS#11 module and a Xous
application for the Dabao developer board exist. The token can be initialised, PINs set
and changed, sessions opened and logged in, and AES-256, EC P-256/P-384/P-521 and
ML-DSA-44/65/87 keys generated, listed and destroyed. AES keys encrypt and decrypt with
AES-GCM, EC keys sign with ECDSA and ML-DSA keys sign with ML-DSA.

All of that runs on a Dabao over USB serial as well as on the emulator. On the board,
OpenBao 2.7.3 auto-unseals with an AES key held by the device, runs a root and an
intermediate certificate authority on its ML-DSA keys, and signs through transit. The
Smallstep tools create P-384 and P-256 keys on it and sign a root and an intermediate
certificate, and step-ca 0.30.2 issues and renews certificates with the intermediate
key. The board runs a developer-signed image with no lockdown, so it
protects nothing yet. Nothing is audited.

## Goal

Hold private CA keys and a secrets-manager unseal key on cheap, inspectable
hardware, behind the interface existing software already speaks, with a path to
post-quantum signatures as that software gains support.

## Shape

- `proto/`: the framed wire protocol shared by both sides.
- `device/core`: the HSM logic, independent of the platform it runs on.
- `device/emu`: that logic on a Unix socket or a pseudo-terminal, for development and
  tests.
- `host/pkcs11`: a Rust PKCS#11 module that translates Cryptoki calls into the
  protocol. An ssh-agent may follow, on the same protocol.
- `device/xous`: a Xous application for the Dabao that binds `device/core` to the
  chip's keystore, random number generator and USB serial port. It runs on the
  developer board.

## Development

`direnv allow` (or `nix develop --no-pure-eval`) gives a shell with Rust,
`pkcs11-tool` and SoftHSM.

```sh
cargo test --workspace
cargo run -p baohsm-emu &
M=target/debug/libbaohsm_pkcs11.dylib   # .so on Linux
pkcs11-tool --module $M --init-token --label dev --so-pin so-secret
pkcs11-tool --module $M --init-pin --login --login-type so --so-pin so-secret --pin 123456
pkcs11-tool --module $M -L
pkcs11-tool --module $M --login --pin 123456 --generate-random 16 | xxd
pkcs11-tool --module $M --login --pin 123456 --keygen --key-type AES:32 --label seal
pkcs11-tool --module $M --login --pin 123456 --keypairgen --key-type EC:secp384r1 \
  --usage-sign --label ca
pkcs11-tool --module $M --login --pin 123456 --list-objects
```

The module finds the device through the environment. `BAOHSM_DEVICE` names a serial
device. Without it the module uses the emulator's socket, at `BAOHSM_SOCKET` or its
default path. To run the emulator as a serial device instead of a socket:

```sh
cargo run -p baohsm-emu -- --pty    # prints a path such as /dev/ttys014
export BAOHSM_DEVICE=/dev/ttys014
```

`build-xous`, in the dev shell, builds the Xous application for the chip. It is outside
the Cargo workspace because it needs the Xous standard library, which the dev shell
fetches for its exact Rust version, and because its Xous crates are pinned to one
revision of xous-core. The image on the board has to be built from that revision.
It is the `baohsm-dabao` branch of `github.com/bryandph/xous-core`: upstream `dev` plus
three fixes to USB serial. Without the first two the service corrupts serial data that
arrives in more than one packet; they are open upstream as pull requests 1031 and 1032.
Without the third the driver can stop sending for good partway through a long reply;
it is open as pull request 1034. The branch also carries a keystore change, on its own
branch `keystore-oem-collateral`, that mixes the chip's collateral keys into the master
key when the chip is in OEM mode. It does nothing on a board that is not in OEM mode
and has not yet run on one that is.

To put it on a developer board, in a checkout of that branch:

```sh
cargo xtask dabao baohsm-xous:<baohsm>/device/xous/target/riscv32imac-unknown-xous-elf/release/baohsm-xous --no-timestamp
```

The name before the colon has to be the file's name. The image tool runs a program in
place from flash only when the two match, and otherwise copies it into RAM without
saying so. The chip has 2 MiB of RAM, and with the application's 600 KiB of code in it
too little is left for ML-DSA.

Copy `loader.uf2`, `xous.uf2` and `apps.uf2` from `target/riscv32imac-unknown-xous-elf/release/`
to the board's `BAOCHIP` drive, then type `boot` on its console or press PROG. The
images are signed with the published developer key, and loading one turns the chip
into a developer device for good. The board then appears as a serial device, which is
what `BAOHSM_DEVICE` should name.

`build-xous --features usb-log` builds a bring-up version. It runs the protocol for
150 seconds while recording what the port received and sent, then puts the Xous log
on the USB serial port, prints the record and restarts the chip into the boot loader.
`build-xous --features self-test` runs a fixed list of requests on the chip against
keys held in memory, and logs the time each takes and the RAM left before and after.

`docs/plan.md` has the plan and what we learned about the chip.
`docs/protocol-draft.md` describes the protocol and the host module.

Licensed under Apache-2.0.

## Milestones

1. Device protocol, PKCS#11 skeleton and an emulator build, tested with
   `pkcs11-tool`.
2. AES-256-GCM wrap and unwrap, proven against an OpenBao PKCS#11 seal.
3. Classical signing (P-384, P-521), proven against step-ca.
4. ML-DSA through the PKCS#11 3.2 mechanisms.
5. Wrapped key backup, PIN retry limiting on a one-way counter, and the
   lockdown and countersigning boot path.

## Threat model, briefly

The device is meant to stop a compromised host from copying keys. It does not
claim resistance to an attacker with physical access and lab equipment: the
Baochip-1x is uncertified and its side-channel hardening is unproven.
