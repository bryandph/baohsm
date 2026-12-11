# DEVELOPMENT

## NAME

DEVELOPMENT - building baohsm, running the emulator and flashing a Dabao

## SYNOPSIS

```sh
direnv allow                    # or: nix develop --no-pure-eval
cargo test --workspace
cargo run -p baohsm-emu [-- --pty]
build-xous [--features usb-log | self-test]
```

## SHELL

`direnv allow`, or `nix develop --no-pure-eval`, gives a shell with Rust, `pkcs11-tool`,
SoftHSM and `build-xous`.

## EMULATOR

```sh
cargo run -p baohsm-emu &
M=target/debug/libbaohsm_pkcs11.dylib   # .so on Linux
pkcs11-tool --module $M --init-token --label dev --so-pin so-secret
pkcs11-tool --module $M --init-pin --login --login-type so --so-pin so-secret --pin 123456
pkcs11-tool --module $M --login --pin 123456 --keygen --key-type AES:32 --label seal
pkcs11-tool --module $M --login --pin 123456 --keypairgen --key-type EC:secp384r1 \
  --usage-sign --label ca
pkcs11-tool --module $M --login --pin 123456 --list-objects
cargo run -p baohsm-tool -- backup-passphrase    # then: backup FILE, restore FILE
```

The module uses `BAOHSM_DEVICE` if set, else the emulator socket at `BAOHSM_SOCKET`
or its default path. `--pty` runs the emulator on a pseudo-terminal and prints its
path, for testing the serial transport:

```sh
cargo run -p baohsm-emu -- --pty    # prints e.g. /dev/ttys014
export BAOHSM_DEVICE=/dev/ttys014
```

## XOUS APPLICATION

`build-xous` builds `device/xous` for the chip. It is outside the Cargo workspace: it
needs the Xous standard library, which the shell fetches for its Rust version, and its
Xous crates are pinned to one revision of xous-core. The image has to be built from
that revision.

That revision is on the `baohsm-dabao` branch of `github.com/bryandph/xous-core`:
upstream `dev` plus

- USB serial fixes, open upstream as pull requests 1031, 1032 and 1034. Without them
  multi-packet input is corrupted and long replies can stall for good.
- `keystore-oem-collateral`, which mixes the collateral keys into the keystore master
  key in OEM mode and leaves it unchanged otherwise.

Build variants:

- `build-xous --features usb-log`: runs the protocol for 150 s while recording the
  port's traffic, then puts the Xous log on USB serial, prints the record and restarts
  into the boot loader.
- `build-xous --features self-test`: runs a fixed list of requests against keys held
  in memory and logs each one's time and free RAM.

## FLASHING A DEVELOPER BOARD

In a checkout of the fork branch:

```sh
cargo xtask dabao baohsm-xous:<baohsm>/device/xous/target/riscv32imac-unknown-xous-elf/release/baohsm-xous --no-timestamp
```

The name before the colon must match the file name. Otherwise the image tool copies
the program into RAM instead of running it from flash, without saying so, and too
little of the chip's 2 MiB is left for ML-DSA.

Copy `loader.uf2`, `xous.uf2` and `apps.uf2` from
`target/riscv32imac-unknown-xous-elf/release/` to the `BAOCHIP` drive, then type
`boot` on the console or press PROG. The board then appears as a serial device for
`BAOHSM_DEVICE`.

These images are signed with the published developer key. Loading one makes the chip
a developer device for good.

## FLASHING A BOARD IN OEM MODE

A board in OEM mode runs only images signed for its boot1's key manifest. Branch
`thirdparty-xous-test` of the fork lets `cargo xtask dabao` take `--thirdparty-test`,
which builds the loader with the published test manifest:

```sh
cargo xtask dabao baohsm-xous:<path> --no-timestamp --thirdparty-test \
  --lkey devkey/testing.key --kkey devkey/testing.key \
  --pq-key devkey/dev-test-pq.key --pq-cache devkey/dev-test-pq.cache
```

Flash `loader.uf2` as well as `xous.uf2`: the loader carries the manifest the kernel
and application are checked against.

The test boot1 that puts a board in OEM mode is built with
`cargo xtask bao1x-boot1 --thirdparty-test --loader-feature thirdparty`. boot1 is
replaced from the alternate slot: copy an alternate boot1 UF2 to the drive, type
`altboot toggle` and `reset` on the console, copy the new boot1 UF2, then
`altboot toggle` and `reset` again. Loading the third-party boot1 sets OEM mode and
provisions the collateral; both are permanent.

## SEE ALSO

[README.md](README.md), [docs/protocol.md](docs/protocol.md).
