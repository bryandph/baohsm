# DEVELOPMENT

## NAME

DEVELOPMENT - building baohsm, running the emulator and flashing a Dabao

## SYNOPSIS

```sh
direnv allow                    # or: nix develop --no-pure-eval
cargo test --workspace
cargo run -p baohsm-emu [-- PATH | --pty]
nix run .#interop [-- [--device PATH] [--module PATH] [--only openssl,openbao,step-ca] [--keep]]
nix run .#p11test [-- [--module PATH] [--keep]]
nix run .#timing [-- [--device PATH] [--only pin,ecdsa,rsa,aes] [--json FILE]]
nix run .#bench [-- [--device PATH] [--rounds N] [--rsa 3072,4096] [--json FILE]]
nix run .#oem-check -- preflight | manifest | audit | evidence | seal | unseal ...
nix run .#flash -- --device SERIAL --image oem-test [--dry-run]
nix run .#demo                  # with BAOHSM_DEVICE set; see demo.md
nix build .#pkcs11 | .#tool | .#emulator | .#host | .#firmware | .#uf2 | .#uf2-oem-test
build-xous [--features usb-log | self-test | ...]
xous-xtask dabao baohsm-xous:<path> --no-timestamp    # in a xous-core checkout
scripts/package.sh [--platform linux/amd64,linux/arm64] [--test]
.\scripts\windows-check.ps1 [-Device COM4] [-Module PATH] [-Keep]   # PowerShell 7
```

## SHELL

`direnv allow`, or `nix develop --no-pure-eval`, gives a shell with stable Rust and
the `riscv32imac-unknown-none-elf` target, OpenSC's `pkcs11-tool`, SoftHSM, OpenSSL,
cargo-fuzz, cargo-audit, treefmt, and the `build-xous` and `xous-xtask` commands. Its
Git hooks include treefmt, statix and deadnix.

## BUILDING WITHOUT NIX

The host programs need a stable Rust toolchain and nothing else:

```sh
cargo build --release -p baohsm-pkcs11     # target/release/libbaohsm_pkcs11.so, .dylib,
                                           # or baohsm_pkcs11.dll on Windows
cargo build --release -p baohsm-tool -p baohsm-emu
cargo test --workspace
python3 scripts/bench.py --module target/release/libbaohsm_pkcs11.so \
  --emulator target/release/baohsm-emu
```

On Windows, `cargo build --release -p baohsm-ksp` builds the CNG key storage
provider, `baohsm_ksp.dll`; [ksp.md](ksp.md) says how to install it. Its test,
`host/ksp/tests/provider.rs`, drives it as CNG does against an emulator, and runs in
`cargo test --workspace`. On other systems the crate and its test build empty.

The firmware needs Rust 1.98.0, the `riscv32imac-unknown-none-elf` target and the
matching Xous standard library. Run these commands from the baohsm root. They use
`jq` to read the image revision and put xous-core beside baohsm so Cargo can build
Xous's `locales` package outside the baohsm workspace.

```sh
rustup toolchain install 1.98.0 --target riscv32imac-unknown-none-elf
curl -LO https://github.com/betrusted-io/rust/releases/download/1.98.0.2/riscv32imac-unknown-xous_1.98.0.zip
unzip -d "$(rustc +1.98.0 --print sysroot)" riscv32imac-unknown-xous_1.98.0.zip
(cd device/xous && cargo +1.98.0 build --locked --release --target riscv32imac-unknown-xous-elf)

app="$PWD/device/xous/target/riscv32imac-unknown-xous-elf/release/baohsm-xous"
rev=$(jq -er '.nodes["xous-core"].locked.rev' flake.lock)
git clone -b thirdparty-xous-test https://github.com/bryandph/xous-core ../xous-core
git -C ../xous-core switch --detach "$rev"
git -C ../xous-core apply < flake-parts/xous-wrap-domain.patch
cd ../xous-core
cargo +1.98.0 xtask dabao \
  "baohsm-xous:$app" \
  --no-timestamp
```

The UF2 files are left in `target/riscv32imac-unknown-xous-elf/release/`.

## EMULATOR

```sh
export BAOHSM_SOCKET=$PWD/target/baohsm.sock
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

The module uses the serial device `BAOHSM_DEVICE` names if it is set, else the
emulator socket `BAOHSM_SOCKET` names. The emulator listens on the path given as its
argument, else on `BAOHSM_SOCKET`. Neither has a default path: with nothing set the
module finds no token. `BAOHSM_SERIAL`, if set, is the serial number the device must
report before it is sent a PIN.

On Unix, `--pty` runs the emulator on a pseudo-terminal and prints its path, for
testing the serial transport:

```sh
cargo run -p baohsm-emu -- --pty    # prints e.g. /dev/ttys014
export BAOHSM_DEVICE=/dev/ttys014
```

## WINDOWS

On Windows the emulator serves a named pipe instead of a socket, and there is no
`--pty`. From PowerShell:

```powershell
$env:BAOHSM_SOCKET = '\\.\pipe\baohsm-emu'
Start-Process cargo 'run -p baohsm-emu'
$M = 'target\debug\baohsm_pkcs11.dll'
pkcs11-tool --module $M --init-token --label dev --so-pin so-secret
```

The emulator refuses a pipe name that already exists, and holds the name for as long
as it runs. A board appears as a COM port: `$env:BAOHSM_DEVICE = 'COM5'`. A Dabao
shows two USB serial devices in turn: the boot loader's console, beside its update
drive, and, once `boot` is typed there, the application's port, which is the one to
name. Windows' own USB serial driver serves both.

`scripts/windows-check.ps1`, in PowerShell 7.1 or later, drives the module with
OpenSC's `pkcs11-tool.exe` (`winget install OpenSC.OpenSC`, or `PKCS11_TOOL`) and
checks every signature with OpenSSL 3.5 or later, which ML-DSA needs. It takes
`OPENSSL` if set, else the first new enough among those on `PATH`, Git for Windows'
and Shining Light's:

```powershell
cargo build -p baohsm-pkcs11 -p baohsm-emu
.\scripts\windows-check.ps1                  # the emulator, a new token
.\scripts\windows-check.ps1 -Device COM4     # the PIN from BAOHSM_PIN, or asked for
```

On a board it needs an initialised token and the user PIN, labels its keys
`windows-<run>`, and destroys them at the end. It does not try a wrong PIN there,
which would spend one of the five attempts. `-Module` names another build of the
module, `-Keep` keeps the work directory, and `Get-Help .\scripts\windows-check.ps1`
describes the rest.

## INTEROPERABILITY

`nix run .#interop` drives the PKCS#11 module with the programs it has to work with
and checks every result in OpenSSL. The flake supplies them all: OpenSSL, OpenSC,
OpenBao 2.7.3 from its release with the PKCS#11 KMS plugin built from source, and
the Smallstep CLI, CA and KMS plugin. It builds the module and the emulator from
this checkout; `--module PATH` tests another build.

- OpenSSL and OpenSC: random bytes, a wrong PIN, AES-256-GCM encryption round trip
  and tampering, ECDSA on P-384 and P-521 with and without hashing, RSA-3072 with
  PKCS#1 v1.5 and PSS signatures and OAEP decryption of what OpenSSL encrypted,
  Ed25519, and ML-DSA-44, 65 and 87 with and without a context and over 4 MiB in
  parts, each signature verified by OpenSSL.
- OpenBao: auto-unseal with the PKCS#11 seal across two restarts; a PKI root on
  ML-DSA-87 and an intermediate on ML-DSA-65 as external keys, issuing leaf
  certificates; a mount without a grant refused; transit signing on ML-DSA-44, and
  transit signing and encryption on an RSA-3072 external key.
- step-ca: a P-384 root key and an RSA-3072 intermediate key made with
  `step-kms-plugin`, root and intermediate certificates, and the CA running on the
  token's key, issuing, renewing and restarting.

Without `--device` it starts an emulator with a new token. With `--device`, or
`BAOHSM_DEVICE` set, it uses the board's token, which must be initialised, and takes
the user PIN from `BAOHSM_PIN` or asks for it. Every key it makes is labelled
`interop-<run>` and destroyed at the end. OpenBao listens on port 18299 and step-ca
on 19443; `BAOHSM_INTEROP_BAO_PORT` and `BAOHSM_INTEROP_CA_PORT` change them. On a
board the run takes a few minutes, since every OpenBao and step-ca operation goes
through the device.

The script passes the board PIN through standard input, a command-scoped OpenSC
environment variable and an OpenBao configuration pipe. Smallstep reads a private
PIN file through pin-source. The exit handler removes that file even with --keep.
A hard kill can leave it in the temporary directory. Use a disposable token and
protect any retained work directory, which can also contain recovery credentials.

## CONFORMANCE

`nix run .#p11test` runs OpenSC's `p11test` against the module on a new emulator
token. The flake builds `p11test` from the same OpenSC release as `pkcs11-tool`,
with the tests nixpkgs leaves out. The script makes one key of each kind `p11test`
knows: EC P-384 and P-521, RSA 3072, Ed25519 and AES-256. `p11test` then checks the
mechanism list, the interfaces, every key's attributes and use, multi-part signing,
ECDSA signature lengths, and every PSS and OAEP hash and MGF1 pair.

The script fails when a test fails, or when a test is skipped that is not listed in
its `SKIPPED`. That list holds only `wait_test`, which runs only interactively and
then needs `C_WaitForSlotEvent`. A combination of mechanism and parameters the
module refuses is shown as not working, but does not fail a test; what the module
refuses and why is in [pkcs11.md](pkcs11.md). `--keep` keeps the log and the JSON
report.

## BENCHMARK

`nix run .#bench`, or `python3 scripts/bench.py --module PATH`, times each operation
through the PKCS#11 module: random bytes, logging in, listing objects, AES-GCM at
three sizes, and key generation and signing or decryption with every key type. It is
plain Python with ctypes and needs no packages. Each time is the wall-clock time of
the PKCS#11 call, link included. The table gives the number of runs, the minimum,
median, mean, maximum and standard deviation, and for random bytes and AES-GCM the
throughput at the median. [benchmark.md](benchmark.md) has the times measured on a
Dabao.

- Without `--device` it starts an emulator with a new token; the emulator's times
  are the host's, not the chip's. With `--device`, or `BAOHSM_DEVICE` set, it uses
  the board's token, which must be initialised, and takes the user PIN from
  `BAOHSM_PIN` or asks for it.
- `--rounds` (default 10) is the number of timed runs of each operation, after one
  untimed run. `--keygen-rounds` (default 3) is the number of keys of each kind it
  makes and destroys; RSA keys get no untimed run.
- `--rsa` picks the RSA sizes, 3072 by default. Each RSA-3072 key takes about 6 s
  on a Dabao and each RSA-4096 key about 14 s, or up to 80 s and 8 minutes without
  the public-key engine.
- `--only` takes a comma-separated list of `session`, `aes`, `ecdsa`, `rsa`,
  `ed25519` and `mldsa`. `--json FILE` also writes every time to FILE.
- Keys it makes are labelled `bench-<run>` and destroyed, including any left after
  an interruption. Ctrl-C prints the results so far.

## XOUS APPLICATION

`build-xous` builds `device/xous` for the chip. It is outside the Cargo workspace: it
needs the Xous standard library, which the shell supplies for its pinned Rust
release and refuses to use with any other, and its Xous crates are pinned to one
revision of xous-core. The image uses that revision or a compatible descendant.

Upstream `dev` includes the three USB serial fixes the host relies on.
[#1031](https://github.com/betrusted-io/xous-core/pull/1031) delivers queued data
when a listener connects. [#1032](https://github.com/betrusted-io/xous-core/pull/1032)
queues incoming packets in a 4 KiB buffer in the interrupt handler.
[#1034](https://github.com/betrusted-io/xous-core/pull/1034) preserves the
interrupt mask during writes.

The fork's [baohsm-dabao](https://github.com/bryandph/xous-core/tree/baohsm-dabao)
branch adds four changes to `dev`.

- The USB service clears serial data after handing it over.
- `getrandom-trngbuf-signature` matches the TRNG services' buffer definition
  so they accept requests of 64 bytes or more. It splits larger requests into
  chunks of at most 4,080 bytes, the capacity of the buffer's 1,020 words.
- The keystore mixes the collateral keys into its master key in OEM mode and
  leaves it unchanged otherwise. It also provides `CollateralAudit`,
  which reports OEM_MODE, whether the secret collateral slots are keyed and the public
  slot's value, for the checks in [oem-signing.md](oem-signing.md).
- `bao1x-pke-clock` gives the public-key engine a clock it can run on. The
  engine's clock comes from PLL1 through a gate that only drops ticks. At the
  2.1 GHz VCO frequency the engine hangs or returns at random. The
  loader's clock setup divides PLL1 to 200 MHz or less (175 MHz on a Dabao) and
  leaves the gate open. A clock operation in the HAL service reports the gate, the
  PLL dividers and the measured frequency.

Build variants. Each one but `usb-log` runs in place of the token and has a Nix
image set for a board in OEM mode:

- `build-xous --features usb-log`: runs the protocol for 150 s while recording the
  port's traffic, then puts the Xous log on USB serial, prints the record and restarts
  into the boot loader.
- `build-xous --features self-test`, or `nix build .#uf2-oem-test-self-test`
  (`.#firmware-self-test` for the application alone): checks wrap domains with the
  real keystore and reads Hello and Status without logging in or changing slots.
  It then runs a fixed list of requests against keys held in memory and logs
  each one's time and free RAM.
- `build-xous --features pke-bench`, or `nix build .#uf2-oem-test-pke-bench`: times
  modular exponentiation on the chip's public-key engine against crypto-bigint,
  checking every result, and whether the time depends on the exponent, and times
  the software steps around an RSA private operation, then multiplies points on
  P-256, P-384 and P-521 against the p256, p384 and p521 crates.
  [benchmark.md](benchmark.md) has its results.
- `build-xous --features engine-check`, or `nix build .#uf2-oem-test-engine-check`:
  compares the chip's engines with software on random inputs, as
  `device/core/src/engine_check.rs` describes, logs each disagreement and the seed
  that replays it, and ends with a line saying whether everything agreed.
- `build-xous --features timing`, or `nix build .#uf2-oem-test-timing`: times the
  PIN check, ECDSA and RSA signing and AES-GCM decryption on two classes of input
  each, with the RISC-V `cycle` counter, which Xous lets user code read and which
  counts at the 350 MHz system clock, as `device/core/src/timing.rs` describes, and
  logs Welch's t for each. [security.md](security.md) has its results.
- `build-xous --features soft-bench`, or `nix build .#uf2-oem-test-soft-bench`:
  checks the SCE's AES engine against the aes crate and times it, then times
  AES-GCM, SHAKE and ML-DSA in software on the chip, split into AES and GHASH, and
  into key expansion and signing. [benchmark.md](benchmark.md) has its results.

### Storage wear and recovery

A successful login must persist the new PIN baseline for rollback protection.
Every attempt also spends one hardware increment. Each role has 16 counters.
With successful logins only, the model allows 15 × 9,000 + 10,000 increments,
less the PIN setup and rotation cost of 16 × max_tries. Failures and PIN changes
reduce the available logins. The counter exhaustion test exercises both banks.

State saves alternate between two 16-slot copies. Each active slot sees at most
one write per two consecutive saves, plus one for an odd save count. The crash
tests count writes over eight logins. The application reads each written slot
back before reporting success. This detects immediate mismatches. Neither the
simulation nor read-back establishes the physical endurance of a slot.

The normal image checks the worker every 30 seconds. Waiting for USB input is
idle. A worker exit or two hours without progress while busy requests a full
reset via Xous. The allowance accommodates RSA-4096 key generation. With
bootwait enabled, type `boot` on the boot1 console to resume. A process abort,
a stalled USB receive or a kernel hang can still require a manual reset.
A hardware watchdog would need support outside the application.

## BOARD IMAGES

`nix build .#uf2` and `nix build .#uf2-oem-test` build the images without a local
xous-core checkout. `flake-parts/firmware.nix` builds the application and runs
xtask offline at the revision of `thirdparty-xous-test` pinned in `flake.nix`.
The build applies `flake-parts/xous-wrap-domain.patch` to the keystore. The
[manual build](#building-without-nix) applies the same patch.

When updating the pins, merge upstream `dev` into `baohsm-dabao`, then merge that
into `thirdparty-xous-test`. Check that only the OEM test-key option differs
between the two. Pin the first in `device/xous/Cargo.toml` and the second in
`flake.nix`, then refresh both lock files.

Run `git describe --long --abbrev=9` at the image revision to update
`xousDescribe` in `firmware.nix`. For each changed set of vendored crates, set its
hash to `lib.fakeHash`, build, and copy the hash Nix reports. The build also works
around two quirks of `locales`. It writes generated code beside itself and its
own lock file asks for versions the workspace does not have.

The images are signed with the developer and test keys published in xous-core, so
they protect nothing.

The steps below do the same by hand, in a checkout. `cargo xtask` in xous-core builds
the loader, the kernel and the services, signs them, and packs them with the
application into UF2 files. Run it as `xous-xtask`, from the top of a xous-core
checkout, inside this repository's shell. The shell's Rust has the
`riscv32imac-unknown-none-elf` target the loader needs, but not the Xous standard
library, and xtask does not take a `--sysroot` flag: it asks `rustc` for its sysroot
and looks for each target's library there. `xous-xtask` therefore

- lays the Xous library over a copy of the toolchain's sysroot made of links, in
  `target/xous-sysroot`, the same one `build-xous` uses;
- writes `target/xous-bin/rustc`, which runs the shell's `rustc` with
  `--sysroot` pointing there, and puts it first on `PATH`;
- sets `CARGO_HOME` to `~/.cargo` if it is unset, since xtask's last step compares
  the Xous crates with cargo's download cache and panics without it;
- runs `cargo xtask` with its arguments.

That last step warns that `utralib` differs from its published source, and, for a
test-key image, that the manifest holds fake third-party keys. Both are expected.

## FLASHING A DEVELOPER BOARD

In a checkout of the fork branch:

```sh
xous-xtask dabao baohsm-xous:<baohsm>/device/xous/target/riscv32imac-unknown-xous-elf/release/baohsm-xous --no-timestamp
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

### Serial update on a development Dabao

Use this command on macOS or Linux with a Dabao already running the third-party
test boot1 in developer mode. The signing keys are public. This command has no
production mode and never writes boot0, boot1, the alternate boot1 image or
token storage. Installing the loader replaces anything in the shared alternate
slot. Use the board's public serial number in place of `RAH94S`.

1. Build and validate the bundled loader and Xous offline. This optional step
   does not look for a board.

   ```sh
   nix run .#flash -- --device RAH94S --image oem-test --dry-run
   ```

2. Close serial terminals and applications using the token. Press RESET once.
   Leave the board at primary boot1 (`BAOCHIP`), without typing `boot`.
   Keep it connected until verification finishes.

   ```sh
   nix run .#flash -- --device RAH94S --image oem-test
   ```

The command finds the USB serial port, checks the boot1 audit, sends each UF2
block over the console and waits for its exact address and byte count. It checks
the next stage before booting, then verifies the running HSM's serial, OEM mode,
keyed secret slots and unchanged public collateral. No PIN is needed. These
checks establish that the application responds. They do not attest its build.

If a transfer stops, leave the partial image unbooted. Press RESET, return to
primary boot1 and rerun the whole command. If the application fails to appear,
check `nix run .#oem-check -- audit --console PORT --require-next-stage` after
RESET. On an alternate boot1 (`ALTCHIP`), follow the
[OEM recovery procedure](oem-signing.md) before writing the loader. Never
switch to stock boot1 to troubleshoot a serial transfer.

### Manual build and installation

A board in OEM mode runs only images signed for its boot1's key manifest. Branch
`thirdparty-xous-test` of the fork lets `cargo xtask dabao` take `--thirdparty-test`,
which builds the loader with the published test manifest:

```sh
xous-xtask dabao baohsm-xous:<path> --no-timestamp --thirdparty-test \
  --lkey devkey/testing.key --kkey devkey/testing.key \
  --pq-key devkey/dev-test-pq.key --pq-cache devkey/dev-test-pq.cache
```

Before writing, run `nix run .#oem-check -- preflight result` on the trusted
output of `nix build .#uf2-oem-test`. It checks the family, block order, sizes
and partition bounds of both images offline. It cannot authenticate signatures
or confirm the board's boot1 manifest.

Two separate failures have been observed on RAH94S.

- **Boot failure after a boot1 swap.** Xous defines both BOOT0_TO_ALTBOOT1
  and BOOT1_TO_LOADER_OR_BAREMETAL at LOADER_START. The alternate image on
  RAH94S covered `[0x60060000, 0x60097200)`, overwriting the entire loader
  but ending before Xous at `0x6009fd00`. The primary boot1 audit rejected
  the next stage. Restore the matching loader after using the alternate
  slot and run `oem-check audit --require-next-stage` before booting.
  Restore Xous too if its provenance or compatibility is uncertain.
  See [the OEM test record](oem-signing.md). Swapping in stock boot1 erases
  collateral and permanently loses access to existing token data.
- **Stalled USB drive copy.** During a firmware update on macOS, copying
  xous.uf2 stalled. The boot1 serial UF2 interface completed the transfer with
  a per-block address acknowledgement. Check the application port after boot.
  A transfer acknowledgement alone cannot establish that the image boots.

Flash `loader.uf2` as well as `xous.uf2`: the loader carries the manifest the kernel
and application are checked against. Press RESET, copy `loader.uf2` to the
`BAOCHIP` drive, wait for the drive to come back, copy `xous.uf2`, then type `boot`
on the console (`/dev/cu.usbmodem<serial>1` on macOS). The application's port is
`/dev/cu.usbmodem<serial>3`.

The test boot1 that puts a board in OEM mode is built with
`xous-xtask bao1x-boot1 --thirdparty-test --loader-feature thirdparty`. boot1 is
replaced from the alternate slot: copy an alternate boot1 UF2 to the drive, type
`altboot toggle` and `reset` on the console, copy the new boot1 UF2, then
`altboot toggle` and `reset` again. Loading the third-party boot1 sets OEM mode and
provisions the collateral; both are permanent.

## WINDOWS PACKAGES

Run `./scripts/package-windows.ps1` from PowerShell 7.1 or later on Windows x64
with Rust and the MSVC toolchain. The archive includes the CLI, emulator, PKCS#11
module, CNG provider, license and documentation. Windows CI extracts the ZIP and
runs OpenSC against the packaged module and emulator.

## LINUX PACKAGES

Linux packages are built in Docker, with buildx:

```sh
scripts/package.sh [--platform linux/amd64,linux/arm64] [--test]
```

This builds the module and the `baohsm` command on AlmaLinux 8, so they need only
glibc 2.28 or later (RHEL 8, Debian 11, Ubuntu 20.04 and newer), and packages them
with nfpm into `dist/` as `baohsm_<version>-1_<arch>.deb` and
`baohsm-<version>-1.<arch>.rpm`. The module goes where each distribution keeps
PKCS#11 modules: `/usr/lib/<triplet>/pkcs11/libbaohsm_pkcs11.so` in the `.deb`,
`/usr/lib64/pkcs11/libbaohsm_pkcs11.so` in the `.rpm`; the command goes in
`/usr/bin`. The packages do not register the module with p11-kit, so only programs
told its path load it. `--test` installs each package on Debian 12, Ubuntu 24.04,
AlmaLinux 8 and Fedora and loads the module with `pkcs11-tool`. The maintainer
field is the git author unless `MAINTAINER` is set; `HOMEPAGE` sets the homepage.

## CONTINUOUS INTEGRATION

GitHub Actions runs `.github/workflows/ci.yml` on every push to main and every pull
request:

- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`
  and `cargo test --workspace`, with the test vectors required, on Linux, macOS and
  Windows;
- on Windows, `scripts/windows-check.ps1` against the emulator, with OpenSC's
  release pinned by its SHA-256;
- the Kani proofs in `proto`, `device/core` and `host/pkcs11` (see VERIFICATION);
- Miri over the host tests that make no system calls (see VERIFICATION);
- each fuzz target for 30 seconds from the seeds in `fuzz/seeds`, after checking
  that the seeds are current (see VERIFICATION);
- the treefmt flake check, statix and deadnix;
- `nix run .#interop`, `nix run .#p11test` and one round of `nix run .#bench`, all
  against the emulator;
- `nix build .#uf2 .#uf2-oem-test`, kept as an artifact for 14 days;
- on a pull request, that its title is a conventional commit.

Its last job, `ci`, passes when every other job passed or was skipped, and is the
check main's ruleset requires. CI calls `.github/workflows/audit.yml` to audit the
workspace, the Xous application, the fuzz targets and the Xous firmware workspace
at the revision pinned in `flake.lock`. On pull requests and pushes to main,
`bash scripts/audit.sh BASE_CHECKOUT` compares both revisions against one RustSec
database and fails on new vulnerable package versions in each lock file. Weekly
and manual runs use `bash scripts/audit.sh` and fail on any known vulnerability.
A lock file can include packages outside the image. Check reachability separately.

CI's Nix jobs only read from the `bph` Cachix cache,
with the read-only repository secret `CACHIX_READ_TOKEN`. Nothing in CI touches a
board: the interoperability test, the benchmark and `oem-check` on a Dabao are run by
hand.

### Device dependency warnings

Recheck with `cargo audit --file device/xous/Cargo.lock` and, from device/xous,
`cargo tree --target riscv32imac-unknown-xous-elf -i CRATE`. Keep the warnings
visible when updating the Xous pins. The 2026-12-14 review found twelve.

- Nine unsoundness advisories (RUSTSEC-2026-0574 through 0582) cover heapless
  0.7.17 via usb-bao1x and xous-usb-hid 0.4.3 at 793ec00. Its report buffers
  use Vec of u8. Eight affected APIs are absent from this consumer. The IntoIter
  destructor issue (0577) needs a panicking element destructor, which u8 lacks.
  Recheck this assessment if the HID implementation changes.
- Three crates are unmaintained. atomic-polyfill 1.0.3 (RUSTSEC-2023-0089)
  is locked but absent from the device target graph. bare-metal 0.2.4
  (RUSTSEC-2026-0110) comes through xous-riscv. chrono 0.4.45
  (RUSTSEC-2026-0543) comes through bao1x-hal-service. Track replacements
  with the upstream Xous stack.

The audit checks that the image revision descends from or equals the application
revision. Packaging pins the Docker frontend, base and nFPM image by digest and
verifies rustup-init per architecture. GCC and binutils have exact versions.
Their transitive RPM dependencies still come from AlmaLinux repositories.

## VERIFICATION

`device/core/src/crash.rs` cuts the power at every storage effect of a set of
scripted request sequences: each slot write, lost or half written, and each counter
increment, lost or made as the power goes. The sequences cover PINs, logins,
initialisation, making and destroying keys, RSA keys of several blocks, the backup
passphrase, a restore, and a PIN counter moving to the next of its bank. After each
cut it starts the token again on what storage holds and checks that the record
loaded is the last committed or the one being written, that no wrong PIN goes
uncounted, that the PIN that should open each role does, that the keys are those
from before or after, that a restore cut short can be finished, that the backup
passphrase is the old or the new, that a key made next takes a handle never given
out, and that putting back any storage image seen during the run does not bring
back a replaced PIN. It runs with `cargo test`.

`device/core/src/model.rs` holds a model of the token: its PINs and the attempts
each has used, who is logged in, the keys and their handles, a signature in parts,
a backup going out or coming in, and the backup passphrase. With
[proptest-state-machine](https://docs.rs/proptest-state-machine) it sends random
sequences of requests, restarts, closed links, worn counters, backups and restores
to the model and to `Hsm::handle`, and every answer and the status after every
step must agree; a failing sequence is shrunk to a short one. Steps are drawn from
what the model holds, so most requests name keys that exist and PINs that are
current. Signatures and ciphertexts are checked for being there, not for their
value; the test vectors do that. It runs 64 sequences with `cargo test`; for more:

```sh
PROPTEST_CASES=10000 cargo test -p baohsm-core --lib model
```

Standard test vectors go through the device's own entry points in
`device/core/src/crypto_vectors.rs`:

- Wycheproof's AES-256-GCM, RSA PKCS#1 v1.5 signing and RSA OAEP decryption at 3072
  and 4096 bits;
- NIST's ACVP vectors for ML-DSA key generation from a seed, and for signing from a
  context and message or from mu, with and without randomness;
- RFC 6979's ECDSA examples on P-384 and P-521, and RFC 8032's Ed25519 test vectors,
  read from the RFCs' text.

Each runs in software and through a stand-in engine. RSA-PSS signatures are checked
with the rsa crate's verifier. RFC 6979 draws k with the message's hash, and the
token, like the ecdsa crate, with the curve's, so only the examples hashed with
SHA-384 on P-384 and SHA-512 on P-521 must match; the others must verify.
Wycheproof's ECDSA and Ed25519 files hold only public keys, which the token has no
use for.

The files are not kept in the repository. `device/core/vectors.txt` lists each with
the commit it comes from and its SHA-256. `scripts/fetch-vectors.sh` downloads them
into `target/vectors` and checks them, and `BAOHSM_VECTORS` names another directory.
Without the files the tests say so and pass; with `BAOHSM_VECTORS_REQUIRED` set, as in
CI, they fail.

One Wycheproof vector in each OAEP file has a first byte of 1 in the encoded message,
which RFC 8017 says must be zero. Both the rsa crate's software path and the engine
path ignore that byte and decrypt it, as `draft-irtf-cfrg-rsa-guidance` section 7
asks, and the test expects that.

`device/core/src/engine_check.rs` compares the chip's engines with software on random
inputs. The crypto tests run it against the software model of the engine interface:
a faithful model must agree everywhere, and models that fail or answer wrongly must
be caught in each place the engines are used. The `engine-check` board image runs it
on the chip (see XOUS APPLICATION).

The PKCS#11 module's C boundary is tested in `host/pkcs11/src/tests/boundary.rs`:

- every null and zero-length combination;
- lengths no allocation could have, refused before anything is read;
- the two-call convention, where nothing but the length is written to an absent or
  short buffer;
- object handles;
- that every entry point catches panics;
- a `fork` while another thread is inside the module.

Those tests, the module's other unit tests and the link's run under
[Miri](https://github.com/rust-lang/miri) in CI, on a pinned nightly. Tests that need
a socket, a fork or a real-time deadline are skipped there. To run it locally, with a
nightly that has the `miri` and `rust-src` components:

```sh
cargo +nightly miri test -p baohsm-pkcs11 -p baohsm-link --lib
cargo +nightly miri test --target x86_64-pc-windows-msvc -p baohsm-ksp --lib
cargo +nightly miri test --target x86_64-pc-windows-msvc -p baohsm-link --lib windows::tests
```

The Windows commands check provider entry points, C buffers, string helpers and
transport paths. Miri skips the interactive dialog and native pipe calls. The Windows CI
runner exercises the named pipe and provider integration with the emulator.

Timing is measured twice, as dudect does: two classes of input, in random order,
compared with Welch's t-test, over every time and below several percentiles; |t|
over 4.5 counts as a difference. `device/core/src/timing.rs` times the operations
themselves, and the `timing` board image runs it with a cycle counter. `nix run
.#timing` (`scripts/timing.py`) times `C_Login`, `C_Sign` and `C_Decrypt` through
the PKCS#11 module, against a board with `--device` and the user PIN from
`BAOHSM_PIN` or asked for, or against an emulator, which checks the script but says
nothing about the chip. Every login attempt raises a one-way counter on the board, so
`--pin-rounds` (750 wrong PINs and 250 right ones by default) is kept small; at most
three wrong PINs come in a row. Keys it makes are labelled `timing-<run>` and
destroyed at the end. [security.md](security.md) has the results.

Proofs for the [Kani](https://model-checking.github.io/kani/) model checker sit in
`#[cfg(kani)]` modules: the PIN counter rules in `device/core/src/tries.rs`, for
every counter value, and in `proto/src/cobs.rs` that encoding gives no zero byte and
decoding never panics, for every input of up to four bytes. The COBS round trip is
left to the tests: decoding what the encoder made needs more than 16 GB in Kani even
for one byte. In `host/pkcs11`, object handles decode to the device handle and half
they were made from, for every handle, and no length the module accepts from a caller
makes a slice longer than an allocation can be. The proofs in `proto` replace
`zeroize`'s assembly barrier, which Kani cannot read, and so need `-Z stubbing`. Kani
is not in nixpkgs; outside the Nix shell, with rustup:

```sh
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
cargo kani -Z stubbing -p baohsm-proto
cargo kani -p baohsm-core [--harness tries::proofs]
cargo kani -p baohsm-pkcs11
```

On macOS Kani's CBMC preprocesses with `gcc`; a `gcc` on `PATH` that is a real
clang, such as nixpkgs' `clang`, works where the `xcrun` shims hang.

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for what
the device reads from the host: `frame` decodes a frame off the wire, `reassembler`
joins frames in any order, `request` decodes a request body, `round_trip` sends a
message of up to 16 KiB through COBS and frames and back, and `handle` sends request
bodies, restarts and closed links to a token with PINs, keys and a backup passphrase.
Each checks that nothing panics and that what is read writes back the same.

Three more fuzz what the device reads back from storage or takes in a backup.
`token_record` puts any bytes in the token record's slots, or stores any contents as
the record, then starts the token and logs in; once initialised again the token must
answer its status. `objects` fills the key blocks with any bytes or with key records
sealed under a known token key, of any handle, kind and secret; the index built from
them lists no handle twice, every key listed can be read, and a key made in the room
left displaces none. `restore` sends a backup of any bytes, or any contents sealed as a
backup, to a token ready to take one; the Argon2id work it causes stays within what a
backup may ask for, and after a restore every key is listed once and a new key takes a
new handle. Encryption keeps random bytes from reaching what a record or backup holds,
so these targets use hooks in `baohsm-core` behind its `fuzzing` feature, which no
device build turns on.

They build on stable Rust without a sanitizer; the crate is outside the workspace.
`handle` does not make RSA keys, which take most of a second each. `fuzz/seeds` is
written by `cargo run --example seeds`; what a run adds goes to `fuzz/corpus`, which is
not kept. In the shell, in `fuzz/`:

```sh
cargo fuzz run --sanitizer none -O handle corpus/handle seeds/handle -- -max_total_time=3600 -max_len=20000
```

An input that fails is saved in `fuzz/artifacts/TARGET/`; run the target on that file
alone to see it again.

## RELEASES

Push a signed annotated tag `vX.Y.Z` matching the workspace version on a commit
reachable from `main`. GitHub must verify the tag signature. This runs
`.github/workflows/release.yml`. It builds and install-tests the Linux packages on
amd64 and arm64, packages Windows x64, builds both image sets with only `cache.nixos.org` as a Nix
substituter, then waits for approval in the `release` environment. The publish job
creates SHA256SUMS and attests it together with every release asset
(`gh attestation verify FILE --repo bryandph/baohsm`). It creates the GitHub
release and builds the images and what CI's interop and
lint jobs need into the `bph` Cachix cache. The cache's write token,
`CACHIX_AUTH_TOKEN`, is a secret of the `release` environment, so only that job,
after approval, can write to the cache. A version with a hyphen, such as
`0.3.0-rc1` tagged `v0.3.0-rc1`, makes a pre-release. Only the maintainer can push
`v*` tags.

## SEE ALSO

[README.md](../README.md), [protocol.md](protocol.md), [token.md](token.md),
[pkcs11.md](pkcs11.md), [ksp.md](ksp.md), [security.md](security.md),
[benchmark.md](benchmark.md), [oem-signing.md](oem-signing.md), [demo.md](demo.md).
