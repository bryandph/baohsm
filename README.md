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
nix build                    # the PKCS#11 module: result/lib/libbaohsm_pkcs11.so (.dylib on macOS)
nix build .#tool             # the baohsm command, for backups
nix build .#emulator         # baohsm-emu
nix build .#firmware         # the Xous application for the chip
nix build .#uf2              # loader.uf2, xous.uf2 and apps.uf2 for a developer board
nix build .#uf2-oem-test     # the same for a board in OEM mode with Baochip's test keys
nix run .#interop            # the interoperability test
nix run .#bench              # timings of each operation
```

The images are signed with the developer and test keys published in xous-core, so
they protect nothing. They are built from the revision of the xous-core fork that
`flake.nix` pins.

Without Nix, the host programs need a stable Rust toolchain and nothing else:

```sh
cargo build --release -p baohsm-pkcs11     # target/release/libbaohsm_pkcs11.so or .dylib
cargo build --release -p baohsm-tool -p baohsm-emu
cargo test --workspace
python3 scripts/bench.py --module target/release/libbaohsm_pkcs11.so \
  --emulator target/release/baohsm-emu
```

The firmware needs Rust 1.98.0 exactly, with the `riscv32imac-unknown-none-elf`
target, and the Xous standard library built for that release, unpacked into the
toolchain's sysroot:

```sh
rustup toolchain install 1.98.0 --target riscv32imac-unknown-none-elf
curl -LO https://github.com/betrusted-io/rust/releases/download/1.98.0.2/riscv32imac-unknown-xous_1.98.0.zip
unzip -d "$(rustc +1.98.0 --print sysroot)" riscv32imac-unknown-xous_1.98.0.zip
(cd device/xous && cargo +1.98.0 build --release --target riscv32imac-unknown-xous-elf)

git clone -b thirdparty-xous-test https://github.com/bryandph/xous-core
cd xous-core
cargo +1.98.0 xtask dabao \
  baohsm-xous:<baohsm>/device/xous/target/riscv32imac-unknown-xous-elf/release/baohsm-xous \
  --no-timestamp
```

The UF2 files are left in `target/riscv32imac-unknown-xous-elf/release/`. For a board in
OEM mode, and for flashing, see [DEVELOPMENT.md](DEVELOPMENT.md).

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

To reach the board, the user running the application needs access to its serial
device, usually through the `dialout` group.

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
- `scripts/`: the interoperability test, the benchmark and the Linux packaging.
- `BENCHMARK.md`: times measured on a Dabao.
- `packaging/`: the Dockerfile and nfpm configuration for the Linux packages.
- `flake-parts/`: the Nix packages, apps and development shell.

## TRANSPARENCY

This project has been primarily authored through the use of AI tools. A human has reviewed the code and directed the design.

I am a solo developer and this code has not been verified or certified by any external entity.

## SECURITY & CRYPTOGRAPHY

The device is meant to stop a compromised host from copying keys. It makes no claim
against an attacker with physical access and lab equipment.

No warranty or guarantee of security is given for this project. You should consider it research-grade and inappropriate for any use case outside a lab.

Cryptography is provided by the following external crates (mostly implemented in `device/core/src/crypto.rs`), all but one from the
[RustCrypto](https://github.com/RustCrypto) project. None of them has been audited for
this use, and their timing and power behaviour on the chip has not been measured.

RSA private operations are the exception to software: the modular exponentiation
runs on the chip's public-key engine, with this project's own padding and blinding
around it (`device/core/src/rsa_engine.rs`). The base and the exponent are blinded
and every result is checked before it is used. The exponent's blinding is fresh
each time; the base's is squared from one operation to the next and made afresh
every 32, as OpenSSL does, and is forgotten at logout. The engine's time follows the
exponent's length and, at 1 ms resolution, nothing else; its power behaviour and
what it keeps inside between operations are not known. If the engine fails its
start-up check or an operation, RSA runs in software.

ECDSA signing on P-384 and P-521 multiplies the base point by the nonce on the
engine (`device/core/src/ecdsa_engine.rs`); the nonce (RFC 6979) and the rest of
the signature are worked out in software with the ecdsa crate's own arithmetic, so
the signature is the one software makes. The engine is given k + n or k + 2n,
whichever is one bit longer than the group order n, so its time is the same for
every nonce. The point it returns must lie on the curve, and the engine must get a
known answer on each curve at start-up; otherwise the signature is made in
software. A point on the curve can still be the wrong one, and two signatures of
one digest with the same nonce but different r give away the key, so every
signature is verified against the key's stored public key before it is returned:
u1·G and u2·Q are worked out on the engine too, with scalars unrelated to the
nonce, and added in software. A signature that does not verify is made again in
software, and the engine is not used for curves until the device restarts. This
makes signing on the engine take two more multiplications. The nonce, which is
secret, passes through the engine. An EC key's
public key, when the key is made and when the stored keys are read after power
comes up, is worked out the same way, with the secret key on the engine.

AES-GCM's counter mode runs on the chip's AES engine (`device/xous/src/aes_engine.rs`),
which masks its intermediate values with a seed software sets; GHASH, the tag and
its check are software (`device/core/src/crypto.rs`). The engine must get two GCM
known answers at start-up, and AES-GCM is software if it does not or if it fails.
Unlike the public-key engine's results, the keystream is not checked: a fault while
encrypting would give a wrong ciphertext with a valid tag. While decrypting, the tag
is checked before the plaintext is returned. The key passes through the engine and
its RAM is zeroed after each call. Key records and backups are still sealed in
software.

RSA key generation uses the engine to turn down composite candidates (a Fermat test
to base 2); every candidate it lets through is then tested in software, as the rsa
crate tests its primes, so a faulty engine can slow key generation down but cannot
pass a composite. The candidate primes, which are secret, pass through the engine.

* [aes-gcm](https://crates.io/crates/aes-gcm), with [aes](https://crates.io/crates/aes):
  AES-256-GCM for `CKM_AES_GCM`, for wrapping key records under the token key, and for
  sealing backups.
* [p384](https://crates.io/crates/p384) and [p521](https://crates.io/crates/p521),
  with [ecdsa](https://crates.io/crates/ecdsa): EC key generation and ECDSA signatures
  on P-384 and P-521.
* [rsa](https://crates.io/crates/rsa), with
  [crypto-bigint](https://crates.io/crates/crypto-bigint): RSA-3072 and 4096 key
  generation, PKCS#1 v1.5 and PSS signatures, and OAEP decryption.
* [ed25519-dalek](https://crates.io/crates/ed25519-dalek): Ed25519 key generation
  and signatures. It is from the dalek-cryptography project, not RustCrypto.
* [ml-dsa](https://crates.io/crates/ml-dsa): ML-DSA-44, 65 and 87 (FIPS 204) key
  generation and signatures, including signing a mu the host computed.
* [sha2](https://crates.io/crates/sha2): SHA-224 to SHA-512 for the hashing ECDSA and
  RSA mechanisms, PSS and OAEP, and SHA-256 under HKDF.
* [sha1](https://crates.io/crates/sha1): SHA-1, only for OAEP, where some
  applications still ask for it.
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
* [daric-sdk](https://github.com/crossbar-inc/daric-sdk), Crossbar's C SDK for the
  Baochip-1x: how to drive the chip's public-key and AES engines.
* [xous-core](https://github.com/betrusted-io/xous-core): the operating system the
  device runs on, and a first Rust driver for the public-key engine.

## SEE ALSO

- [DEVELOPMENT.md](DEVELOPMENT.md): building, the emulator and flashing a board.
- [docs/protocol.md](docs/protocol.md): the wire protocol.
- [docs/token.md](docs/token.md): roles, PINs, key hierarchy, storage and backup.
- [docs/pkcs11.md](docs/pkcs11.md): the PKCS#11 module and its link to the device.

## LICENSE

Apache-2.0. [LICENSE.md](LICENSE.md) lists the code here that is derived from other
projects, and their licenses.
