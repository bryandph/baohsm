# LICENSE

baohsm is licensed under the Apache License, Version 2.0; the text is in
[LICENSE](LICENSE). This file lists the parts of it that are derived from other
projects, and what the board images include from them.

## DERIVED CODE

### Crossbar's daric-sdk

[crossbar-inc/daric-sdk](https://github.com/crossbar-inc/daric-sdk), at `082321b`.
Copyright 2024-2026 CrossBar, Inc. Licensed under the Apache License, Version 2.0.

These files port register sequences from the SDK's drivers to Rust. They are not
copies: the code was rewritten, and changed where the chip behaved differently from
what the SDK does.

- `device/xous/src/pke.rs`, from `drivers/Src/sce/pke_rsa.c` (`bn_init`,
  `bn_expo_mod_sn` and the 6144-bit multiply run before a new modulus) and
  `drivers/Src/sce/pke_curve.c` (curve initialisation and point multiplication).
- `device/xous/src/aes_engine.rs`, from `drivers/Src/sce/aes.c` (key schedule,
  ECB and CTR).

### xous-core

[betrusted-io/xous-core](https://github.com/betrusted-io/xous-core). Licensed under
the Apache License, Version 2.0.

- `device/xous/src/pke.rs` also follows `primordial/src/sce_rsa.rs`, which found that
  the SDK's dummy multiply before a new modulus is needed on silicon, and takes its
  RSA-1024 known-answer test vector from it.

### svd2utra

`device/xous/vendor/svd2utra/generate.rs` is the library implementation from
[svd2utra 0.1.25](https://crates.io/crates/svd2utra/0.1.25), copyright 2020
Sean Cross and bunnie, used under Apache-2.0. The device application build uses
this copy with the text decoder updated for quick-xml 0.41. The generator runs
on the build host and reads the Bao1x SVD files from utralib.

## BOARD IMAGES

The board images (`nix build .#uf2`, `.#uf2-oem-test`) contain Xous, built from
[bryandph/xous-core](https://github.com/bryandph/xous-core), a fork of xous-core. The
fork's branches `baohsm-dabao` and `thirdparty-xous-test` carry changes to the USB
serial service, the keystore service, the HAL's clock setup for the public-key
engine, and xtask; `git log` on those branches shows each change. Xous is licensed
under the Apache License, Version 2.0, and its source is at the revisions pinned in
`flake.nix` and `device/xous/Cargo.toml`.

## DEPENDENCIES

The Rust crates baohsm depends on keep their own licenses, recorded in their
manifests and listed in `Cargo.lock` and `device/xous/Cargo.lock`. README.md names
the cryptographic ones.
