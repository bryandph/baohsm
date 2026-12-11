# The Rust toolchain for the chip, shared by the shell and the firmware
# packages.
#
# Xous is a tier-3 Rust target, so its standard library does not come with
# the toolchain. The Xous project publishes one per Rust release, and it only
# works with the compiler of exactly that version, so the two are pinned
# together here.
{pkgs}: rec {
  rustVersion = "1.98.0";
  xousTarget = "riscv32imac-unknown-xous-elf";

  xousStd = pkgs.fetchzip {
    url = "https://github.com/betrusted-io/rust/releases/download/${rustVersion}.2/riscv32imac-unknown-xous_${rustVersion}.zip";
    hash = "sha256-6pAzMaLoyAW/086RZdtJsPsvpOltc1DId+CICSdNmbY=";
    stripRoot = false;
  };

  # The loader and boot stages are bare-metal programs, built for the
  # riscv32imac-unknown-none-elf target that rustup ships.
  toolchain = pkgs.rust-bin.stable.${rustVersion}.minimal.override {
    targets = ["riscv32imac-unknown-none-elf"];
  };

  rustPlatform = pkgs.makeRustPlatform {
    cargo = toolchain;
    rustc = toolchain;
  };

  # The toolchain's sysroot with the Xous library laid over it, as links.
  sysroot = pkgs.runCommand "xous-sysroot-${rustVersion}" {} ''
    mkdir -p $out/lib/rustlib
    for entry in ${toolchain}/*; do
      [ "$(basename "$entry")" = lib ] || ln -s "$entry" $out/
    done
    for entry in ${toolchain}/lib/*; do
      [ "$(basename "$entry")" = rustlib ] || ln -s "$entry" $out/lib/
    done
    ln -s ${toolchain}/lib/rustlib/* $out/lib/rustlib/
    ln -s ${xousStd}/lib/rustlib/${xousTarget} $out/lib/rustlib/
  '';

  # A `rustc` that always uses that sysroot. xous-core's xtask asks `rustc`
  # where its standard libraries are and takes no flag for it, so this goes
  # first on PATH.
  rustcShim = pkgs.writeShellScriptBin "rustc" ''
    exec ${toolchain}/bin/rustc --sysroot=${sysroot} "$@"
  '';
}
