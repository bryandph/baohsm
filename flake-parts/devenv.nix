{lib, ...}: {
  perSystem = {
    config,
    pkgs,
    ...
  }: let
    # Xous is a tier-3 Rust target, so its standard library does not come
    # with the toolchain. The Xous project publishes one per Rust release,
    # and it only works with the compiler of exactly that version.
    xousStd = pkgs.fetchzip {
      url = "https://github.com/betrusted-io/rust/releases/download/1.98.0.2/riscv32imac-unknown-xous_1.98.0.zip";
      hash = "sha256-6pAzMaLoyAW/086RZdtJsPsvpOltc1DId+CICSdNmbY=";
      stripRoot = false;
    };
    xousTarget = "riscv32imac-unknown-xous-elf";

    # The compiler looks for a target's standard library in its own
    # installation, which is read-only here, so this lays the Xous one over a
    # copy made of links, at $sysroot. It refuses a compiler of another
    # version than the Xous library's.
    makeSysroot = ''
      have="$(rustc --version | cut -d' ' -f2)"
      want="$(cat ${xousStd}/lib/rustlib/${xousTarget}/RUST_VERSION)"
      if [ "$have" != "$want" ]; then
        echo "The Xous standard library is for Rust $want, but rustc is $have." >&2
        echo "Update xousStd in flake-parts/devenv.nix to the matching release." >&2
        exit 1
      fi
      host="$(rustc --print sysroot)"
      sysroot="$DEVENV_ROOT/target/xous-sysroot"
      rm -rf "$sysroot"
      mkdir -p "$sysroot/lib/rustlib"
      for entry in "$host"/*; do
        [ "$(basename "$entry")" = lib ] || ln -s "$entry" "$sysroot/"
      done
      for entry in "$host"/lib/*; do
        [ "$(basename "$entry")" = rustlib ] || ln -s "$entry" "$sysroot/lib/"
      done
      ln -s "$host"/lib/rustlib/* "$sysroot/lib/rustlib/"
      ln -s ${xousStd}/lib/rustlib/${xousTarget} "$sysroot/lib/rustlib/"
    '';
  in {
    devenv.shells.default = {
      _module.args.secretspec = null;
      containers = lib.mkForce {};

      # devenv's --mode all follows the enterShell -> enterTest edge and runs
      # every Git hook during shell entry. Keep tests explicit.
      tasks."devenv:enterTest".after = lib.mkForce [];

      packages = with pkgs; [
        # PKCS#11 clients and a software token to compare against.
        opensc
        softhsm
        openssl
        pkg-config
        cargo-nextest
        cargo-audit
        nixd
        config.treefmt.build.wrapper
      ];

      languages.rust = {
        enable = true;
        channel = "stable"; # Uses rust-overlay internally
        components = ["rustc" "cargo" "clippy" "rustfmt" "rust-analyzer"];
        # The Xous loader and boot stages are bare-metal programs. xtask
        # builds them when it makes a board image.
        targets = ["riscv32imac-unknown-none-elf"];
      };

      # Builds the Xous application for the chip.
      scripts.build-xous.exec = ''
        set -euo pipefail
        ${makeSysroot}
        cd "$DEVENV_ROOT/device/xous"
        RUSTFLAGS="--sysroot=$sysroot" cargo build --release --target ${xousTarget} "$@"
        echo "built device/xous/target/${xousTarget}/release/baohsm-xous"
      '';

      # Runs `cargo xtask` in the xous-core checkout it is started in, to make
      # and sign board images. xtask asks `rustc` where its standard
      # libraries are and checks for each target there, so a flag is not
      # enough: a `rustc` that always passes the Xous sysroot goes first on
      # PATH.
      scripts.xous-xtask.exec = ''
        set -euo pipefail
        if [ ! -d xtask ]; then
          echo "Run xous-xtask from the top of a xous-core checkout." >&2
          exit 1
        fi
        ${makeSysroot}
        real="$(command -v rustc)"
        shim="$DEVENV_ROOT/target/xous-bin"
        mkdir -p "$shim"
        printf '#!/bin/sh\nexec "%s" --sysroot="%s" "$@"\n' "$real" "$sysroot" > "$shim/rustc"
        chmod +x "$shim/rustc"
        # xtask's last step checks the Xous crates against cargo's download
        # cache, which it finds through CARGO_HOME.
        export CARGO_HOME="''${CARGO_HOME:-$HOME/.cargo}"
        PATH="$shim:$PATH" cargo xtask "$@"
      '';

      enterShell = ''
        echo ""
        echo "baohsm development environment"
        echo "  cargo test                 run the workspace tests"
        echo "  cargo run -p baohsm-emu    start the emulated device on a Unix socket"
        echo "  pkcs11-tool --module target/debug/libbaohsm_pkcs11.* -L"
        echo "  build-xous                 build the Xous application for the chip"
        echo "  xous-xtask                 run cargo xtask in a xous-core checkout"
        echo ""
      '';

      git-hooks.hooks = {
        statix.enable = true;
        deadnix.enable = true;
        detect-private-keys.enable = true;
        end-of-file-fixer.enable = true;
        trim-trailing-whitespace.enable = true;
        check-merge-conflicts.enable = true;
        treefmt = {
          enable = true;
          package = config.treefmt.build.wrapper;
          require_serial = true;
        };
      };
    };
  };
}
