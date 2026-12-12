# The host programs: the PKCS#11 module, the emulator and the `baohsm`
# command, from this checkout. `nix build` builds the module.
{
  perSystem = {
    pkgs,
    lib,
    ...
  }: let
    # One build of the workspace's host crates, which the packages below
    # take their files from.
    host = pkgs.rustPlatform.buildRustPackage {
      pname = "baohsm-host";
      version = "0.2.0";
      src = lib.fileset.toSource {
        root = ../.;
        fileset = lib.fileset.unions [
          ../Cargo.toml
          ../Cargo.lock
          ../proto
          ../device/core
          ../device/emu
          ../host
        ];
      };
      cargoLock.lockFile = ../Cargo.lock;
      cargoBuildFlags = ["-p" "baohsm-pkcs11" "-p" "baohsm-emu" "-p" "baohsm-tool"];
      doCheck = false;
    };
    library = "libbaohsm_pkcs11${pkgs.stdenv.hostPlatform.extensions.sharedLibrary}";

    pick = name: description: script:
      pkgs.runCommand name {meta = {inherit description;};} script;
    pkcs11 = pick "baohsm-pkcs11" "PKCS#11 module for a baohsm token" ''
      install -Dm755 ${host}/lib/${library} $out/lib/${library}
    '';
  in {
    packages = {
      inherit host pkcs11;
      default = pkcs11;
      emulator = pick "baohsm-emu" "The baohsm device logic on a Unix socket or a pseudo-terminal" ''
        install -Dm755 ${host}/bin/baohsm-emu $out/bin/baohsm-emu
      '';
      tool = pick "baohsm-tool" "The baohsm command, for backups" ''
        install -Dm755 ${host}/bin/baohsm $out/bin/baohsm
      '';
    };

    # `nix run .#bench`: times each operation through the module, against
    # the board or an emulator. See scripts/bench.py.
    apps.bench = {
      type = "app";
      program = "${pkgs.writeShellApplication {
        name = "baohsm-bench";
        runtimeEnv = {
          BAOHSM_BENCH_MODULE = "${host}/lib/${library}";
          BAOHSM_EMU = "${host}/bin/baohsm-emu";
        };
        text = ''exec ${pkgs.python3}/bin/python3 -I ${../scripts/bench.py} "$@"'';
      }}/bin/baohsm-bench";
    };

    # `nix run .#oem-check -- COMMAND`: the evidence Baochip asks for before
    # it signs a third-party boot1. See docs/oem-signing.md.
    apps.oem-check = {
      type = "app";
      program = "${pkgs.writeShellApplication {
        name = "baohsm-oem-check";
        runtimeEnv = {
          BAOHSM_MODULE = "${host}/lib/${library}";
          BAOHSM_TOOL = "${host}/bin/baohsm";
        };
        # The directory, so that the script finds bench.py beside it.
        text = ''exec ${pkgs.python3}/bin/python3 -I ${../scripts}/oem-check.py "$@"'';
      }}/bin/baohsm-oem-check";
    };
  };
}
