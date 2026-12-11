# `nix run .#interop`: the interoperability test against a board or the
# emulator, with every tool it drives. See scripts/interop.sh.
{
  perSystem = {
    pkgs,
    lib,
    system,
    ...
  }: let
    # The external-keys API that PKI and transit use came in OpenBao 2.7;
    # nixpkgs has 2.6, so this takes the release build. The hashes are from
    # the release's signed checksums.txt.
    openbaoVersion = "2.7.3";
    openbaoRelease =
      {
        aarch64-darwin = {
          name = "darwin_arm64";
          sha256 = "1189f85499b36c0134e8e6bf0bffe71dfe1b085ab5d223324a5bccc2a59d62f7";
        };
        x86_64-darwin = {
          name = "darwin_amd64";
          sha256 = "fff61d45dd5ca7bbae8668fc07e9d6c7a6662e94e5cdf729b798a8cfcb3a8196";
        };
        aarch64-linux = {
          name = "linux_arm64";
          sha256 = "b505b07af4206fdf0e81b747fcb7e9e63f2c2b05e26ead973cce62d0ed07d0e0";
        };
        x86_64-linux = {
          name = "linux_amd64";
          sha256 = "131df9a21cf3dd2dff47107110b369c9974cbdaa482bcbc723b81b3403c68ecd";
        };
      }.${
        system
      };
    openbao = pkgs.stdenvNoCC.mkDerivation {
      pname = "openbao-bin";
      version = openbaoVersion;
      src = pkgs.fetchurl {
        url = "https://github.com/openbao/openbao/releases/download/v${openbaoVersion}/openbao_${openbaoVersion}_${openbaoRelease.name}.tar.gz";
        inherit (openbaoRelease) sha256;
      };
      sourceRoot = ".";
      installPhase = "install -Dm755 bao $out/bin/bao";
    };

    # The plugin and the OpenBao SDK it uses need Go 1.27.0, and nixpkgs has
    # only a release candidate of 1.27, so this builds the release.
    go_1_27_0 = pkgs.go_1_27.overrideAttrs (_: {
      version = "1.27.0";
      src = pkgs.fetchurl {
        url = "https://go.dev/dl/go1.27.0.src.tar.gz";
        hash = "sha256-cAJAPXzERSnvbSb2mkSBgmM5Xq18FsBaWAiuBH6+sOU=";
      };
    });

    # OpenBao's PKCS#11 KMS plugin, for the seal and for external keys. Its
    # release has no macOS build.
    openbaoKmsPkcs11 = (pkgs.buildGoModule.override {go = go_1_27_0;}) {
      pname = "openbao-plugin-kms-pkcs11";
      version = "0.4.0";
      src = pkgs.fetchFromGitHub {
        owner = "openbao";
        repo = "openbao-plugins";
        rev = "kms-pkcs11-v0.4.0";
        hash = "sha256-9OreEmEBkfO9b6+dw69/3OW1r63LHFVL2HL1ZNW7ljU=";
      };
      vendorHash = "sha256-goKq07yMc0VsdAiaR0LRZwvln+ROIb18EoZCU/jX2Ro=";
      subPackages = ["kms/pkcs11/cmd"];
      env.CGO_ENABLED = "1";
      postInstall = "mv $out/bin/cmd $out/bin/openbao-plugin-kms-pkcs11";
      doCheck = false;
    };

    # The PKCS#11 module and the emulator, from this checkout.
    host = pkgs.rustPlatform.buildRustPackage {
      pname = "baohsm-host";
      version = "0.1.0";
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
      cargoBuildFlags = ["-p" "baohsm-pkcs11" "-p" "baohsm-emu"];
      doCheck = false;
    };

    interop = pkgs.writeShellApplication {
      name = "baohsm-interop";
      runtimeInputs = with pkgs; [
        openssl
        opensc
        python3
        jq
        step-cli
        step-ca
        step-kms-plugin
        openbao
        host
        coreutils
        gnugrep
        gnused
        procps
      ];
      runtimeEnv = {
        BAOHSM_KMS_PLUGIN = "${openbaoKmsPkcs11}/bin/openbao-plugin-kms-pkcs11";
        BAOHSM_INTEROP_MODULE = "${host}/lib/libbaohsm_pkcs11${pkgs.stdenv.hostPlatform.extensions.sharedLibrary}";
      };
      text = builtins.readFile ../scripts/interop.sh;
    };
  in {
    packages = {inherit host openbaoKmsPkcs11;};
    apps.interop = {
      type = "app";
      program = "${interop}/bin/baohsm-interop";
    };
  };
}
