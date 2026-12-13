# `nix run .#interop`: the interoperability test against a board or the
# emulator, with every tool it drives. See scripts/interop.sh.
#
# `nix run .#p11test`: OpenSC's PKCS#11 conformance test against the emulator.
# See scripts/p11test.sh.
# `nix run .#timing`: timing through the link, against a board or the
# emulator. See scripts/timing.py.
# `nix run .#demo`: the recorded demo against a board, with OpenSSL, step-ca
# and OpenBao. See scripts/demo.sh.
{
  perSystem = {
    config,
    pkgs,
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
      # The vendored modules hash differently on macOS and Linux; the Linux
      # hash is the one GitHub's x86_64 runners get.
      vendorHash =
        if pkgs.stdenv.hostPlatform.isDarwin
        then "sha256-goKq07yMc0VsdAiaR0LRZwvln+ROIb18EoZCU/jX2Ro="
        else "sha256-TSdrt0eykNSS3d2S5VLQp7TuYbxSrH0fkd4LmE0X8B8=";
      subPackages = ["kms/pkcs11/cmd"];
      env.CGO_ENABLED = "1";
      postInstall = "mv $out/bin/cmd $out/bin/openbao-plugin-kms-pkcs11";
      doCheck = false;
    };

    inherit (config.packages) host;

    module = "${host}/lib/libbaohsm_pkcs11${pkgs.stdenv.hostPlatform.extensions.sharedLibrary}";

    # OpenSC's p11test is built only with the tests, which nixpkgs leaves out.
    p11test = pkgs.opensc.overrideAttrs (old: {
      pname = "opensc-p11test";
      configureFlags = (old.configureFlags or []) ++ ["--enable-tests"];
      buildInputs = (old.buildInputs or []) ++ [pkgs.cmocka];
      doCheck = false;
      postInstall =
        (old.postInstall or "")
        + ''
          if [ -x src/tests/p11test/.libs/p11test ]; then
            install -Dm755 src/tests/p11test/.libs/p11test $out/bin/p11test
          else
            install -Dm755 src/tests/p11test/p11test $out/bin/p11test
          fi
        '';
    });

    conformance = pkgs.writeShellApplication {
      name = "baohsm-p11test";
      runtimeInputs = [
        p11test
        pkgs.jq
        host
        pkgs.coreutils
        pkgs.gnugrep
        pkgs.gnused
      ];
      runtimeEnv.BAOHSM_P11TEST_MODULE = module;
      text = builtins.readFile ../scripts/p11test.sh;
    };

    timing = pkgs.writeShellApplication {
      name = "baohsm-timing";
      runtimeInputs = [pkgs.python3 host];
      runtimeEnv.BAOHSM_TIMING_MODULE = module;
      text = ''
        exec python3 -I ${../scripts/timing.py} "$@"
      '';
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
        BAOHSM_INTEROP_MODULE = module;
      };
      text = builtins.readFile ../scripts/interop.sh;
    };

    demo = pkgs.writeShellApplication {
      name = "baohsm-demo";
      runtimeInputs = with pkgs; [
        openssl
        opensc
        jq
        step-cli
        step-ca
        step-kms-plugin
        openbao
        host
        xxd
        coreutils
        gnugrep
        gnused
        findutils
      ];
      runtimeEnv = {
        OPENSSL_MODULES = "${pkgs.pkcs11-provider}/lib/ossl-modules";
        BAOHSM_KMS_PLUGIN = "${openbaoKmsPkcs11}/bin/openbao-plugin-kms-pkcs11";
      };
      text = ''
        exec bash ${../scripts/demo.sh} "$@"
      '';
    };
  in {
    packages = {inherit openbaoKmsPkcs11 p11test demo;};
    apps = {
      interop = {
        type = "app";
        program = "${interop}/bin/baohsm-interop";
      };
      p11test = {
        type = "app";
        program = "${conformance}/bin/baohsm-p11test";
      };
      timing = {
        type = "app";
        program = "${timing}/bin/baohsm-timing";
      };
      demo = {
        type = "app";
        program = "${demo}/bin/baohsm-demo";
      };
    };
  };
}
