# The firmware for a Dabao: the Xous application, and board images made from
# it with xous-core's xtask.
#
#   nix build .#firmware          the application, bin/baohsm-xous
#   nix build .#firmware-self-test  the same with the self-test feature
#   nix build .#uf2               images for a developer board
#   nix build .#uf2-oem-test      images for a board in OEM mode with
#                                 Baochip's published test keys
#   nix build .#uf2-oem-test-self-test  the same, running the self-test in
#                                 place of the token
#   nix build .#uf2-oem-test-pke-bench  the same, running the public-key
#                                 engine benchmark in place of the token
#   nix build .#uf2-oem-test-soft-bench  the same, timing AES-GCM, SHAKE
#                                 and ML-DSA in software in place of the token
#   nix build .#uf2-oem-test-engine-check  the same, comparing the
#                                 engines with software in place of the token
#   nix build .#uf2-oem-test-timing  the same, timing the PIN check,
#                                 signing and decryption in place of the token
#
# Each image set is loader.uf2, xous.uf2 and apps.uf2; see docs/development.md for
# flashing them. The keys that sign them are the test and developer keys in
# xous-core's devkey/, which are public: these images protect nothing.
{inputs, ...}: {
  perSystem = {
    pkgs,
    lib,
    ...
  }: let
    xous = import ./xous-toolchain.nix {inherit pkgs;};
    inherit (xous) rustPlatform sysroot toolchain xousTarget;

    # The application, outside the Cargo workspace but taking its versions
    # from it, so the whole workspace is in the source.
    mkFirmware = features:
      pkgs.stdenv.mkDerivation {
        pname = "baohsm-xous";
        version = "0.3.0";
        src = lib.fileset.toSource {
          root = ../.;
          fileset = lib.fileset.unions [
            ../Cargo.toml
            ../Cargo.lock
            ../proto
            ../device/core
            ../device/emu
            ../host
            ../device/xous/Cargo.toml
            ../device/xous/Cargo.lock
            ../device/xous/src
            ../device/xous/vendor/svd2utra
          ];
        };
        cargoRoot = "device/xous";
        # From the lock file alone, so a change to the code fetches nothing.
        cargoDeps = rustPlatform.fetchCargoVendor {
          name = "baohsm-xous";
          src = lib.fileset.toSource {
            root = ../device/xous;
            fileset = ../device/xous/Cargo.lock;
          };
          hash = "sha256-rcFw1tlhGwy12sK2K4277FWKqm6DGVvetZUxTlj4eBA=";
        };
        nativeBuildInputs = [rustPlatform.cargoSetupHook toolchain];
        # xous-core's locales crate writes its generated code to
        # ../locales/src, which in a xous-core checkout is its own folder.
        # Vendored, the folder is named for its version and read-only.
        preBuild = ''
          locales="$(find "$NIX_BUILD_TOP" -maxdepth 3 -type d -name 'locales-*' | head -1)"
          chmod -R u+w "$locales"
          ln -s "$(basename "$locales")" "$(dirname "$locales")/locales"
        '';
        buildPhase = ''
          runHook preBuild
          cd device/xous
          RUSTFLAGS="--sysroot=${sysroot}" cargo build --release --offline \
            --target ${xousTarget} ${lib.optionalString (features != []) "--features ${lib.concatStringsSep "," features}"}
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          install -Dm755 target/${xousTarget}/release/baohsm-xous $out/bin/baohsm-xous
          runHook postInstall
        '';
        meta.description = "The baohsm device logic as a Xous application for the Dabao";
      };
    firmware = mkFirmware [];

    # `git describe` of the fork's revision, which xtask writes into the
    # images. The source has no git history to run it on.
    xousDescribe = "v0.10.2-255-g${builtins.substring 0 9 inputs.xous-core.rev}";

    mkImages = name: app: flags:
      pkgs.stdenv.mkDerivation {
        inherit name;
        src = inputs.xous-core;
        patches = [./xous-wrap-domain.patch];
        cargoDeps = rustPlatform.fetchCargoVendor {
          name = "xous-core";
          src = inputs.xous-core;
          hash = "sha256-aFOF5FYEKWjP2EXxvkCJGEgz0yXsYQzFIxiJAqunAlc=";
        };
        nativeBuildInputs = [rustPlatform.cargoSetupHook toolchain];
        # xtask generates the locales with the locales crate's own lock
        # file, which asks for versions the workspace's vendored crates do
        # not have. Without it, cargo resolves against those.
        postPatch = ''
          rm locales/Cargo.lock
        '';
        buildPhase = ''
          runHook preBuild
          export PATH=${xous.rustcShim}/bin:$PATH
          cargo xtask dabao baohsm-xous:${app}/bin/baohsm-xous \
            --no-timestamp --offline --no-verify --git-describe ${xousDescribe} ${lib.escapeShellArgs flags}
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          mkdir -p $out
          cp target/${xousTarget}/release/{loader,xous,apps}.uf2 $out/
          runHook postInstall
        '';
      };
    oemTest = [
      "--thirdparty-test"
      "--lkey"
      "devkey/testing.key"
      "--kkey"
      "devkey/testing.key"
      "--pq-key"
      "devkey/dev-test-pq.key"
      "--pq-cache"
      "devkey/dev-test-pq.cache"
    ];
  in {
    packages = {
      inherit firmware;
      firmware-self-test = mkFirmware ["self-test"];
      uf2 = mkImages "baohsm-uf2" firmware [];
      uf2-oem-test = mkImages "baohsm-uf2-oem-test" firmware oemTest;
      uf2-oem-test-self-test =
        mkImages "baohsm-uf2-oem-test-self-test" (mkFirmware ["self-test"]) oemTest;
      uf2-oem-test-pke-bench =
        mkImages "baohsm-uf2-oem-test-pke-bench" (mkFirmware ["pke-bench"]) oemTest;
      uf2-oem-test-engine-check =
        mkImages "baohsm-uf2-oem-test-engine-check" (mkFirmware ["engine-check"]) oemTest;
      uf2-oem-test-timing =
        mkImages "baohsm-uf2-oem-test-timing" (mkFirmware ["timing"]) oemTest;
      uf2-oem-test-soft-bench =
        mkImages "baohsm-uf2-oem-test-soft-bench" (mkFirmware ["soft-bench"]) oemTest;
    };
  };
}
