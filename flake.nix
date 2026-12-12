{
  description = "baohsm - an open hardware security module for the Baochip-1x";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    devenv.url = "github:cachix/devenv";
    flake-parts.url = "github:hercules-ci/flake-parts";
    treefmt-nix.url = "github:numtide/treefmt-nix";
    flake-root.url = "github:srid/flake-root";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # The xous-core revision the board images are built from: our fork's
    # thirdparty-xous-test branch, which is baohsm-dabao (the revision
    # device/xous/Cargo.toml pins) plus the OEM test-key option.
    xous-core = {
      url = "github:bryandph/xous-core/ada5a392c72853c2542229ae1273727aa2dc151a";
      flake = false;
    };
  };

  nixConfig = {
    extra-trusted-public-keys = "devenv.cachix.org-1:w1cLUi8dv3hnoSPGAuibQv+f9TZLr6cv/Hm9XgU50cw=";
    extra-substituters = "https://devenv.cachix.org";
  };

  outputs = inputs @ {flake-parts, ...}:
    flake-parts.lib.mkFlake {inherit inputs;} {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      imports = [
        inputs.treefmt-nix.flakeModule
        inputs.flake-root.flakeModule
        inputs.devenv.flakeModule
        ./flake-parts/treefmt.nix
        ./flake-parts/devenv.nix
        ./flake-parts/packages.nix
        ./flake-parts/firmware.nix
        ./flake-parts/interop.nix
      ];

      perSystem = {system, ...}: {
        _module.args.pkgs = import inputs.nixpkgs {
          inherit system;
          overlays = [inputs.rust-overlay.overlays.default];
        };
      };
    };
}
