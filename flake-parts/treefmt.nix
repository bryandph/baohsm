{
  perSystem = {
    config,
    pkgs,
    ...
  }: {
    treefmt.config = {
      inherit (config.flake-root) projectRootFile;
      settings.excludes = [
        "reference/**"
        # Generated from the cryptoki-sys bindings; see its header.
        "host/pkcs11/src/generated.rs"
      ];
      programs = {
        alejandra.enable = true;
        rustfmt = {
          enable = true;
          # Same lock-pinned toolchain as cargo fmt in the dev shell.
          package = pkgs.rust-bin.stable.latest.rustfmt;
        };
        taplo.enable = true;
      };
    };
  };
}
