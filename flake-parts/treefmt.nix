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
      # Indent case arms, as the scripts already do.
      settings.formatter.shfmt.options = ["-ci"];
      programs = {
        alejandra.enable = true;
        rustfmt = {
          enable = true;
          # Same lock-pinned toolchain as cargo fmt in the dev shell.
          package = pkgs.rust-bin.stable.latest.rustfmt;
        };
        # Shell scripts and .envrc: 2-space indents, simplified (-s).
        shfmt.enable = true;
        taplo.enable = true;
      };
    };
  };
}
