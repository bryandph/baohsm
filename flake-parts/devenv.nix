{lib, ...}: {
  perSystem = {
    config,
    pkgs,
    ...
  }: {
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
      };

      enterShell = ''
        echo ""
        echo "baohsm development environment"
        echo "  cargo test                 run the workspace tests"
        echo "  cargo run -p baohsm-emu    start the emulated device on a Unix socket"
        echo "  pkcs11-tool --module target/debug/libbaohsm_pkcs11.* -L"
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
