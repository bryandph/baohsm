# CONTRIBUTING

## NAME

CONTRIBUTING - how changes get into baohsm

## SYNOPSIS

```sh
git clone https://github.com/<you>/baohsm && cd baohsm
direnv allow                       # or: nix develop --no-pure-eval
git switch -c fix/short-name
cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
nix run .#interop                  # if the module or the protocol changed
gh pr create --title "fix(pkcs11): what it fixes"
```

## DESCRIPTION

Changes come in as pull requests against `main`, from a fork or a branch. Nobody
pushes to `main` directly. A pull request is merged when:

- the `ci` check is green;
- every conversation is resolved (CODEOWNERS requests maintainer review, but
  the ruleset allows merging without approval),
- its title is a conventional commit.

Pull requests are squash-merged: the title becomes the one commit on `main`, and
the description its body. Commits on the branch can say anything and need not be
signed; GitHub signs the squash commit.

CI runs on a pull request from outside the repository only once the maintainer
approves the run, so expect a wait after each push.

## TITLES

`type(scope): summary`, in the imperative and without a full stop. The types are
`feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `build`, `ci`, `chore`, `style` and
`revert`; `!` after the type or scope marks a breaking change. The scope is the crate
or area, such as `core`, `proto`, `emu`, `pkcs11`, `ksp`, `tool`, `link`, `xous`,
`keystore`, `host` or `interop`.

## AI USE

Contributions made with AI tools are accepted. Every pull request says, honestly,
whether AI was used and how.

## WHAT CI CHECKS

[.github/workflows/ci.yml](.github/workflows/ci.yml) runs rustfmt, clippy with
warnings as errors and the workspace tests on Linux, macOS and Windows; OpenSC's
`pkcs11-tool` against the module on Windows; the Kani proofs, Miri and a short
fuzzing run; the Nix formatting and lints; the interoperability and conformance
tests and a benchmark round against the emulator; the board images; and the pull
request's title. [docs/development.md](docs/development.md) says how to run each one
locally. Nothing in CI touches a board.

## CHANGES THAT NEED MORE

Say in the pull request what a change does to any of these, and how it was tested:

- key handling, PINs, or anything that sees key material;
- the wire protocol ([docs/protocol.md](docs/protocol.md)) or the stored token
  format ([docs/token.md](docs/token.md)): old tokens and backups must still load,
  or the change must say why not;
- the firmware or the boot chain: say which board and boot chain it ran on. A change
  that has run only on the emulator is welcome, but say so.

New cryptography comes from an existing, reviewed crate, not from this repository.

## DOCUMENTATION

The docs are written as manual pages: upper-case section names, plain prose, no
marketing. A change to behaviour changes the doc that describes it in the same pull
request.

## SECURITY

Do not open an issue or a pull request for a vulnerability. See
[.github/SECURITY.md](.github/SECURITY.md).

## LICENSE

baohsm is licensed under Apache-2.0. A contribution is made under the same license,
as section 5 of the license says; there is no separate agreement to sign.

## SEE ALSO

[README.md](README.md), [docs/development.md](docs/development.md),
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
