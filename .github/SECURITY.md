# SECURITY POLICY

## REPORTING

Report a vulnerability privately, through
[GitHub's private vulnerability reporting](https://github.com/bryandph/baohsm/security/advisories/new),
not as an issue or a pull request. Say what is affected, how to reproduce it, and
what an attacker gains. A report gets an answer within a week.

A fix is developed in a private fork of the advisory, and the advisory is published
with the release that carries the fix, credited to the reporter unless they ask
otherwise.

## SCOPE

baohsm is research-grade and makes no claim against an attacker with physical access
and lab equipment; see [docs/security.md](../docs/security.md) for what it does
claim, and the known limits listed there and in [docs/token.md](../docs/token.md).
A report that a listed limit exists is not a vulnerability; a way past what the
documents claim is.

Only the latest commit on `main` is supported.

The board images built by CI and attached to releases are signed with xous-core's
public test and developer keys. That anyone can sign an image for such a board is
expected, not a vulnerability.
