# Conformance test: runs OpenSC's p11test against the baohsm PKCS#11 module on
# a new emulator token. Run it as `nix run .#p11test -- [options]`, which
# supplies p11test, pkcs11-tool, the emulator and the module.

usage() {
  cat <<'EOF'
usage: baohsm-p11test [--module PATH] [--keep]

Starts an emulator with a new token, makes one key of each kind p11test knows
(EC P-384 and P-521, RSA 3072, Ed25519, AES-256), runs p11test against them,
and fails on any failed test, and on any skipped test other than those listed
in SKIPPED below.

  --module PATH  the PKCS#11 module to test (default: BAOHSM_MODULE, else the one
                 the flake builds from this checkout)
  --keep         keep the work directory, with p11test's log and JSON report,
                 and print its path
EOF
}

# Tests p11test skips by design, with the reason; see docs/pkcs11.md.
# wait_test runs only interactively, and then needs C_WaitForSlotEvent, which
# the module does not support: its one slot always holds the token.
SKIPPED="wait_test"

module="${BAOHSM_MODULE:-${BAOHSM_P11TEST_MODULE:-}}"
keep=0
while [ $# -gt 0 ]; do
  case "$1" in
    --module)
      module="$2"
      shift 2
      ;;
    --keep)
      keep=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac
done
[ -n "$module" ] || {
  echo "no module: pass --module" >&2
  exit 2
}
[ -f "$module" ] || {
  echo "no module at $module" >&2
  exit 2
}

work="$(mktemp -d "${TMPDIR:-/tmp}/baohsm-p11test.XXXXXX")"
run="$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
emu=""

cleanup() {
  local rc=$?
  [ -n "$emu" ] && kill "$emu" 2>/dev/null
  wait 2>/dev/null || true
  if [ "$keep" = 1 ]; then echo "work directory: $work"; else rm -rf "$work"; fi
  exit "$rc"
}
trap cleanup EXIT

unset BAOHSM_DEVICE
export BAOHSM_SOCKET="$work/emu.sock"
baohsm-emu "$BAOHSM_SOCKET" 2>"$work/emu.log" &
emu=$!
for _ in $(seq 50); do
  [ -S "$BAOHSM_SOCKET" ] && break
  sleep 0.1
done
[ -S "$BAOHSM_SOCKET" ] || {
  echo "the emulator did not start" >&2
  cat "$work/emu.log" >&2
  exit 1
}

pin="user-$run"
so_pin="officer-$run"
pkcs11-tool --module "$module" --init-token --label p11test --so-pin "$so_pin" >/dev/null
pkcs11-tool --module "$module" --login --login-type so --so-pin "$so_pin" --init-pin --pin "$pin" >/dev/null

key() {
  pkcs11-tool --module "$module" --login --pin "$pin" "$@" >"$work/key.out" 2>&1 ||
    {
      echo "making a key failed: $*" >&2
      cat "$work/key.out" >&2
      exit 1
    }
}
key --keypairgen --key-type EC:secp384r1 --label ec-p384 --id 01
key --keypairgen --key-type EC:secp521r1 --label ec-p521 --id 02
key --keypairgen --key-type rsa:3072 --label rsa-3072 --id 03
key --keypairgen --key-type EC:edwards25519 --label ed25519 --id 04
key --keygen --key-type AES:32 --label aes-256 --id 05

echo "running p11test against $module"
status=0
p11test -m "$module" -p "$pin" -o "$work/report.json" >"$work/p11test.log" 2>&1 || status=$?
grep -E '^\[ *(RUN|OK|SKIPPED|FAILED|ERROR|PASSED|=+) *\]' "$work/p11test.log" | sed 's/^/  /'

[ -s "$work/report.json" ] || {
  echo "p11test wrote no report (exit $status)" >&2
  tail -20 "$work/p11test.log" >&2
  exit 1
}
failed="$(jq -r '.results[] | select(.result != "pass" and .result != "skip") | .test_id' "$work/report.json")"
skipped="$(jq -r '.results[] | select(.result == "skip") | .test_id' "$work/report.json")"
unexpected=""
for test in $skipped; do
  case " $SKIPPED " in *" $test "*) ;; *) unexpected="$unexpected $test" ;; esac
done
passed="$(jq '[.results[] | select(.result == "pass")] | length' "$work/report.json")"

echo "p11test: $passed passed, skipped by design: $SKIPPED"
if [ "$status" != 0 ] || [ -n "$failed" ] || [ -n "$unexpected" ]; then
  [ -n "$failed" ] && echo "failed: $(echo "$failed" | tr '\n' ' ')"
  [ -n "$unexpected" ] && echo "skipped, but not by design:$unexpected"
  [ "$status" != 0 ] && echo "p11test exited with $status"
  [ "$keep" = 1 ] || tail -40 "$work/p11test.log"
  exit 1
fi
