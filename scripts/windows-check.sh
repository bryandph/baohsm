# Windows check: drives the PKCS#11 module, baohsm_pkcs11.dll, with OpenSC's
# pkcs11-tool.exe, against a board on a COM port or the emulator on a named
# pipe, and checks every signature with OpenSSL. Run it from Git Bash, in a
# checkout where `cargo build -p baohsm-pkcs11 -p baohsm-emu` has run:
# `bash scripts/windows-check.sh [options]`.

usage() {
  cat <<'EOF'
usage: windows-check.sh [--device COMn] [--module PATH] [--keep]

Without --device, starts the emulator on a named pipe with a new token. With
--device (or BAOHSM_DEVICE set), uses the board's token, which must be
initialised; the user PIN is read from BAOHSM_PIN or asked for. Keys the check
makes are labelled windows-<run> and destroyed at the end; others are not
touched.

  --device COMn  the board's application port, such as COM4
  --module PATH  the PKCS#11 module (default: target/debug/baohsm_pkcs11.dll)
  --keep         keep the work directory and print its path

pkcs11-tool.exe is taken from PKCS11_TOOL, else from OpenSC's default place;
`winget install OpenSC.OpenSC` puts it there. OpenSSL must be 3.5 or later for
ML-DSA; Git for Windows ships one.
EOF
}

repo="$(cd "$(dirname "$0")/.." && pwd)"
device="${BAOHSM_DEVICE:-}"
module="${BAOHSM_MODULE:-$repo/target/debug/baohsm_pkcs11.dll}"
tool="${PKCS11_TOOL:-/c/Program Files/OpenSC Project/OpenSC/tools/pkcs11-tool.exe}"
keep=0
while [ $# -gt 0 ]; do
  case "$1" in
    --device) device="$2"; shift 2 ;;
    --module) module="$2"; shift 2 ;;
    --keep) keep=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done
[ -f "$module" ] || { echo "no module at $module: build it, or pass --module" >&2; exit 2; }
[ -x "$tool" ] || { echo "no pkcs11-tool at $tool: install OpenSC, or set PKCS11_TOOL" >&2; exit 2; }
command -v openssl >/dev/null || { echo "no openssl on PATH" >&2; exit 2; }
command -v cygpath >/dev/null || { echo "run this from Git Bash" >&2; exit 2; }

# pkcs11-tool.exe is a Windows program, and takes Windows paths.
win() { cygpath -w "$1"; }
module="$(win "$module")"

work="$(mktemp -d "${TMPDIR:-/tmp}/baohsm-windows.XXXXXX")"
run="$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
prefix="windows-$run"
passed=0
failed=0
emu=
made=()

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$*"; }
fail() { failed=$((failed + 1)); printf 'FAIL %s\n' "$*"; }
check() {
  local what="$1"
  shift
  local started=$SECONDS
  if "$@" >"$work/last.out" 2>&1; then
    pass "$what ($((SECONDS - started)) s)"
  else
    fail "$what ($((SECONDS - started)) s)"
    tail -3 "$work/last.out" | sed 's/^/     /'
  fi
}
section() { printf '\n== %s\n' "$*"; }
# A key id for this run: the run's three random bytes, then `$1`, so no key
# already on a board is named.
kid() { printf '%s%s' "$run" "$1"; }

cleanup() {
  local rc=$?
  if [ -n "${pin:-}" ] && [ "${#made[@]}" -gt 0 ]; then
    for entry in "${made[@]}"; do
      # `type:id`. Destroying a private key takes its public half with it,
      # so some of these find nothing left.
      "${P[@]}" --delete-object --type "${entry%%:*}" --id "${entry#*:}" >/dev/null 2>&1
    done
    local left
    left="$("${P[@]}" --list-objects 2>/dev/null | grep -c "label: *$prefix-")"
    echo "cleanup: $left of this run's objects left on the token"
  fi
  [ -n "$emu" ] && kill "$emu" 2>/dev/null
  wait 2>/dev/null
  if [ "$keep" = 1 ]; then echo "work directory: $work"; else rm -rf "$work"; fi
  exit "$rc"
}
trap cleanup EXIT

# The token.
if [ -n "$device" ]; then
  export BAOHSM_DEVICE="$device"
  unset BAOHSM_SOCKET
  if [ -z "${BAOHSM_PIN:-}" ]; then
    read -rsp "user PIN for the board's token: " BAOHSM_PIN
    echo
  fi
  pin="$BAOHSM_PIN"
  where="the board at $device"
else
  unset BAOHSM_DEVICE
  emulator="$repo/target/debug/baohsm-emu.exe"
  [ -x "$emulator" ] || { echo "no emulator at $emulator: build it" >&2; exit 2; }
  export BAOHSM_SOCKET="\\\\.\\pipe\\$prefix"
  "$emulator" 2>"$work/emu.log" &
  emu=$!
  sleep 0.5
  pin="user-$run"
  so_pin="officer-$run"
  "$tool" --module "$module" --init-token --label windows --so-pin "$so_pin" >/dev/null 2>&1
  "$tool" --module "$module" --login --login-type so --so-pin "$so_pin" --init-pin --pin "$pin" >/dev/null 2>&1
  where="the emulator"
fi
P=("$tool" --module "$module" --login --pin "$pin")
printf 'baohsm Windows check against %s\n' "$where"
openssl version

head -c 1000 /dev/urandom >"$work/plain.bin"
head -c 200 /dev/urandom >"$work/msg.bin"
head -c 200 /dev/urandom >"$work/other.bin"

# Reads the public key `$1` into `$work/$2.der` and `.pem`.
pubkey() {
  "${P[@]}" --read-object --type pubkey --id "$(kid "$1")" -o "$(win "$work/$2.der")" &&
    openssl pkey -pubin -inform DER -in "$work/$2.der" -out "$work/$2.pem"
}

section "token"
check "slot and token listed" "$tool" --module "$module" -L
random_32() { [ "$("${P[@]}" --generate-random 32 2>/dev/null | wc -c | tr -d ' ')" = 32 ]; }
check "random, 32 bytes" random_32
wrong_pin() { "$tool" --module "$module" --login --pin "wrong-$run" -O 2>&1 | grep -q CKR_PIN_INCORRECT; }
if [ -z "$device" ]; then
  # On a board a wrong PIN spends one of its five attempts.
  check "wrong PIN refused" wrong_pin
fi

section "AES-256-GCM"
gcm=(--mechanism AES-GCM --id "$(kid a1)" --iv 000102030405060708090a0b --aad 6261686f736d --tag-bits-len 128)
made+=("secrkey:$(kid a1)")
check "key generation" "${P[@]}" --keygen --key-type AES:32 --label "$prefix-aes" --id "$(kid a1)"
check "encrypt" "${P[@]}" --encrypt "${gcm[@]}" -i "$(win "$work/plain.bin")" -o "$(win "$work/cipher.bin")"
gcm_round_trip() {
  "${P[@]}" --decrypt "${gcm[@]}" -i "$(win "$work/cipher.bin")" -o "$(win "$work/back.bin")" &&
    cmp "$work/plain.bin" "$work/back.bin"
}
check "decrypt gives the plaintext back" gcm_round_trip
cp "$work/cipher.bin" "$work/bad.bin"
printf '\x00' | dd of="$work/bad.bin" bs=1 seek=10 conv=notrunc 2>/dev/null
gcm_altered() {
  "${P[@]}" --decrypt "${gcm[@]}" -i "$(win "$work/bad.bin")" -o "$(win "$work/bad.out")" 2>&1 |
    grep -q CKR_ENCRYPTED_DATA_INVALID
}
check "altered ciphertext refused" gcm_altered

section "ECDSA"
ecdsa() {
  "${P[@]}" --sign --mechanism "ECDSA-SHA$2" --id "$(kid "$3")" --signature-format openssl \
    -i "$(win "$work/msg.bin")" -o "$(win "$work/$1.sig")" &&
    openssl dgst "-sha$2" -verify "$work/$1.pem" -signature "$work/$1.sig" "$work/msg.bin" &&
    ! openssl dgst "-sha$2" -verify "$work/$1.pem" -signature "$work/$1.sig" "$work/other.bin"
}
for spec in "secp384r1 384 b1" "secp521r1 512 b2"; do
  set -- $spec
  made+=("privkey:$(kid "$3")" "pubkey:$(kid "$3")")
  check "$1 key generation" "${P[@]}" --keypairgen --key-type "EC:$1" --usage-sign --label "$prefix-$1" --id "$(kid "$3")"
  check "$1 public key read" pubkey "$3" "$1"
  check "ECDSA-SHA$2 on $1, verified by OpenSSL" ecdsa "$1" "$2" "$3"
done

section "RSA"
pss() {
  "${P[@]}" --sign --mechanism SHA256-RSA-PKCS-PSS --id "$(kid "$2")" \
    -i "$(win "$work/msg.bin")" -o "$(win "$work/rsa$1.pss")" &&
    openssl dgst -sha256 -verify "$work/rsa$1.pem" -sigopt rsa_padding_mode:pss \
      -sigopt rsa_pss_saltlen:digest -signature "$work/rsa$1.pss" "$work/msg.bin"
}
pkcs1() {
  "${P[@]}" --sign --mechanism SHA384-RSA-PKCS --id "$(kid "$2")" \
    -i "$(win "$work/msg.bin")" -o "$(win "$work/rsa$1.sig")" &&
    openssl dgst -sha384 -verify "$work/rsa$1.pem" -signature "$work/rsa$1.sig" "$work/msg.bin"
}
oaep() {
  head -c 32 /dev/urandom >"$work/secret.bin"
  openssl pkeyutl -encrypt -pubin -inkey "$work/rsa$1.pem" -pkeyopt rsa_padding_mode:oaep \
    -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 \
    -in "$work/secret.bin" -out "$work/secret.enc" &&
    "${P[@]}" --decrypt --mechanism RSA-PKCS-OAEP --hash-algorithm SHA256 --mgf MGF1-SHA256 \
      --id "$(kid "$2")" -i "$(win "$work/secret.enc")" -o "$(win "$work/secret.out")" &&
    cmp "$work/secret.bin" "$work/secret.out"
}
for spec in "3072 c3" "4096 c4"; do
  set -- $spec
  made+=("privkey:$(kid "$2")" "pubkey:$(kid "$2")")
  check "RSA-$1 key generation" "${P[@]}" --keypairgen --key-type "rsa:$1" --usage-sign --usage-decrypt \
    --label "$prefix-rsa$1" --id "$(kid "$2")"
  check "RSA-$1 public key read" pubkey "$2" "rsa$1"
  check "RSA-$1 PSS SHA-256, verified by OpenSSL" pss "$1" "$2"
  check "RSA-$1 PKCS#1 v1.5 SHA-384, verified by OpenSSL" pkcs1 "$1" "$2"
  check "RSA-$1 OAEP SHA-256: OpenSSL encrypts, the token decrypts" oaep "$1" "$2"
done

section "Ed25519"
eddsa() {
  "${P[@]}" --sign --mechanism EDDSA --id "$(kid ed)" -i "$(win "$work/msg.bin")" -o "$(win "$work/ed.sig")" &&
    openssl pkeyutl -verify -pubin -inkey "$work/ed.pem" -rawin -in "$work/msg.bin" -sigfile "$work/ed.sig" &&
    ! openssl pkeyutl -verify -pubin -inkey "$work/ed.pem" -rawin -in "$work/other.bin" -sigfile "$work/ed.sig"
}
made+=("privkey:$(kid ed)" "pubkey:$(kid ed)")
check "key generation" "${P[@]}" --keypairgen --key-type EC:edwards25519 --usage-sign --label "$prefix-ed" --id "$(kid ed)"
check "public key read" pubkey ed ed
check "EdDSA, verified by OpenSSL" eddsa

section "ML-DSA"
mldsa() {
  "${P[@]}" --read-object --type pubkey --id "$(kid "$2")" -o "$(win "$work/mldsa$1.der")" &&
    "${P[@]}" --sign --mechanism ML-DSA --id "$(kid "$2")" \
      -i "$(win "$work/msg.bin")" -o "$(win "$work/mldsa$1.sig")" &&
    openssl pkeyutl -verify -pubin -keyform DER -inkey "$work/mldsa$1.der" -rawin \
      -in "$work/msg.bin" -sigfile "$work/mldsa$1.sig" &&
    ! openssl pkeyutl -verify -pubin -keyform DER -inkey "$work/mldsa$1.der" -rawin \
      -in "$work/other.bin" -sigfile "$work/mldsa$1.sig"
}
for spec in "44 d4" "65 d6" "87 d8"; do
  set -- $spec
  made+=("privkey:$(kid "$2")" "pubkey:$(kid "$2")")
  check "ML-DSA-$1 key generation" "${P[@]}" --keypairgen --key-type "ML-DSA-$1" --label "$prefix-mldsa$1" --id "$(kid "$2")"
  check "ML-DSA-$1 signature, verified by OpenSSL" mldsa "$1" "$2"
done

section "objects"
listed() { [ "$("${P[@]}" --list-objects 2>/dev/null | grep -c "label: *$prefix-")" -ge 10 ]; }
check "this run's keys are listed" listed

printf '\npassed %d, failed %d\n' "$passed" "$failed"
[ "$failed" = 0 ]
