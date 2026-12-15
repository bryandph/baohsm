# Interoperability test: drives the baohsm PKCS#11 module with OpenSSL,
# OpenSC, OpenBao and the Smallstep tools, against a board or the emulator.
# Run it as `nix run .#interop -- [options]`, which supplies every tool.

usage() {
  cat <<'EOF'
usage: baohsm-interop [--device PATH] [--module PATH] [--only LIST] [--keep]

Without --device, starts an emulator with a new token. With --device (or
BAOHSM_DEVICE set), uses the board's token, which must be initialised; the user
PIN is read from BAOHSM_PIN or asked for. Keys the test makes are labelled
interop-<run> and destroyed at the end.

  --device PATH  the board's serial port, such as /dev/cu.usbmodemRAH94S3
  --module PATH  the PKCS#11 module to test (default: BAOHSM_MODULE, else the one
                 the flake builds from this checkout)
  --only LIST    comma-separated: openssl, openbao, step-ca (default: all)
  --keep         keep the work directory and print its path
EOF
}

device="${BAOHSM_DEVICE:-}"
module="${BAOHSM_MODULE:-${BAOHSM_INTEROP_MODULE:-}}"
only="openssl,openbao,step-ca"
keep=0
while [ $# -gt 0 ]; do
  case "$1" in
    --device)
      device="$2"
      shift 2
      ;;
    --module)
      module="$2"
      shift 2
      ;;
    --only)
      only="$2"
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
wanted() { case ",$only," in *",$1,"*) return 0 ;; *) return 1 ;; esac }

umask 077
work="$(mktemp -d "${TMPDIR:-/tmp}/baohsm-interop.XXXXXX")"
run="$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
prefix="interop-$run"
passed=0
ok=1
failed=0
pids=()

pass() {
  passed=$((passed + 1))
  printf 'PASS %s\n' "$*"
}
fail() {
  failed=$((failed + 1))
  printf 'FAIL %s\n' "$*"
}
check() {
  local what="$1"
  shift
  # `ok` says whether the last check passed.
  if "$@" >"$work/last.out" 2>&1; then
    ok=1
    pass "$what"
  else
    ok=0
    fail "$what"
    tail -3 "$work/last.out" | sed 's/^/     /'
  fi
}
section() { printf '\n== %s\n' "$*"; }

cat >"$work/p11.py" <<'EOF'
"""PKCS#11 calls pkcs11-tool does not make: ML-DSA keys and signatures, and
destroying the keys a run made."""
import ctypes as C, sys, time

UL = C.c_ulong
CKA_CLASS, CKA_TOKEN, CKA_LABEL, CKA_VALUE, CKA_ID = 0, 1, 3, 0x11, 0x102
CKA_SIGN, CKA_VERIFY, CKA_PARAMETER_SET = 0x108, 0x10A, 0x61D
CKO_PRIVATE_KEY = 3
CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA = 0x1C, 0x1D
OIDS = {1: 17, 2: 18, 3: 19}


class Attr(C.Structure):
    _fields_ = [("t", UL), ("p", C.c_void_p), ("n", UL)]


class Mech(C.Structure):
    _fields_ = [("m", UL), ("p", C.c_void_p), ("n", UL)]


class Ctx(C.Structure):
    _fields_ = [("hedge", UL), ("p", C.c_void_p), ("n", UL)]


def ok(rv, what):
    if rv != 0:
        sys.exit(f"{what}: CKR 0x{rv:x}")


def attrs(pairs):
    keep = [C.create_string_buffer(v, len(v)) for _, v in pairs]
    arr = (Attr * len(pairs))(
        *[Attr(t, C.cast(b, C.c_void_p), len(v)) for (t, v), b in zip(pairs, keep)]
    )
    return arr, keep


def session(lib, pin):
    ok(lib.C_Initialize(None), "C_Initialize")
    s = UL()
    ok(lib.C_OpenSession(UL(0), UL(6), None, None, C.byref(s)), "C_OpenSession")
    ok(lib.C_Login(s, UL(1), pin, UL(len(pin))), "C_Login")
    return s


def der(tag, body):
    n = len(body)
    if n < 128:
        head = bytes([n])
    elif n < 256:
        head = bytes([0x81, n])
    else:
        head = bytes([0x82, n >> 8, n & 255])
    return bytes([tag]) + head + body


def find(lib, s, template):
    arr, keep = attrs(template)
    ok(lib.C_FindObjectsInit(s, arr, UL(len(template))), "C_FindObjectsInit")
    found = []
    while True:
        h, n = UL(), UL()
        ok(lib.C_FindObjects(s, C.byref(h), UL(1), C.byref(n)), "C_FindObjects")
        if n.value == 0:
            break
        found.append(h.value)
    lib.C_FindObjectsFinal(s)
    return found


def label_of(lib, s, h):
    a = Attr(CKA_LABEL, None, 0)
    if lib.C_GetAttributeValue(s, UL(h), C.byref(a), UL(1)) != 0:
        return b""
    buf = C.create_string_buffer(a.n)
    a.p = C.cast(buf, C.c_void_p)
    lib.C_GetAttributeValue(s, UL(h), C.byref(a), UL(1))
    return buf.raw[: a.n]


def keygen(lib, s, label, pset, key_id, pub_out):
    one = b"\x01"
    pub_t, k1 = attrs([(CKA_TOKEN, one), (CKA_PARAMETER_SET, pset.to_bytes(C.sizeof(UL), sys.byteorder)),
                       (CKA_VERIFY, one), (CKA_LABEL, label), (CKA_ID, key_id)])
    prv_t, k2 = attrs([(CKA_TOKEN, one), (CKA_SIGN, one), (CKA_LABEL, label), (CKA_ID, key_id)])
    pub, prv = UL(), UL()
    t0 = time.time()
    ok(lib.C_GenerateKeyPair(s, C.byref(Mech(CKM_ML_DSA_KEY_PAIR_GEN, None, 0)), pub_t, UL(5),
                             prv_t, UL(4), C.byref(pub), C.byref(prv)), "C_GenerateKeyPair")
    took = time.time() - t0
    a = Attr(CKA_VALUE, None, 0)
    ok(lib.C_GetAttributeValue(s, pub, C.byref(a), UL(1)), "C_GetAttributeValue")
    buf = C.create_string_buffer(a.n)
    a.p = C.cast(buf, C.c_void_p)
    ok(lib.C_GetAttributeValue(s, pub, C.byref(a), UL(1)), "C_GetAttributeValue")
    oid = bytes([0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, OIDS[pset]])
    spki = der(0x30, der(0x30, der(6, oid)) + der(3, b"\0" + buf.raw[: a.n]))
    open(pub_out, "wb").write(spki)
    return took


def sign(lib, s, label, message, ctx, part):
    keys = find(lib, s, [(CKA_CLASS, CKO_PRIVATE_KEY.to_bytes(C.sizeof(UL), sys.byteorder)), (CKA_LABEL, label)])
    if len(keys) != 1:
        sys.exit(f"{len(keys)} private keys labelled {label!r}")
    keep = []
    if ctx:
        cb = C.create_string_buffer(ctx, len(ctx))
        p = Ctx(0, C.cast(cb, C.c_void_p), len(ctx))
        keep += [cb, p]
        mech = Mech(CKM_ML_DSA, C.cast(C.byref(p), C.c_void_p), C.sizeof(p))
    else:
        mech = Mech(CKM_ML_DSA, None, 0)
    t0 = time.time()
    ok(lib.C_SignInit(s, C.byref(mech), UL(keys[0])), "C_SignInit")
    n = UL(0)
    if part:
        for i in range(0, len(message), part):
            chunk = message[i : i + part]
            ok(lib.C_SignUpdate(s, chunk, UL(len(chunk))), "C_SignUpdate")
        ok(lib.C_SignFinal(s, None, C.byref(n)), "C_SignFinal")
        sig = C.create_string_buffer(n.value)
        ok(lib.C_SignFinal(s, sig, C.byref(n)), "C_SignFinal")
    else:
        ok(lib.C_Sign(s, message, UL(len(message)), None, C.byref(n)), "C_Sign")
        sig = C.create_string_buffer(n.value)
        ok(lib.C_Sign(s, message, UL(len(message)), sig, C.byref(n)), "C_Sign")
    return sig.raw[: n.value], time.time() - t0


def main():
    cmd, module, pin = sys.argv[1], sys.argv[2], sys.stdin.buffer.read()
    args = sys.argv[3:]
    lib = C.CDLL(module)
    s = session(lib, pin)
    if cmd == "keygen":
        label, pset, key_id, out = args[0].encode(), int(args[1]), bytes.fromhex(args[2]), args[3]
        print(f"key generation {keygen(lib, s, label, pset, key_id, out):.2f} s")
    elif cmd == "sign":
        label, msg, out, ctx = args[0].encode(), args[1], args[2], args[3].encode()
        part = int(args[4]) if len(args) > 4 else 0
        sig, took = sign(lib, s, label, open(msg, "rb").read(), ctx, part)
        open(out, "wb").write(sig)
        print(f"signature {len(sig)} bytes in {took:.2f} s")
    elif cmd == "cleanup":
        prefix, gone = args[0].encode(), 0
        for h in find(lib, s, []):
            if label_of(lib, s, h).startswith(prefix):
                if lib.C_DestroyObject(s, UL(h)) == 0:
                    gone += 1
        print(f"destroyed {gone} keys")
    lib.C_Finalize(None)


main()
EOF

p11() { printf %s "$pin" | python3 -I "$work/p11.py" "$1" "$module" "${@:2}"; }

cleanup() {
  local rc=$?
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ -n "${pin:-}" ] && [ -n "$device" ]; then
    p11 cleanup "$prefix" 2>&1 | sed 's/^/cleanup: /' || true
  fi
  rm -f "$work/pin"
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
  unset BAOHSM_PIN
  where="the board at $device"
else
  unset BAOHSM_DEVICE
  export BAOHSM_SOCKET="$work/emu.sock"
  baohsm-emu "$BAOHSM_SOCKET" 2>"$work/emu.log" &
  pids+=($!)
  for _ in $(seq 50); do
    [ -S "$BAOHSM_SOCKET" ] && break
    sleep 0.1
  done
  pin="user-$run"
  so_pin="officer-$run"
  pkcs11-tool --module "$module" --init-token --label interop --so-pin "$so_pin" >/dev/null 2>&1
  pkcs11-tool --module "$module" --login --login-type so --so-pin "$so_pin" --init-pin --pin "$pin" >/dev/null 2>&1
  where="the emulator"
fi
with_pin() { INTEROP_PIN="$pin" pkcs11-tool --module "$module" --login --pin env:INTEROP_PIN "$@"; }
P=(with_pin)
if wanted step-ca; then printf %s "$pin" >"$work/pin"; fi
token_label="$(pkcs11-tool --module "$module" -L 2>/dev/null | sed -n 's/^ *token label *: *//p' | head -1)"
echo "testing $module against $where, token \"$token_label\", run $run"
openssl version
[ -n "$token_label" ] || {
  echo "the token does not answer" >&2
  exit 1
}

# The id of a key: the run's three bytes and one more.
kid() { printf '%s%s' "$run" "$1"; }

if wanted openssl; then
  section "OpenSSL and OpenSC"
  # Invert one byte of a file in place. Writing a fixed value could leave the
  # byte as it was, 1 time in 256, and the altered input would not be altered.
  flip_byte() {
    local b
    b=$(od -An -tu1 -j "$2" -N1 "$1" | tr -d ' ')
    # shellcheck disable=SC2059 # the format is the byte, as an octal escape
    printf "\\$(printf '%03o' $((b ^ 0xff)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
  }
  random_32() { [ "$("${P[@]}" --generate-random 32 | wc -c | tr -d ' ')" = 32 ]; }
  wrong_pin() { ! pkcs11-tool --module "$module" --login --pin wrong-pin-0 -O; }
  check "random, 32 bytes" random_32
  check "wrong PIN refused" wrong_pin

  head -c 1000 /dev/urandom >"$work/plain.bin"
  gcm=(--mechanism AES-GCM --id "$(kid a1)" --iv 000102030405060708090a0b --aad 6261686f736d --tag-bits-len 128)
  gcm_round_trip() {
    "${P[@]}" --decrypt "${gcm[@]}" -i "$work/cipher.bin" -o "$work/back.bin" && cmp "$work/plain.bin" "$work/back.bin"
  }
  gcm_altered() { ! "${P[@]}" --decrypt "${gcm[@]}" -i "$work/bad.bin" -o "$work/bad.out"; }
  check "AES-256 key generation" "${P[@]}" --keygen --key-type AES:32 --label "$prefix-aes" --id "$(kid a1)"
  check "AES-GCM encrypt" "${P[@]}" --encrypt "${gcm[@]}" -i "$work/plain.bin" -o "$work/cipher.bin"
  check "AES-GCM decrypt round trip" gcm_round_trip
  cp "$work/cipher.bin" "$work/bad.bin"
  flip_byte "$work/bad.bin" 10
  check "AES-GCM refuses altered ciphertext" gcm_altered

  head -c 3000 /dev/urandom >"$work/msg.bin"
  # curve, hash bits, key id
  ecdsa_sign() {
    "${P[@]}" --sign --mechanism "ECDSA-SHA$2" --id "$(kid "$3")" --signature-format openssl \
      -i "$work/msg.bin" -o "$work/$1.sig" &&
      openssl dgst "-sha$2" -verify "$work/$1.pem" -signature "$work/$1.sig" "$work/msg.bin"
  }
  ecdsa_other() { ! openssl dgst "-sha$2" -verify "$work/$1.pem" -signature "$work/$1.sig" "$work/plain.bin"; }
  ecdsa_digest() {
    openssl dgst "-sha$2" -binary "$work/msg.bin" >"$work/$1.digest" &&
      "${P[@]}" --sign --mechanism ECDSA --id "$(kid "$3")" --signature-format openssl \
        -i "$work/$1.digest" -o "$work/$1.raw" &&
      openssl pkeyutl -verify -pubin -inkey "$work/$1.pem" -in "$work/$1.digest" -sigfile "$work/$1.raw"
  }
  for curve in secp384r1:384:e3 secp521r1:512:e5; do
    IFS=: read -r name bits n <<<"$curve"
    check "EC $name key generation" "${P[@]}" --keypairgen --key-type "EC:$name" --usage-sign --label "$prefix-$name" --id "$(kid "$n")"
    "${P[@]}" --read-object --type pubkey --id "$(kid "$n")" -o "$work/$name.der" >/dev/null 2>&1 || true
    openssl pkey -pubin -inform DER -in "$work/$name.der" -out "$work/$name.pem" 2>/dev/null || true
    check "ECDSA-SHA$bits on $name, OpenSSL verifies" ecdsa_sign "$name" "$bits" "$n"
    check "ECDSA-SHA$bits on $name, OpenSSL refuses another message" ecdsa_other "$name" "$bits"
    check "ECDSA over a SHA-$bits digest on $name, OpenSSL verifies" ecdsa_digest "$name" "$bits" "$n"
  done

  # RSA: PKCS#1 v1.5 and PSS signatures, and OAEP decryption of what OpenSSL
  # encrypted to the public key. Making a 3072-bit key takes about a minute on
  # the board.
  rsa_pss() {
    "${P[@]}" --sign --mechanism SHA256-RSA-PKCS-PSS --id "$(kid c3)" -i "$work/msg.bin" -o "$work/rsa.pss" &&
      openssl dgst -sha256 -verify "$work/rsa.pem" -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \
        -signature "$work/rsa.pss" "$work/msg.bin"
  }
  rsa_pkcs1() {
    "${P[@]}" --sign --mechanism SHA384-RSA-PKCS --id "$(kid c3)" -i "$work/msg.bin" -o "$work/rsa.sig" &&
      openssl dgst -sha384 -verify "$work/rsa.pem" -signature "$work/rsa.sig" "$work/msg.bin"
  }
  rsa_oaep() {
    head -c 32 /dev/urandom >"$work/dek.bin" &&
      openssl pkeyutl -encrypt -pubin -inkey "$work/rsa.pem" -pkeyopt rsa_padding_mode:oaep \
        -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 -in "$work/dek.bin" -out "$work/dek.enc" &&
      "${P[@]}" --decrypt --mechanism RSA-PKCS-OAEP --hash-algorithm SHA256 --mgf MGF1-SHA256 --id "$(kid c3)" \
        -i "$work/dek.enc" -o "$work/dek.out" &&
      cmp "$work/dek.bin" "$work/dek.out"
  }
  rsa_oaep_altered() {
    cp "$work/dek.enc" "$work/dek.bad" &&
      flip_byte "$work/dek.bad" 40 &&
      ! "${P[@]}" --decrypt --mechanism RSA-PKCS-OAEP --hash-algorithm SHA256 --mgf MGF1-SHA256 --id "$(kid c3)" \
        -i "$work/dek.bad" -o "$work/dek.bad.out"
  }
  check "RSA-3072 key generation" "${P[@]}" --keypairgen --key-type rsa:3072 --usage-sign --usage-decrypt \
    --label "$prefix-rsa" --id "$(kid c3)"
  "${P[@]}" --read-object --type pubkey --id "$(kid c3)" -o "$work/rsa.der" >/dev/null 2>&1 || true
  openssl pkey -pubin -inform DER -in "$work/rsa.der" -out "$work/rsa.pem" 2>/dev/null || true
  check "RSA PKCS#1 v1.5 with SHA-384, OpenSSL verifies" rsa_pkcs1
  check "RSA-PSS with SHA-256, OpenSSL verifies" rsa_pss
  check "RSA-OAEP with SHA-256, decrypts what OpenSSL encrypted" rsa_oaep
  check "RSA-OAEP refuses altered ciphertext" rsa_oaep_altered

  ed25519_sign() {
    "${P[@]}" --sign --mechanism EDDSA --id "$(kid ed)" -i "$work/msg.bin" -o "$work/ed.sig" &&
      openssl pkeyutl -verify -pubin -inkey "$work/ed.pem" -rawin -in "$work/msg.bin" -sigfile "$work/ed.sig"
  }
  ed25519_other() {
    ! openssl pkeyutl -verify -pubin -inkey "$work/ed.pem" -rawin -in "$work/plain.bin" -sigfile "$work/ed.sig"
  }
  check "Ed25519 key generation" "${P[@]}" --keypairgen --key-type EC:edwards25519 --usage-sign \
    --label "$prefix-ed25519" --id "$(kid ed)"
  "${P[@]}" --read-object --type pubkey --id "$(kid ed)" -o "$work/ed.der" >/dev/null 2>&1 || true
  openssl pkey -pubin -inform DER -in "$work/ed.der" -out "$work/ed.pem" 2>/dev/null || true
  check "Ed25519, OpenSSL verifies" ed25519_sign
  check "Ed25519, OpenSSL refuses another message" ed25519_other

  # name, context
  mldsa_verify() {
    local opt=()
    [ -z "$2" ] || opt=(-pkeyopt "context-string:$2")
    openssl pkeyutl -verify -pubin -keyform DER -inkey "$work/mldsa$1.der" -rawin -in "$work/msg.bin" \
      -sigfile "$work/mldsa$1.$3" "${opt[@]}"
  }
  mldsa_sign() { p11 sign "$prefix-mldsa$1" "$work/msg.bin" "$work/mldsa$1.$3" "$2" && mldsa_verify "$1" "$2" "$3"; }
  mldsa_other() { ! mldsa_verify "$1" other ctx; }
  mldsa_big() {
    head -c 4194304 /dev/urandom >"$work/big.bin" &&
      p11 sign "$prefix-mldsa87" "$work/big.bin" "$work/big.sig" interop 65536 &&
      openssl pkeyutl -verify -pubin -keyform DER -inkey "$work/mldsa87.der" -rawin -in "$work/big.bin" \
        -sigfile "$work/big.sig" -pkeyopt context-string:interop
  }
  for set in 1:44 2:65 3:87; do
    IFS=: read -r pset name <<<"$set"
    check "ML-DSA-$name key generation" p11 keygen "$prefix-mldsa$name" "$pset" "$(kid "f$pset")" "$work/mldsa$name.der"
    check "ML-DSA-$name, OpenSSL verifies" mldsa_sign "$name" "" plain
    check "ML-DSA-$name with a context, OpenSSL verifies" mldsa_sign "$name" interop ctx
    check "ML-DSA-$name, OpenSSL refuses another context" mldsa_other "$name"
  done
  check "ML-DSA-87 over 4 MiB in 64 KiB parts, OpenSSL verifies" mldsa_big
fi

if wanted openbao; then
  section "OpenBao $(bao version | cut -d' ' -f2)"
  b="$work/bao"
  mkdir -p "$b/data" "$b/plugins" "$b/out"
  cp "$BAOHSM_KMS_PLUGIN" "$b/plugins/openbao-plugin-kms-pkcs11"
  chmod 755 "$b/plugins/openbao-plugin-kms-pkcs11"
  sum="$(sha256sum "$b/plugins/openbao-plugin-kms-pkcs11" | cut -d' ' -f1)"
  if [ -n "$device" ]; then link="BAOHSM_DEVICE=$device"; else link="BAOHSM_SOCKET=$BAOHSM_SOCKET"; fi
  export BAO_ADDR="http://127.0.0.1:${BAOHSM_INTEROP_BAO_PORT:-18299}"
  check "AES-256 seal key generation" "${P[@]}" --keygen --key-type AES:32 --label "$prefix-seal" --id "$(kid b0)"
  for set in root:3:b1 int:2:b2 transit:1:b3; do
    IFS=: read -r use pset n <<<"$set"
    check "ML-DSA key for $use" p11 keygen "$prefix-$use" "$pset" "$(kid "$n")" "$b/$use.der"
  done
  check "RSA-3072 key for transit" "${P[@]}" --keypairgen --key-type rsa:3072 --usage-sign --usage-decrypt \
    --label "$prefix-rsa-transit" --id "$(kid b4)"
  bao_config() {
    cat <<EOF
storage "raft" {
  path    = "$b/data"
  node_id = "interop"
}
cluster_addr = "http://127.0.0.1:$((${BAO_ADDR##*:} + 1))"
listener "tcp" {
  address     = "${BAO_ADDR#http://}"
  tls_disable = true
}
plugin_directory = "$b/plugins"
plugin "kms" "pkcs11" {
  command   = "openbao-plugin-kms-pkcs11"
  sha256sum = "$sum"
  args      = ["-alias=baohsm=$module"]
  env       = ["$link"]
}
seal "pkcs11" {
  lib         = "$module"
  token_label = $(printf %s "$token_label" | jq -Rs .)
  pin         = $(printf %s "$pin" | jq -Rs .)
  key_label   = "$prefix-seal"
  mechanism   = "CKM_AES_GCM"
}
api_addr = "$BAO_ADDR"
EOF
  }
  start_bao() {
    bao server -config=/dev/fd/3 3< <(bao_config) >>"$b/server.log" 2>&1 &
    bao_pid=$!
    pids+=("$bao_pid")
    local rc
    for _ in $(seq 120); do
      rc=0
      bao status >/dev/null 2>&1 || rc=$?
      [ "$rc" != 1 ] && return 0
      sleep 0.5
    done
    return 1
  }
  stop_bao() {
    kill "$bao_pid" 2>/dev/null || true
    wait "$bao_pid" 2>/dev/null || true
  }
  unsealed() {
    for _ in $(seq 60); do
      bao status -format=json 2>/dev/null | jq -e '.sealed == false' >/dev/null && return 0
      sleep 0.5
    done
    return 1
  }
  bao_init() {
    bao operator init -format=json >"$b/init.json" && jq -e '.recovery_keys_b64 | length > 0' "$b/init.json"
  }
  bao_restart() { stop_bao && start_bao && unsealed; }
  secret_back() { [ "$(bao kv get -field=value kv/interop)" = "$run" ]; }

  check "server starts with the PKCS#11 seal" start_bao
  if [ "$ok" = 0 ]; then
    tail -2 "$b/server.log" | sed 's/^/     /'
    echo "     skipping the rest of OpenBao"
    only="${only//openbao/}"
  fi
fi

if wanted openbao; then
  check "initialise with recovery keys" bao_init
  check "unsealed by the token" unsealed
  BAO_TOKEN="$(jq -r .root_token "$b/init.json" 2>/dev/null || true)"
  export BAO_TOKEN
  bao secrets enable -path=kv kv >/dev/null 2>&1 || true
  check "store a secret" bao kv put kv/interop value="$run"
  for restart in 1 2; do
    check "restart $restart: unsealed by the token" bao_restart
    check "restart $restart: secret reads back" secret_back
  done

  cd "$b/out" || exit 1
  pki_root() {
    bao write -format=json pki/root/generate/kms external_key_ref=baohsm:root \
      common_name="baohsm interop root" ttl=87600h | jq -r .data.certificate >root.pem &&
      openssl verify -CAfile root.pem root.pem
  }
  pki_int() {
    bao write -format=json pki_int/intermediate/generate/kms external_key_ref=baohsm:int \
      common_name="baohsm interop intermediate" | jq -r .data.csr >int.csr &&
      bao write -format=json pki/root/sign-intermediate csr=@int.csr ttl=43800h |
      jq -r .data.certificate >int.pem &&
      bao write pki_int/intermediate/set-signed certificate=@int.pem &&
      openssl verify -CAfile root.pem int.pem
  }
  pki_leaf() {
    bao write -format=json pki_int/issue/leaf common_name="$1" ttl=1h | jq -r .data.certificate >"$1.pem" &&
      openssl verify -CAfile root.pem -untrusted int.pem "$1.pem"
  }
  no_grant() {
    bao secrets enable -path=pki_other pki && ! bao write pki_other/root/generate/kms external_key_ref=baohsm:root common_name=x
  }
  transit() {
    head -c "$1" /dev/urandom >in.bin && base64 <in.bin | tr -d '\n' >in.b64 &&
      bao write -field=signature transit/sign/pq input=@in.b64 >sig &&
      [ "$(bao write -field=valid transit/verify/pq input=@in.b64 signature=@sig)" = true ]
  }
  transit_openssl() {
    sed 's/^[a-z]*:v[0-9]*://' sig | base64 -d >sig.bin &&
      openssl pkeyutl -verify -pubin -keyform DER -inkey ../transit.der -rawin -in in.bin -sigfile sig.bin
  }
  check "external key configuration" bao write sys/external-keys/configs/baohsm plugin=pkcs11 lib=baohsm \
    token_label="$token_label" pin=- < <(printf %s "$pin")
  for use in root int transit rsa-transit; do
    bao write "sys/external-keys/configs/baohsm/keys/$use" label="$prefix-$use" >/dev/null 2>&1 || true
  done
  bao secrets enable pki >/dev/null 2>&1 || true
  bao secrets tune -max-lease-ttl=87600h pki >/dev/null 2>&1 || true
  bao write -f sys/external-keys/configs/baohsm/keys/root/grants/pki >/dev/null 2>&1 || true
  check "PKI root on ML-DSA-87, OpenSSL verifies" pki_root
  bao secrets enable -path=pki_int pki >/dev/null 2>&1 || true
  bao write -f sys/external-keys/configs/baohsm/keys/int/grants/pki_int >/dev/null 2>&1 || true
  check "PKI intermediate on ML-DSA-65, OpenSSL verifies" pki_int
  bao write pki_int/roles/leaf allow_any_name=true key_type=ec key_bits=384 max_ttl=720h >/dev/null 2>&1 || true
  for i in 1 2 3 4 5; do check "leaf certificate $i, OpenSSL verifies the chain" pki_leaf "svc$i.interop.test"; done
  check "a mount without a grant is refused the key" no_grant
  bao write -f sys/external-keys/configs/baohsm/keys/transit/grants/transit >/dev/null 2>&1 || true
  bao secrets enable transit >/dev/null 2>&1 || true
  check "transit key on ML-DSA-44" bao write transit/keys/pq type=external-key external_key_ref=baohsm:transit
  check "transit sign and verify, 200 kB" transit 200000
  check "transit sign and verify, 3 kB" transit 3000
  check "transit signature, OpenSSL verifies" transit_openssl
  rsa_transit_sign() {
    bao write -field=signature transit/sign/rsa hash_algorithm=sha2-256 signature_algorithm=pss input=@in.b64 >rsa.sig &&
      [ "$(bao write -field=valid transit/verify/rsa hash_algorithm=sha2-256 signature_algorithm=pss \
        input=@in.b64 signature=@rsa.sig)" = true ]
  }
  rsa_transit_crypt() {
    bao write -field=ciphertext transit/encrypt/rsa plaintext="$(head -c 32 /dev/urandom | base64 | tee dek.b64)" >dek.ct &&
      [ "$(bao write -field=plaintext transit/decrypt/rsa ciphertext=@dek.ct)" = "$(cat dek.b64)" ]
  }
  bao write -f sys/external-keys/configs/baohsm/keys/rsa-transit/grants/transit >/dev/null 2>&1 || true
  check "transit key on RSA-3072" bao write transit/keys/rsa type=external-key external_key_ref=baohsm:rsa-transit
  check "transit RSA-PSS sign and verify" rsa_transit_sign
  check "transit RSA-OAEP encrypt and decrypt" rsa_transit_crypt
  cd "$work" || exit 1
  stop_bao
fi

if wanted step-ca; then
  section "Smallstep $(step version 2>&1 | head -1 | cut -d' ' -f2), $(step-ca version 2>&1 | head -1)"
  s="$work/step"
  mkdir -p "$s/certs"
  export STEPPATH="$s/steppath"
  kms="pkcs11:module-path=$module;token=$token_label?pin-source=$work/pin"
  root_key="pkcs11:id=${run}s1;object=$prefix-step-root"
  int_key="pkcs11:id=${run}s2;object=$prefix-step-int"
  addr="127.0.0.1:${BAOHSM_INTEROP_CA_PORT:-19443}"
  ca=(--ca-url "https://$addr" --root "$s/root.crt")
  step_root() {
    step certificate create --profile root-ca --kms "$kms" --key "$root_key" "baohsm interop root" "$s/root.crt" &&
      openssl verify -CAfile "$s/root.crt" "$s/root.crt"
  }
  step_int() {
    step certificate create --profile intermediate-ca --kms "$kms" --ca "$s/root.crt" --ca-kms "$kms" \
      --ca-key "$root_key" --key "$int_key" "baohsm interop intermediate" "$s/int.crt" &&
      openssl verify -CAfile "$s/root.crt" "$s/int.crt"
  }
  start_ca() {
    step-ca "$s/ca.json" >>"$s/ca.log" 2>&1 &
    ca_pid=$!
    pids+=("$ca_pid")
    for _ in $(seq 60); do
      step ca health "${ca[@]}" >/dev/null 2>&1 && return 0
      sleep 0.5
    done
    return 1
  }
  stop_ca() {
    kill "$ca_pid" 2>/dev/null || true
    wait "$ca_pid" 2>/dev/null || true
  }
  issue() {
    step ca certificate "$1" "$s/certs/$1.crt" "$s/certs/$1.key" "${ca[@]}" --provisioner interop \
      --provisioner-password-file "$s/pw" --force &&
      openssl verify -CAfile "$s/root.crt" -untrusted "$s/int.crt" "$s/certs/$1.crt"
  }
  renew() {
    step ca renew "$s/certs/$1.crt" "$s/certs/$1.key" "${ca[@]}" --force &&
      openssl verify -CAfile "$s/root.crt" -untrusted "$s/int.crt" "$s/certs/$1.crt"
  }
  ca_restart() { stop_ca && start_ca && issue after-restart.interop.test; }

  check "step-kms-plugin creates a P-384 root key" step-kms-plugin create --kms "$kms" --kty EC --crv P384 "$root_key"
  check "step-kms-plugin creates an RSA-3072 intermediate key" step-kms-plugin create --kms "$kms" --kty RSA --size 3072 "$int_key"
  check "root certificate, OpenSSL verifies" step_root
  check "intermediate certificate, OpenSSL verifies" step_int
  head -c 18 /dev/urandom | base64 >"$s/pw"
  step crypto jwk create "$s/prov.pub.json" "$s/prov.priv.json" --password-file "$s/pw" --force >/dev/null 2>&1
  (
    umask 077
    jq -n --arg root "$s/root.crt" --arg crt "$s/int.crt" --arg key "$int_key" --arg uri "$kms" \
      --arg db "$s/db" --arg addr "$addr" --arg enc "$(step crypto jose format <"$s/prov.priv.json")" \
      --slurpfile pub "$s/prov.pub.json" \
      '{root: $root, crt: $crt, key: $key, kms: {type: "pkcs11", uri: $uri}, address: $addr,
        dnsNames: ["localhost", "127.0.0.1"], db: {type: "badgerv2", dataSource: $db},
        authority: {provisioners: [{type: "JWK", name: "interop", key: $pub[0], encryptedKey: $enc}]}}' \
      >"$s/ca.json"
  )
  check "step-ca starts on the token's key" start_ca
  for i in 1 2 3 4 5; do check "leaf certificate $i, OpenSSL verifies the chain" issue "svc$i.interop.test"; done
  check "renew, OpenSSL verifies" renew svc1.interop.test
  check "step-ca restarts and issues" ca_restart
  stop_ca
fi

section "$passed passed, $failed failed"
[ "$failed" = 0 ]
