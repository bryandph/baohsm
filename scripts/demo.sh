#!/usr/bin/env bash
# A paced terminal demo of baohsm on a Dabao board, for recording: the board
# with OpenSSL, step-ca and OpenBao, each used directly.
#
#   BAOHSM_DEVICE=/dev/cu.usbmodemXXXX3 nix run .#demo
#
# Run it from the top of the checkout. Each step prints its command, waits for
# Enter (or DEMO_PAUSE seconds when that is set), then runs it. The token's
# user PIN must be the demo PIN 123456, which is shown on screen: use a board
# that holds nothing. Every key the demo makes is destroyed when it ends.
# scripts/record-demo.sh records it and renders a video.
set -uo pipefail

: "${BAOHSM_DEVICE:?set BAOHSM_DEVICE to the board, e.g. /dev/cu.usbmodemXXXX3}"
: "${BAOHSM_KMS_PLUGIN:?run this through nix run .#demo, which supplies the tools}"
device=$BAOHSM_DEVICE
repo=$PWD
unset BAOHSM_DEVICE BAOHSM_PIN
MOD=
work=$(mktemp -d)
bao_port=18399 ca_port=19543

cleanup() {
  jobs -p | xargs -r kill 2>/dev/null
  wait 2>/dev/null
  if [[ -n $MOD ]]; then
    for label in demo-p384 demo-root demo-int; do
      pkcs11-tool --module "$MOD" --login --pin 123456 --delete-object --type privkey --label "$label" >/dev/null 2>&1
    done
    pkcs11-tool --module "$MOD" --login --pin 123456 --delete-object --type secrkey --label demo-seal >/dev/null 2>&1
  fi
  rm -rf "$work"
}
trap cleanup EXIT

bold=$'\e[1m' dim=$'\e[2m' green=$'\e[32m' reset=$'\e[0m'

say() { printf '\n%s# %s%s\n' "$dim" "$*" "$reset"; }
more() { printf '%s# %s%s\n' "$dim" "$*" "$reset"; }
title() { printf '\n%s== %s%s\n' "$bold" "$*" "$reset"; }

type_out() {
  local text=$1 i
  printf '%s$ %s' "$green" "$reset"
  for ((i = 0; i < ${#text}; i++)); do
    printf '%s' "${text:i:1}"
    sleep 0.02
  done
  printf '\n'
}

pause() {
  if [[ -n ${DEMO_PAUSE:-} ]]; then sleep "$DEMO_PAUSE"; else read -rs _; fi
}

run() {
  type_out "$1"
  pause
  eval "$1"
}

# Wait, off screen, until a command succeeds.
until_ok() {
  local _
  for _ in $(seq 120); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done
  return 1
}

clear
printf '%sbaohsm%s: an open hardware security module on the Baochip-1x\n' "$bold" "$reset"
printf '%sA Dabao board on USB holds the keys; OpenSSL, step-ca and OpenBao use them through PKCS#11.%s\n' "$dim" "$reset"
pause

title "The board"
run 'ls /dev/cu.usbmodem*'
run "export BAOHSM_DEVICE=$device"
run 'baohsm collateral'
more "OEM mode: the token is wrapped under keys boot0 erases if an unsigned boot1 is loaded"

title "The token, through the PKCS#11 module"
run 'export MOD=$(nix build .#pkcs11 --no-link --print-out-paths)/lib/libbaohsm_pkcs11.dylib'
run 'pkcs11-tool --module "$MOD" --list-token-slots'
say "Random bytes from the chip's TRNG"
run 'pkcs11-tool --module "$MOD" --generate-random 32 | xxd'
say "A wrong PIN is refused, and counted on the chip's one-way counters"
run 'pkcs11-tool --module "$MOD" --login --pin 000000 --list-objects'

cd "$work" || exit 1

title "OpenSSL"
say "A P-384 key made on the board; the private half never leaves it"
run 'pkcs11-tool --module "$MOD" --login --pin 123456 --keypairgen --key-type EC:secp384r1 --label demo-p384 --id d1 | grep -A4 "Private Key"'
say "OpenSSL signs a certificate with it, through pkcs11-provider"
run 'export PKCS11_PROVIDER_MODULE=$MOD'
run 'openssl req -x509 -provider pkcs11 -provider default -sha384 -days 30 -subj "/CN=signed on a Dabao" -key "pkcs11:token=baohsm;object=demo-p384;type=private?pin-value=123456" -out selfsigned.pem'
run 'openssl x509 -in selfsigned.pem -noout -subject -dates -ext basicConstraints && openssl verify -CAfile selfsigned.pem selfsigned.pem'

title "step-ca: a certificate authority whose keys live on the board"
run 'export KMS="pkcs11:module-path=$MOD;token=baohsm?pin-value=123456"'
run 'step-kms-plugin create --kms "$KMS" --kty EC --crv P384 "pkcs11:id=d2;object=demo-root" >/dev/null && echo "root key made"'
run 'step certificate create --profile root-ca --kms "$KMS" --key "pkcs11:id=d2;object=demo-root" "Dabao Root CA" root.crt'
say "An RSA-3072 intermediate key: about five seconds of prime search on the chip"
run 'time step-kms-plugin create --kms "$KMS" --kty RSA --size 3072 "pkcs11:id=d3;object=demo-int" >/dev/null'
run 'step certificate create --profile intermediate-ca --kms "$KMS" --ca root.crt --ca-kms "$KMS" --ca-key "pkcs11:id=d2;object=demo-root" --key "pkcs11:id=d3;object=demo-int" "Dabao Intermediate CA" int.crt'

# The CA's configuration: the intermediate's key on the board, one JWK
# provisioner whose password is in a file.
export STEPPATH=$work/step
head -c 18 /dev/urandom | base64 >pw
step crypto jwk create prov.pub.json prov.priv.json --password-file pw --force >/dev/null 2>&1
jq -n --arg root "$work/root.crt" --arg crt "$work/int.crt" --arg uri "$KMS" \
  --arg db "$work/db" --arg addr "127.0.0.1:$ca_port" \
  --arg enc "$(step crypto jose format <prov.priv.json)" --slurpfile pub prov.pub.json \
  '{root: $root, crt: $crt, key: "pkcs11:id=d3;object=demo-int", kms: {type: "pkcs11", uri: $uri},
    address: $addr, dnsNames: ["localhost", "127.0.0.1"], db: {type: "badgerv2", dataSource: $db},
    authority: {provisioners: [{type: "JWK", name: "demo", key: $pub[0], encryptedKey: $enc}]}}' >ca.json
ca=(--ca-url "https://127.0.0.1:$ca_port" --root root.crt)

say "Start step-ca on the board's intermediate key, and ask it for a certificate"
run 'jq .kms ca.json'
run 'step-ca ca.json >ca.log 2>&1 &'
until_ok step ca health "${ca[@]}"
run 'step ca health "${ca[@]}"'
run 'step ca certificate web.dabao.test web.crt web.key "${ca[@]}" --provisioner demo --provisioner-password-file pw'
run 'step certificate inspect web.crt --short'
run 'openssl verify -CAfile root.crt -untrusted int.crt web.crt'
kill %1 2>/dev/null
wait 2>/dev/null

title "OpenBao: a secrets vault the board unseals"
say "An AES-256 key on the board seals OpenBao's root key"
run 'pkcs11-tool --module "$MOD" --login --pin 123456 --keygen --key-type AES:32 --label demo-seal --id d4 2>/dev/null | head -2'
# OpenBao loads its PKCS#11 seal as a KMS plugin, which it checks by hash.
mkdir -p data plugins
cp "$BAOHSM_KMS_PLUGIN" plugins/openbao-plugin-kms-pkcs11
chmod 755 plugins/openbao-plugin-kms-pkcs11
plugin_sum=$(sha256sum plugins/openbao-plugin-kms-pkcs11 | cut -d' ' -f1)
cat >bao.hcl <<EOF
storage "raft" {
  path    = "$work/data"
  node_id = "demo"
}
listener "tcp" {
  address     = "127.0.0.1:$bao_port"
  tls_disable = true
}
api_addr     = "http://127.0.0.1:$bao_port"
cluster_addr = "http://127.0.0.1:$((bao_port + 1))"

plugin_directory = "$work/plugins"
plugin "kms" "pkcs11" {
  command   = "openbao-plugin-kms-pkcs11"
  sha256sum = "$plugin_sum"
  env       = ["BAOHSM_DEVICE=$device"]
}

seal "pkcs11" {
  lib         = "$MOD"
  token_label = "baohsm"
  pin         = "123456"
  key_label   = "demo-seal"
  mechanism   = "CKM_AES_GCM"
}
EOF
export BAO_ADDR=http://127.0.0.1:$bao_port
run "sed -n '/^seal/,\$p' bao.hcl"
run 'bao server -config=bao.hcl >bao.log 2>&1 &'
# bao status exits 1 until the server answers, then 2 while it is sealed.
until_ok sh -c 'bao status >/dev/null 2>&1; [ $? != 1 ]'
run 'bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json > init.json && echo "initialised: no unseal keys for anyone to type"'
until_ok sh -c 'bao status -format=json | jq -e ".sealed == false"'
run 'bao status | grep -E "Seal Type|Initialized|Sealed"'
run 'export BAO_TOKEN=$(jq -r .root_token init.json)'
run 'bao secrets enable -version=2 kv && bao kv put kv/demo greeting="hello from a Dabao" >/dev/null'
say "Restart OpenBao: it comes back unsealed, because the board holds its key"
run 'kill %1; wait; bao server -config=bao.hcl >>bao.log 2>&1 &'
until_ok sh -c 'bao status -format=json | jq -e ".sealed == false"'
run 'bao status | grep -E "Seal Type|Sealed"'
run 'bao kv get -field=greeting kv/demo; echo'
kill %1 2>/dev/null
wait 2>/dev/null

cd "$repo" || exit 1

title "Timing, measured on the board"
more "CPU cycles: mean of class A, mean of class B, Welch's t; |t| over 4.5 is a leak."
more "The engine's nonce multiply leaked; signing now splits the nonce into random shares."
run "sed -n '179,195p' docs/security.md | grep -E 'PIN check|P-384, engine|fixed nonce' | cut -d'|' -f2,4,5 | column -t -s '|'"

printf '\n%sgithub.com/bryandph/baohsm%s\n' "$bold" "$reset"
pause
