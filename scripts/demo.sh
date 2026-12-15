#!/usr/bin/env bash
# A paced terminal demo of baohsm on a Dabao board, for recording: the board
# with OpenSSL, step-ca and OpenBao, each used directly.
#
#   BAOHSM_DEVICE=/dev/cu.usbmodemXXXX3 nix run .#demo
#
# It starts by flashing the board: build the images, press RESET when asked,
# and the script copies the loader and the kernel to the BAOCHIP drive and
# boots them. DEMO_FLASH=0 skips that, for a board already running them.
#
# Run it from the top of the checkout. Each step prints its command, waits for
# Enter (or DEMO_PAUSE seconds when that is set), then runs it. The commands are
# the ones a person would type; the setup a person would do in another window
# (servers' logs, waiting for them to start) happens off screen. The token's
# user PIN must be the demo PIN 123456, which is shown on screen: use a board
# that holds nothing. Every key the demo makes is destroyed when it ends.
# scripts/record-demo.sh records it and renders a video.
set -uo pipefail
shopt -s expand_aliases

: "${BAOHSM_DEVICE:?set BAOHSM_DEVICE to the board, e.g. /dev/cu.usbmodemXXXX3}"
: "${BAOHSM_KMS_PLUGIN:?run this through nix run .#demo, which supplies the tools}"
device=$BAOHSM_DEVICE
# The board's console is the port before the application's: ...1 for ...3.
console=${device%3}1
drive=/Volumes/BAOCHIP
repo=$PWD
unset BAOHSM_DEVICE BAOHSM_PIN
MOD=
prefix="demo-$(openssl rand -hex 6)" || exit 1
work=$(mktemp -d)
bao_port=18399 ca_port=19543

cleanup() {
  jobs -p | xargs -r kill 2>/dev/null
  wait 2>/dev/null
  if [[ -n $MOD ]]; then
    for label in "$prefix"-{p384,mldsa,root,int}; do
      pkcs11-tool --module "$MOD" --login --pin 123456 --delete-object --type privkey --label "$label" >/dev/null 2>&1
    done
    pkcs11-tool --module "$MOD" --login --pin 123456 --delete-object --type secrkey --label "$prefix-seal" >/dev/null 2>&1
  fi
  rm -rf "$work"
}
trap cleanup EXIT

bold=$'\e[1m' dim=$'\e[2m' green=$'\e[32m' cyan=$'\e[36m' reset=$'\e[0m'

say() { printf '\n%s# %s%s\n' "$dim" "$*" "$reset"; }
more() { printf '%s# %s%s\n' "$dim" "$*" "$reset"; }
# Which part of the chip does the work in the step that follows.
hw() { printf '%s# chip: %s%s\n' "$cyan" "$*" "$reset"; }
title() { printf '\n%s== %s%s\n' "$bold" "$*" "$reset"; }

type_out() {
  local text=$1 i
  printf '%s$ %s' "$green" "$reset"
  for ((i = 0; i < ${#text}; i++)); do
    printf '%s' "${text:i:1}"
    sleep 0.03
  done
  printf '\n'
}

pause() {
  if [[ -n ${DEMO_PAUSE:-} ]]; then sleep "$DEMO_PAUSE"; else read -rs _; fi
}

run() {
  local command=${1//demo-/$prefix-}
  type_out "$command"
  pause
  eval "$command"
}

# Wait, off screen, until a command succeeds.
until_ok() {
  local _
  for _ in $(seq 120); do
    "$@" >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  return 1
}

# Wait, off screen, for a path to go away and then to come back: the drive
# remounting after a copy.
remount() {
  local _
  for _ in $(seq 20); do
    [[ -e $1 ]] || break
    sleep 0.5
  done
  until_ok test -d "$1"
}

# Stop the server started last, off screen.
stop_last() {
  kill %% 2>/dev/null
  wait 2>/dev/null
}

clear
printf '%sbaohsm%s: an open hardware security module on the Baochip-1x\n' "$bold" "$reset"
printf '%sA Dabao board on USB holds the keys; OpenSSL, step-ca and OpenBao use them through PKCS#11.%s\n' "$dim" "$reset"
serial=${device##*usbmodem}
cat <<CARD

  ${bold}Board${reset}    Dabao, serial ${serial%3}
  ${bold}Chip${reset}     Baochip-1x, A0 silicon, in OEM mode on a test-key boot chain
  ${bold}CPU${reset}      VexRiscv RV32IMAC at 350 MHz with an MMU; baohsm runs as a Xous process
  ${bold}Memory${reset}   4 MiB RRAM and 2 MiB SRAM, on chip
  ${bold}Used${reset}     ${cyan}PKE engine${reset}       RSA private operations, RSA prime screening, ECDSA multiplications
           ${cyan}AES engine${reset}       counter mode of AES-GCM
           ${cyan}TRNG${reset}             every key and nonce share
           ${cyan}one-way counters${reset} PIN attempts, which restoring storage cannot undo
           ${cyan}collateral keys${reset}  the key that wraps the token in OEM mode
CARD
pause

if [[ ${DEMO_FLASH:-1} != 0 ]]; then
  title "Flashing the board"
  say "Images for a board in OEM mode, signed for its third-party boot chain"
  run 'nix build .#uf2-oem-test'
  run 'ls -lh result/'
  printf '\n%s# Press RESET on the board: it comes up as a USB drive%s\n' "$bold" "$reset"
  # Pressing RESET is the cue; wait for the drive however long it takes.
  until test -d "$drive"; do sleep 0.5; done
  run "ls $drive"
  run "cp result/loader.uf2 $drive/"
  remount "$drive"
  run "cp result/xous.uf2 $drive/"
  until_ok test -e "$console"
  say "The bootloader's console: tell it to boot the new images"
  run 'ls /dev/cu.usbmodem*'
  run "printf 'boot\\r' > $console"
  until_ok test -e "$device"
fi

title "The board"
run 'ls /dev/cu.usbmodem*'
run "export BAOHSM_DEVICE=$device"
run 'baohsm collateral'
hw "collateral keys: the token is wrapped under keys boot0 erases if an unsigned boot1 is loaded"

title "The token, through the PKCS#11 module"
run 'nix build .#pkcs11'
run 'export MOD=$PWD/result/lib/libbaohsm_pkcs11.dylib'
run 'alias p11="pkcs11-tool --module $MOD"'
run 'p11 -L'
say "Random bytes"
hw "TRNG"
run 'p11 --generate-random 32 | xxd'
say "A wrong PIN is refused"
hw "one-way counters: each attempt is counted before the PIN is checked"
run 'p11 -l --pin 000000 -O'

cd "$work" || exit 1
export STEPPATH=$work/step

title "OpenSSL"
say "A P-384 key made on the board; the private half never leaves it"
hw "TRNG for the private key; the public half is computed in software on the CPU"
run 'p11 -l --pin 123456 --keypairgen --key-type EC:secp384r1 --label demo-p384 --id d1'
say "OpenSSL signs a certificate with it, through pkcs11-provider"
hw "PKE engine: ECDSA's point multiplications, on two random shares of the nonce"
run 'export PKCS11_PROVIDER_MODULE=$MOD'
run 'openssl req -x509 -provider pkcs11 -provider default -key "pkcs11:object=demo-p384?pin-value=123456" -subj "/CN=signed on a Dabao" -out ca.pem'
run 'openssl x509 -in ca.pem -noout -subject -issuer -dates'
run 'openssl verify -CAfile ca.pem ca.pem'

say "A post-quantum key: ML-DSA-65, made and used on the board"
hw "TRNG for the seed; ML-DSA itself runs in software on the CPU, in on-chip SRAM"
run 'p11 -l --pin 123456 --keypairgen --key-type ML-DSA-65 --label demo-mldsa --id d5 | head -8'
run 'openssl req -x509 -provider pkcs11 -provider default -key "pkcs11:object=demo-mldsa?pin-value=123456" -subj "/CN=post-quantum on a Dabao" -out pq.pem'
run 'openssl x509 -in pq.pem -noout -text | grep Algorithm'
run 'openssl verify -CAfile pq.pem pq.pem'

title "step-ca: a certificate authority whose keys live on the board"
run 'export KMS="pkcs11:module-path=$MOD;token=baohsm?pin-value=123456"'
run 'step kms create --kms "$KMS" --kty EC --crv P384 "pkcs11:id=d2;object=demo-root"'
hw "PKE engine: the root key signs its own certificate"
run 'step certificate create --profile root-ca --kms "$KMS" --key "pkcs11:id=d2;object=demo-root" "Dabao Root CA" root.crt'
say "An RSA-3072 intermediate key: a few seconds of prime search on the chip"
hw "TRNG for the candidates, PKE engine for the primality screening"
run 'time step kms create --kms "$KMS" --kty RSA --size 3072 "pkcs11:id=d3;object=demo-int"'
run 'step certificate create --profile intermediate-ca --kms "$KMS" --ca root.crt --ca-kms "$KMS" --ca-key "pkcs11:id=d2;object=demo-root" --key "pkcs11:id=d3;object=demo-int" "Dabao Intermediate CA" int.crt'

# The CA's configuration, as `step ca init` would leave it: the intermediate's
# key on the board, and one JWK provisioner whose password is in a file.
head -c 18 /dev/urandom | base64 >pw
step crypto jwk create prov.pub.json prov.priv.json --password-file pw --force >/dev/null 2>&1
jq -n --arg prefix "$prefix" --arg root "$work/root.crt" --arg crt "$work/int.crt" --arg uri "$KMS" \
  --arg db "$work/db" --arg addr "127.0.0.1:$ca_port" \
  --arg enc "$(step crypto jose format <prov.priv.json)" --slurpfile pub prov.pub.json \
  '{root: $root, crt: $crt, key: ("pkcs11:id=d3;object=" + $prefix + "-int"), kms: {type: "pkcs11", uri: $uri},
    address: $addr, dnsNames: ["localhost", "127.0.0.1"], db: {type: "badgerv2", dataSource: $db},
    authority: {provisioners: [{type: "JWK", name: "demo", key: $pub[0], encryptedKey: $enc}]}}' >ca.json

say "Run step-ca on the board's intermediate key"
hw "PKE engine: every certificate step-ca issues is an RSA-3072 signature on the board"
run 'grep -A3 kms ca.json'
run 'step-ca ca.json &> ca.log &'
until_ok step ca health --ca-url "https://127.0.0.1:$ca_port" --root root.crt
run "step ca bootstrap --ca-url https://127.0.0.1:$ca_port --fingerprint \$(step certificate fingerprint root.crt)"
run 'step ca certificate web.dabao.test web.crt web.key --provisioner-password-file pw'
run 'step certificate inspect web.crt --short'
run 'step certificate verify web.crt --roots root.crt && echo verified'
stop_last

title "OpenBao: a secrets vault the board unseals"
say "An AES-256 key on the board seals OpenBao's root key"
hw "AES engine: AES-GCM's counter mode, each time OpenBao seals or unseals"
run 'p11 -l --pin 123456 --keygen --key-type AES:32 --label demo-seal --id d4'
more "pkcs11-tool asks for the key's value, and the token refuses: CKR_ATTRIBUTE_SENSITIVE"

# OpenBao loads its PKCS#11 seal as a KMS plugin, which it checks by hash.
mkdir -p data plugins
cp "$BAOHSM_KMS_PLUGIN" plugins/openbao-plugin-kms-pkcs11
chmod 755 plugins/openbao-plugin-kms-pkcs11
plugin_sum=$(sha256sum plugins/openbao-plugin-kms-pkcs11 | cut -d' ' -f1)
cat >bao.hcl <<EOF
storage "raft" {
  path = "data"
}
listener "tcp" {
  address     = "127.0.0.1:$bao_port"
  tls_disable = true
}
api_addr         = "http://127.0.0.1:$bao_port"
cluster_addr     = "http://127.0.0.1:$((bao_port + 1))"
plugin_directory = "plugins"

plugin "kms" "pkcs11" {
  command   = "openbao-plugin-kms-pkcs11"
  sha256sum = "${plugin_sum:0:16}..."
  env       = ["BAOHSM_DEVICE=$device"]
}

seal "pkcs11" {
  lib         = "$MOD"
  token_label = "baohsm"
  pin         = "123456"
  key_label   = "$prefix-seal"
  mechanism   = "CKM_AES_GCM"
}
EOF
export BAO_ADDR=http://127.0.0.1:$bao_port
run 'cat bao.hcl'
# The file shown abbreviates the plugin's hash; the one OpenBao reads has it whole.
sed -i "s/${plugin_sum:0:16}\.\.\./$plugin_sum/" bao.hcl
run 'bao server -config=bao.hcl &> bao.log &'
# bao status exits 1 until the server answers, then 2 while it is sealed.
until_ok sh -c 'bao status >/dev/null 2>&1; [ $? != 1 ]'
type_out 'bao operator init -recovery-shares=1 -recovery-threshold=1'
pause
bao operator init -recovery-shares=1 -recovery-threshold=1 | tee init.txt
until_ok sh -c 'bao status -format=json | jq -e ".sealed == false"'
run 'bao status'
run "export BAO_TOKEN=$(awk '/Initial Root Token/ {print $NF}' init.txt)"
run 'bao secrets enable -version=2 kv'
run 'bao kv put kv/demo greeting="hello from a Dabao"'

say "Restart OpenBao: it comes back unsealed, because the board holds its key"
run 'kill %%'
wait 2>/dev/null
run 'bao server -config=bao.hcl &> bao.log &'
until_ok sh -c 'bao status -format=json | jq -e ".sealed == false"'
run 'bao status'
run 'bao kv get kv/demo'
stop_last

cd "$repo" || exit 1

title "Timing, measured on the board"
more "CPU cycles: mean of class A, mean of class B, Welch's t; |t| over 4.5 is a leak."
more "The engine's nonce multiply leaked; signing now splits the nonce into random shares."
run 'grep -e "| PIN check" -e "fixed nonce A" docs/security.md'

printf '\n%sgithub.com/bryandph/baohsm%s\n' "$bold" "$reset"
pause
