#!/usr/bin/env bash
# A paced terminal demo of baohsm on a Dabao board, for recording.
#
#   nix shell .#tool nixpkgs#opensc nixpkgs#openssl nixpkgs#asciinema -c \
#     asciinema rec -i 2 demo.cast -c scripts/demo.sh
#
# Each step prints its command, waits for Enter (or DEMO_PAUSE seconds when
# that is set), then runs it. BAOHSM_DEVICE names the board's serial port. The
# token's user PIN must be the demo PIN 123456, which is shown on screen: use
# a board that holds nothing. The key the demo makes is destroyed at the end.
# scripts/record-demo.sh records it and renders a video.
set -uo pipefail

: "${BAOHSM_DEVICE:?set BAOHSM_DEVICE to the board, e.g. /dev/cu.usbmodemXXXX3}"
device=$BAOHSM_DEVICE
unset BAOHSM_DEVICE BAOHSM_PIN
MOD=
work=$(mktemp -d)
trap '[[ -n $MOD ]] && pkcs11-tool --module "$MOD" --login --pin 123456 --delete-object --type privkey --label demo-p384 >/dev/null 2>&1; rm -rf "$work"' EXIT

bold=$'\e[1m' dim=$'\e[2m' green=$'\e[32m' reset=$'\e[0m'

say() { printf '\n%s# %s%s\n' "$dim" "$*" "$reset"; }
more() { printf '%s# %s%s\n' "$dim" "$*" "$reset"; }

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

step() {
  type_out "$1"
  pause
  eval "$1"
}

clear
printf '%sbaohsm%s: an open hardware security module on the Baochip-1x\n' "$bold" "$reset"
printf '%sDabao board on USB, PKCS#11 module on the host%s\n' "$dim" "$reset"
pause

say "The board, as the host sees it"
step 'ls /dev/cu.usbmodem*'
step "export BAOHSM_DEVICE=$device"
step 'baohsm collateral'

say "The token, through the PKCS#11 module"
step 'export MOD=$(nix build .#pkcs11 --no-link --print-out-paths)/lib/libbaohsm_pkcs11.dylib'
step 'pkcs11-tool --module "$MOD" --show-info --list-slots'
step 'pkcs11-tool --module "$MOD" --list-mechanisms | head -20'

say "Random bytes from the chip's TRNG"
step 'pkcs11-tool --module "$MOD" --generate-random 32 | xxd'

say "A wrong PIN is refused, and counted on the chip's one-way counters"
step 'pkcs11-tool --module "$MOD" --login --pin 000000 --list-objects'

say "Make a P-384 key on the board; the private half never leaves it"
step 'pkcs11-tool --module "$MOD" --login --pin 123456 --keypairgen --key-type EC:secp384r1 --label demo-p384'
step 'pkcs11-tool --module "$MOD" --login --pin 123456 --list-objects --type privkey'

say "Sign on the board, verify with OpenSSL on the host"
pushd "$work" >/dev/null || exit 1
step 'echo "hello from a Dabao" > msg'
step 'pkcs11-tool --module "$MOD" --login --pin 123456 --sign -m ECDSA-SHA384 --label demo-p384 --signature-format openssl -i msg -o msg.sig'
step 'pkcs11-tool --module "$MOD" --login --pin 123456 --read-object --type pubkey --label demo-p384 -o pub.der'
step 'openssl dgst -sha384 -verify pub.der -keyform DER -signature msg.sig msg'
popd >/dev/null || exit 1

say "The interoperability suite: OpenSSL, OpenSC, OpenBao and step-ca, all against the board"
step 'BAOHSM_PIN=123456 nix run .#interop -- --device "$BAOHSM_DEVICE"'

say "Timing measured on the board in CPU cycles: mean of class A, mean of class B, Welch's t"
more "|t| over 4.5 is a leak. The engine's nonce multiply leaked; signing now splits the nonce."
step "sed -n '179,195p' docs/security.md | grep -E 'PIN check|P-384, engine|fixed nonce' | cut -d'|' -f2,4,5 | column -t -s '|'"

printf '\n%sgithub.com/bryandph/baohsm%s\n' "$bold" "$reset"
pause
