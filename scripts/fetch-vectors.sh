#!/usr/bin/env bash
# Downloads the test vectors listed in device/core/vectors.txt into
# target/vectors, or the directory given, and checks each file's SHA-256.
# A file already there with the right hash is kept. The vector tests in
# baohsm-core read them from there, or from $BAOHSM_VECTORS.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
dir="${1:-$root/target/vectors}"
mkdir -p "$dir"

sha256() {
  if command -v sha256sum > /dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

status=0
while read -r hash name url; do
  case "$hash" in '' | '#'*) continue ;; esac
  file="$dir/$name"
  if [ -f "$file" ] && [ "$(sha256 "$file")" = "$hash" ]; then
    continue
  fi
  curl -fsSL --retry 3 -o "$file.part" "$url"
  got="$(sha256 "$file.part")"
  if [ "$got" != "$hash" ]; then
    echo "$name: SHA-256 is $got, expected $hash" >&2
    rm -f "$file.part"
    status=1
    continue
  fi
  mv "$file.part" "$file"
  echo "$name"
done < "$root/device/core/vectors.txt"
exit "$status"
