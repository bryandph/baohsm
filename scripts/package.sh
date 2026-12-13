#!/usr/bin/env bash
# Builds the Linux packages of the PKCS#11 module and the baohsm command in
# Docker, as .deb and .rpm for each platform, into dist/. See
# packaging/Dockerfile.
#
#   scripts/package.sh [--platform LIST] [--test]
#
# --platform  comma-separated Docker platforms (default linux/amd64,linux/arm64)
# --test      install each package in a clean container of a distribution that
#             uses it and load the module with pkcs11-tool
#
# MAINTAINER defaults to the git author; HOMEPAGE is left out unless set.
set -euo pipefail
cd "$(dirname "$0")/.."

platforms="linux/amd64,linux/arm64"
test=0
while [ $# -gt 0 ]; do
  case "$1" in
    --platform)
      platforms="$2"
      shift 2
      ;;
    --test)
      test=1
      shift
      ;;
    -h | --help)
      sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "unknown option $1" >&2
      exit 2
      ;;
  esac
done

version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)"
maintainer="${MAINTAINER:-$(git config user.name) <$(git config user.email)>}"

rm -rf dist
docker buildx build -f packaging/Dockerfile --platform "$platforms" \
  --build-arg VERSION="$version" --build-arg MAINTAINER="$maintainer" \
  --build-arg HOMEPAGE="${HOMEPAGE:-}" \
  --target packages --output type=local,dest=dist,platform-split=false .
ls -l dist

[ "$test" = 1 ] || exit 0

# Each package goes on an older and a newer distribution that uses it;
# AlmaLinux 8 has the oldest glibc the build allows, 2.28. Without a device
# the module still loads and lists its one slot.
check() {
  local platform="$1" image="$2" install="$3" module="$4"
  printf '\n== %s on %s\n' "$image" "$platform"
  docker run --rm --platform "$platform" -v "$PWD/dist:/dist:ro" "$image" sh -euc "
    ($install) >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
    # With no token present, --show-info prints the module's details and
    # then exits non-zero.
    pkcs11-tool --module $module --show-info || true
    pkcs11-tool --module $module --list-slots
    baohsm 2>&1 | head -3 || true
  "
}
for platform in ${platforms//,/ }; do
  arch="${platform#linux/}"
  case "$arch" in
    amd64) triplet=x86_64-linux-gnu rpmarch=x86_64 ;;
    arm64) triplet=aarch64-linux-gnu rpmarch=aarch64 ;;
  esac
  deb="$(cd dist && ls baohsm_*_"$arch".deb)"
  rpm="$(cd dist && ls baohsm-*."$rpmarch".rpm)"
  for image in debian:12 ubuntu:24.04; do
    check "$platform" "$image" \
      "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y opensc /dist/$deb" \
      "/usr/lib/$triplet/pkcs11/libbaohsm_pkcs11.so"
  done
  for image in almalinux:8 fedora:latest; do
    check "$platform" "$image" \
      "dnf -y install opensc /dist/$rpm" \
      /usr/lib64/pkcs11/libbaohsm_pkcs11.so
  done
done
