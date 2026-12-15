#!/usr/bin/env bash
# No argument: fail on any vulnerability. With a base checkout: fail on
# additions, keeping advisories separate by lockfile, crate, version and source.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

options=(--json)
audit() {
  local root=$1 report=$2 rev lock
  rev=$(jq -er '.nodes as $n | $n[$n[.root].inputs["xous-core"]].locked |
        select(.type == "github" and .owner == "bryandph" and .repo == "xous-core") |
        .rev | select(test("^[0-9a-f]{40}$"))' "$root/flake.lock")
  if [[ $root == . ]]; then
    local app
    app=$(sed -n 's/.*rev = "\([0-9a-f]\{40\}\)".*/\1/p' device/xous/Cargo.toml | sort -u)
    [[ $app =~ ^[0-9a-f]{40}$ ]] || {
      echo "Expected one application revision" >&2
      return 1
    }
    local -a headers=()
    if [[ -n ${GH_TOKEN:-} ]]; then
      headers=(-H "Authorization: Bearer $GH_TOKEN")
    fi
    curl -fsS --retry 3 "${headers[@]}" "https://api.github.com/repos/bryandph/xous-core/compare/$app...$rev" |
      jq -e '.status == "ahead" or .status == "identical"' >/dev/null
  fi
  curl -fsSL --retry 3 "https://raw.githubusercontent.com/bryandph/xous-core/$rev/Cargo.lock" \
    -o "$work/Cargo.lock"
  for lock in Cargo.lock device/xous/Cargo.lock fuzz/Cargo.lock xous-core/Cargo.lock; do
    local file="$root/$lock"
    if [[ $lock == xous-core/Cargo.lock ]]; then file="$work/Cargo.lock"; fi
    # cargo-audit exits 1 for findings. Require a complete JSON report
    # and abort on a tool failure, even when comparing two revisions.
    local status=0
    cargo audit "${options[@]}" --file "$file" >"$work/report" || status=$?
    jq -se --argjson status "$status" 'length == 1 and
            (.[0].vulnerabilities | (.list | type == "array") and
            .count == (.list | length) and
            (if .count > 0 then $status == 1 else $status == 0 end))' "$work/report" >/dev/null
    options=(--json --no-fetch)
    jq -r --arg lock "$lock" '.vulnerabilities.list[] |
            [$lock, .advisory.id, .package.name, .package.version, .package.source] | @tsv' \
      "$work/report" >>"$report"
  done
  LC_ALL=C sort -u -o "$report" "$report"
}

audit . "$work/head"
cat "$work/head"
if [[ $# == 1 ]]; then
  audit "$1" "$work/base"
  LC_ALL=C comm -13 "$work/base" "$work/head" >"$work/new"
  echo "New vulnerabilities:"
  cat "$work/new"
  test ! -s "$work/new"
else
  test ! -s "$work/head"
fi
