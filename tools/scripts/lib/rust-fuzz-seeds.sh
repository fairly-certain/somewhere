#!/usr/bin/env bash
# Resolve a cargo-fuzz target name to its repository-relative seed directory
# (<group>/<crate>/testdata/fuzz/<function>).
#
# Replaces naive `${target%%-*}` first-hyphen splitting so crates with hyphens
# (e.g. kernel-types, guest-protocol, provider-*, client-core) and targets whose
# crate prefix differs from the seed-owning crate resolve deterministically.
# Fails loud on missing or ambiguous matches.
#
# Usage: rust-fuzz-seeds.sh [--root REPO_ROOT] <target>
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
root="$(cd "$script_dir/../../.." && pwd -P)"

usage() {
  echo "usage: rust-fuzz-seeds.sh [--root REPO_ROOT] <target>" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --root)
      [[ $# -ge 2 ]] || usage
      root="$2"
      shift 2
      ;;
    -h | --help)
      usage
      ;;
    --)
      shift
      break
      ;;
    -*)
      usage
      ;;
    *)
      break
      ;;
  esac
done

[[ $# -eq 1 && -n "$1" ]] || usage
target="$1"
root="$(cd "$root" && pwd -P)"

# 1. Explicit target map for targets whose fuzz binary prefix differs from the
#    crate directory that holds their regression seeds.
explicit=""
case "$target" in
  kernel-view_cut_reads_every_row_once)
    explicit="core/kernel-types/testdata/fuzz/view_cut_reads_every_row_once"
    ;;
esac

if [[ -n "$explicit" ]]; then
  if [[ -d "$root/$explicit" ]]; then
    printf '%s\n' "$explicit"
    exit 0
  fi
  echo "rust-fuzz-seeds: mapped seed directory for '$target' does not exist: $explicit" >&2
  exit 1
fi

# 2. Longest-matching prefix discovery across workspace crate seed directories.
#    For each <crate_dir>/testdata/fuzz/<function>, generate canonical target
#    prefixes for <crate_dir> (hyphenated and underscored, plus provider-*,
#    family-*, client-core, core, and sdk aliases) and match `${prefix}-${func}`.
best_len=-1
best_matches=()

record_match() {
  local prefix="$1"
  local rel="$2"
  local plen="${#prefix}"
  local existing
  if (( plen > best_len )); then
    best_len="$plen"
    best_matches=("$rel")
  elif (( plen == best_len )); then
    for existing in "${best_matches[@]+"${best_matches[@]}"}"; do
      if [[ "$existing" == "$rel" ]]; then
        return
      fi
    done
    best_matches+=("$rel")
  fi
}

prefixes_for_crate_dir() {
  local crate_dir="$1"
  local base="${crate_dir##*/}"
  local base_under="${base//-/_}"
  printf '%s\n' "$base"
  if [[ "$base_under" != "$base" ]]; then
    printf '%s\n' "$base_under"
  fi
  case "$crate_dir" in
    clients/core)
      printf '%s\n' "client-core" "client_core"
      ;;
    core/driver)
      printf '%s\n' "core"
      ;;
    providers/*/*)
      printf '%s\n' "provider-$base" "provider_$base_under"
      ;;
    families/*)
      printf '%s\n' "family-$base" "family_$base_under"
      ;;
    sdk/rust)
      printf '%s\n' "sdk"
      ;;
  esac
}

scan_glob() {
  local seed_dir rel crate_dir func prefix
  for seed_dir in "$@"; do
    [[ -d "$seed_dir" ]] || continue
    rel="${seed_dir#"$root/"}"
    crate_dir="${rel%/testdata/fuzz/*}"
    func="${rel##*/testdata/fuzz/}"
    while IFS= read -r prefix; do
      [[ -n "$prefix" ]] || continue
      if [[ "$target" == "${prefix}-${func}" ]]; then
        record_match "$prefix" "$rel"
      fi
    done < <(prefixes_for_crate_dir "$crate_dir")
  done
}

shopt -s nullglob
scan_glob \
  "$root"/core/*/testdata/fuzz/* \
  "$root"/daemon/*/testdata/fuzz/* \
  "$root"/families/*/testdata/fuzz/* \
  "$root"/guest/*/testdata/fuzz/* \
  "$root"/providers/*/*/testdata/fuzz/* \
  "$root"/clients/*/testdata/fuzz/* \
  "$root"/testing/*/testdata/fuzz/* \
  "$root"/sdk/*/testdata/fuzz/*

if (( ${#best_matches[@]} == 0 )); then
  echo "rust-fuzz-seeds: no seed directory found for target '$target' under $root" >&2
  exit 1
fi

if (( ${#best_matches[@]} > 1 )); then
  echo "rust-fuzz-seeds: ambiguous seed directory for target '$target':" >&2
  for m in "${best_matches[@]}"; do
    echo "  $m" >&2
  done
  exit 1
fi

printf '%s\n' "${best_matches[0]}"
