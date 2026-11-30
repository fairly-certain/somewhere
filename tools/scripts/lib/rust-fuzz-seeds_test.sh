#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd "$script_dir/../../.." && pwd -P)"
resolver="$script_dir/rust-fuzz-seeds.sh"

assert_eq() {
  local got="$1"
  local want="$2"
  local label="$3"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL ($label): got '$got', want '$want'" >&2
    exit 1
  fi
}

# 1. Every [[bin]] target declared in fuzz/Cargo.toml resolves to an existing
#    seed directory in this repository.
targets=()
while IFS= read -r name; do
  [[ -n "$name" ]] && targets+=("$name")
done < <(awk '
  /^\[\[bin\]\]/ { in_bin = 1; next }
  /^\[/ { in_bin = 0 }
  in_bin && /^name[[:space:]]*=[[:space:]]*"/ {
    sub(/^name[[:space:]]*=[[:space:]]*"/, "")
    sub(/".*$/, "")
    print
  }
' "$repo_root/fuzz/Cargo.toml")

if (( ${#targets[@]} == 0 )); then
  echo "FAIL: found no [[bin]] targets in fuzz/Cargo.toml" >&2
  exit 1
fi

for target in "${targets[@]}"; do
  resolved="$("$resolver" --root "$repo_root" "$target")"
  if [[ ! -d "$repo_root/$resolved" ]]; then
    echo "FAIL: target '$target' resolved to missing directory '$resolved'" >&2
    exit 1
  fi
done

# Specifically verify kernel-view_cut_reads_every_row_once resolves to
# core/kernel-types/testdata/fuzz/view_cut_reads_every_row_once with all 5 seeds.
view_cut_dir="$("$resolver" --root "$repo_root" "kernel-view_cut_reads_every_row_once")"
assert_eq \
  "$view_cut_dir" \
  "core/kernel-types/testdata/fuzz/view_cut_reads_every_row_once" \
  "kernel-view_cut_reads_every_row_once directory"

seed_count="$(find "$repo_root/$view_cut_dir" -maxdepth 1 -type f | wc -l | tr -d ' ')"
assert_eq "$seed_count" "5" "kernel-view_cut_reads_every_row_once seed count"

# Also verify hyphenated guest-protocol target resolves against the real repo.
guest_proto_dir="$("$resolver" --root "$repo_root" "guest-protocol-v2_frames_decode_to_fixed_points")"
assert_eq \
  "$guest_proto_dir" \
  "guest/guest-protocol/testdata/fuzz/v2_frames_decode_to_fixed_points" \
  "hyphenated guest-protocol target"

# 2. Synthetic tree tests: hyphenated crates, longest-prefix disambiguation,
#    ambiguous match refusal, and missing target refusal.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p \
  "$tmp/guest/guest-protocol/testdata/fuzz/v2_frames_decode_to_fixed_points" \
  "$tmp/clients/core/testdata/fuzz/decode_event_frame" \
  "$tmp/providers/compute/docker/testdata/fuzz/parse_inspect_json" \
  "$tmp/core/kernel/testdata/fuzz/types-short_prefix" \
  "$tmp/core/kernel-types/testdata/fuzz/short_prefix" \
  "$tmp/core/dup/testdata/fuzz/shared_fn" \
  "$tmp/daemon/dup/testdata/fuzz/shared_fn"

assert_eq \
  "$("$resolver" --root "$tmp" "guest-protocol-v2_frames_decode_to_fixed_points")" \
  "guest/guest-protocol/testdata/fuzz/v2_frames_decode_to_fixed_points" \
  "synthetic guest-protocol"

assert_eq \
  "$("$resolver" --root "$tmp" "client-core-decode_event_frame")" \
  "clients/core/testdata/fuzz/decode_event_frame" \
  "synthetic client-core"

assert_eq \
  "$("$resolver" --root "$tmp" "provider-docker-parse_inspect_json")" \
  "providers/compute/docker/testdata/fuzz/parse_inspect_json" \
  "synthetic provider-docker"

# Longest-matching crate prefix wins (kernel-types beats kernel).
assert_eq \
  "$("$resolver" --root "$tmp" "kernel-types-short_prefix")" \
  "core/kernel-types/testdata/fuzz/short_prefix" \
  "longest prefix disambiguation"

# Ambiguous match fails loud.
if err_out="$("$resolver" --root "$tmp" "dup-shared_fn" 2>&1)"; then
  echo "FAIL: ambiguous target 'dup-shared_fn' should have failed, got: $err_out" >&2
  exit 1
fi
if [[ "$err_out" != *"ambiguous"* ]]; then
  echo "FAIL: expected 'ambiguous' in error output, got: $err_out" >&2
  exit 1
fi

# Unknown target fails loud.
if err_out="$("$resolver" --root "$tmp" "nonexistent-target" 2>&1)"; then
  echo "FAIL: missing target 'nonexistent-target' should have failed, got: $err_out" >&2
  exit 1
fi

echo "rust-fuzz-seeds.sh: ok (${#targets[@]} Fuzz Cargo.toml targets + synthetic cases)"
