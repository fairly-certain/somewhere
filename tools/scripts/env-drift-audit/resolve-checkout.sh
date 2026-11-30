#!/usr/bin/env bash
# Sourced by check-static.sh; resolve the target independently of skill location.
if (( $# > 1 )); then
  printf 'usage: check-static.sh [somewhere-checkout]\n' >&2
  exit 2
fi
if ! ROOT="$(git -C "${1:-$PWD}" rev-parse --show-toplevel 2>/dev/null)"; then
  printf 'check-static.sh: run from a somewhere checkout or pass its path\n' >&2
  exit 2
fi
for required in clients/cli/pkg/assets/default-config.yaml clients/cli/pkg/assets/provision/guest/guest-AGENTS.md clients/cli/go.mod; do
  if [[ ! -f "$ROOT/$required" ]]; then
    printf 'check-static.sh: target is not a somewhere checkout (missing %s)\n' "$required" >&2
    exit 2
  fi
done
cd "$ROOT" || exit 1
export ROOT
