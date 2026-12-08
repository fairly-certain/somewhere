#!/usr/bin/env bash
# Auto-detects a local macOS codesigning identity matching the desktop/agent installers:
#   1. "Fairly Certain Dev"
#   2. "Apple Development:"
#   3. "Developer ID Application:"
# Outputs nothing (exit 0) on non-Darwin hosts or when no matching identity exists.

set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]] || ! command -v security >/dev/null 2>&1; then
  exit 0
fi

identities="$(security find-identity -v -p codesigning 2>/dev/null || true)"
for pattern in "Fairly Certain Dev" "Apple Development:" "Developer ID Application:"; do
  found="$(printf '%s\n' "$identities" | sed -n "s/.*\"\\([^\"]*${pattern}[^\"]*\\)\".*/\\1/p" | head -n 1)"
  if [[ -n "$found" ]]; then
    printf '%s' "$found"
    exit 0
  fi
done
