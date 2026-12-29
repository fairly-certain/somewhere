#!/usr/bin/env bash
set -euo pipefail
# Read the installed PostgreSQL major rather than adding an image-only pin.
if ! pg_lsclusters --no-header | grep -q .; then
  version="$(pg_config --version)"
  major="${version#PostgreSQL }"
  major="${major%%.*}"
  [[ "$major" =~ ^[0-9]+$ ]] || exit 1
  pg_createcluster "$major" main
fi
