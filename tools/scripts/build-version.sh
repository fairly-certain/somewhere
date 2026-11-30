#!/usr/bin/env bash
# Print a local build's version, dev-<commit time in UTC>-<short commit>, for a revision
# (HEAD by default) of the repository the working directory is in. cli/Makefile's local
# forged builds use it so forge daemon install orders builds deterministically. The stamp
# is the committer time converted to UTC (format-local under TZ=UTC), never the commit's
# own offset labelled Z, so a newer commit never orders older.
set -euo pipefail

revision="${1:-HEAD}"
stamp="$(TZ=UTC git show -s --format=%cd --date=format-local:%Y%m%dT%H%M%SZ "${revision}^{commit}")"
commit="$(git rev-parse --short "${revision}^{commit}")"
printf 'dev-%s-%s\n' "${stamp}" "${commit}"
