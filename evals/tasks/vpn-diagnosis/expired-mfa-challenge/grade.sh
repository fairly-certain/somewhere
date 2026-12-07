#!/usr/bin/env bash
# Grade the expired-mfa-challenge diagnosis task: prints one JSON verdict and exits 0 on pass.
#
#   grade.sh --answer <file> [--work <dir>]
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
exec "$here/../../../scripts/lib/grade-vpn-diagnosis.sh" "$here" "$@"
