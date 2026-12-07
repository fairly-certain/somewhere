#!/usr/bin/env bash
# Shared runner for VPN/gateway fault-diagnosis graders (evals/tasks/vpn-diagnosis/*).
#
#   grade-vpn-diagnosis.sh <task-dir> --answer <file> [--work <dir>]
#
# Prints one JSON verdict on stdout and exits 0 when it passes, 1 when it fails,
# and 2 on a usage error.
set -euo pipefail

[[ $# -ge 1 ]] || { echo "usage: $0 <task-dir> --answer <file> [--work <dir>]" >&2; exit 2; }
task_dir=$(cd "$1" && pwd)
shift
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

command -v node >/dev/null || { echo '{"passed":false,"error":"node is not installed"}'; exit 1; }

exec node "$script_dir/grade-vpn-diagnosis.mjs" --task-dir "$task_dir" --pristine "$task_dir/fixture" "$@"
