#!/usr/bin/env bash
# The shared body of every public task pack's grade.sh: rebuild the task's pristine tree,
# then let grade.mjs compare the agent's work with it and print one JSON verdict.
#
#   grade-task.sh <task-dir> <kind> --work <dir> [--answer <file>]
#
# It exits 0 when the verdict passes, 1 when it fails and 2 on a usage error.
set -euo pipefail

[[ $# -ge 2 ]] || { echo "usage: $0 <task-dir> <kind> --work <dir> [--answer <file>]" >&2; exit 2; }
task_dir=$(cd "$1" && pwd)
kind=$2
shift 2
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

command -v node >/dev/null || { echo '{"passed":false,"error":"node is not installed"}'; exit 1; }

pristine=$(mktemp -d "${TMPDIR:-/tmp}/forge-eval-pristine.XXXXXX")
trap 'rm -rf "$pristine"' EXIT
"$script_dir/prepare-task.sh" "$task_dir" "$pristine/tree"

node "$script_dir/grade.mjs" "$kind" --task-dir "$task_dir" --pristine "$pristine/tree" "$@"
