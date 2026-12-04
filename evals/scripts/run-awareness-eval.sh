#!/usr/bin/env bash
# Run Somewhere cold-start outside-repo awareness and full-spectrum offload evals.
#
#   evals/scripts/run-awareness-eval.sh [--split train|heldout|all] [--tasks <csv>]
#       [--harnesses claude,codex,opencode,pi,omp] [--opencode-model <model>]
#       [--codex-model <model>] [--wave <label>] [--out <scorecard.jsonl>]
#       [--raw-dir <dir>] [--dry-run]
#
# Raw logs and default scorecards stay outside Git under
# ${XDG_STATE_HOME:-$HOME/.local/state}/somewhere/eval/.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
evals_dir=$(cd "$script_dir/.." && pwd)
tasks_file="$evals_dir/tasks/awareness/tasks.json"
state_root="${XDG_STATE_HOME:-$HOME/.local/state}/somewhere/eval"
stamp=$(date -u +%Y%m%dT%H%M%SZ)

wave="wave0"
out=""
raw_dir=""
extra_args=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --wave) wave=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --raw-dir) raw_dir=$2; shift 2 ;;
    -h|--help)
      sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) extra_args+=("$1"); shift ;;
  esac
done

[[ -n "$out" ]] || out="$state_root/awareness-${wave}.jsonl"
[[ -n "$raw_dir" ]] || raw_dir="$state_root/awareness-runs/${wave}-${stamp}"

exec python3 "$script_dir/lib/awareness_eval.py" \
  --tasks-file "$tasks_file" \
  --wave "$wave" \
  --out "$out" \
  --raw-dir "$raw_dir" \
  "${extra_args[@]}"
