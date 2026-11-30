#!/usr/bin/env bash
# Adapter: an Antigravity agent (Gemini 4 Neon by default) driving a Forge machine through
# the `forge fs` CLI. The Tier 2/3 "cli" surface.
#
#   antigravity-cli.sh --task <task-dir> --machine <machine> --root <dir under ~> --out <run-dir>
#                      [--model gemini-4-neon] [--trial <n>] [--dry-run]
#   antigravity-cli.sh --smoke   # checks the agent binary, forge and jq are installed
#
# The Antigravity CLI's own flags are not stable, so the invocation is a template:
# ANTIGRAVITY_CMD, run with sh -c, with $PROMPT_FILE, $MODEL and $OUT_DIR exported. It must
# write the agent's final answer to $OUT_DIR/answer.md and may write $OUT_DIR/metrics.json
# (WorkspaceMetrics); stdout goes to transcript.log. The default assumes a headless
# `antigravity run`; set ANTIGRAVITY_CMD to match the installed version.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/lib.sh
source "$here/lib.sh"
parse_adapter_args "$@"
model=${model:-gemini-4-neon}
ANTIGRAVITY=${ANTIGRAVITY:-antigravity}
SOMEWHERE_BIN=${SOMEWHERE_BIN:-sw}
# shellcheck disable=SC2016 # expanded by sh -c, not here
ANTIGRAVITY_CMD=${ANTIGRAVITY_CMD:-'"$ANTIGRAVITY" run --headless --model "$MODEL" --prompt-file "$PROMPT_FILE" --answer-file "$OUT_DIR/answer.md"'}

if [[ $smoke -eq 1 ]]; then
  # Never run the binary here: some builds open the desktop app on any flag.
  for bin in "$ANTIGRAVITY" "$SOMEWHERE_BIN" jq; do
    command -v "$bin" >/dev/null || { echo "antigravity-cli: $bin is not installed" >&2; exit 1; }
  done
  echo "antigravity-cli: ok ($ANTIGRAVITY, $SOMEWHERE_BIN, jq present)"
  exit 0
fi
[[ -n "$machine" && -n "$root" ]] || { echo "antigravity-cli needs --machine and --root" >&2; exit 2; }

mkdir -p "$out"
{
  printf "You are working in the repository at ~/%s on the Forge machine \`%s\`.\n" "$root" "$machine"
  printf "Reach it only through \`%s fs <read|search|ls|outline|eval|run|patch|write> %s ... --root %s\`;\n" "$SOMEWHERE_BIN" "$machine" "$root"
  printf 'do not use ssh, forge exec or host files.\n\n'
  cat "$task_dir/$(task_field prompt)"
} >"$out/prompt.md"

export PROMPT_FILE="$out/prompt.md" MODEL="$model" OUT_DIR="$out" ANTIGRAVITY
if [[ $dry_run -eq 1 ]]; then
  echo "[dry-run] sh -c $ANTIGRAVITY_CMD  (PROMPT_FILE=$PROMPT_FILE MODEL=$MODEL OUT_DIR=$OUT_DIR)"
  exit 0
fi
started=$(now_ms)
status=0
sh -c "$ANTIGRAVITY_CMD" >"$out/transcript.log" 2>"$out/stderr.log" || status=$?
wall=$(( $(now_ms) - started ))
[[ -f "$out/answer.md" ]] || cp "$out/transcript.log" "$out/answer.md"
[[ -f "$out/metrics.json" ]] || echo '{}' >"$out/metrics.json"
jq -n --arg model "$model" --argjson wall "$wall" --argjson trial "$trial" --argjson status "$status" \
  '{harness: "antigravity-cli", surface: "cli", model: $model, wall_ms: $wall, trial: $trial, exit_status: $status}' >"$out/meta.json"
exit "$status"
