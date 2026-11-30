#!/usr/bin/env bash
# The K3 evaluation (provider-kinds-k3.md, "The evaluation"): a fresh agent, given only the
# SDK's documents and the test cloud's API, writes a provider kind in an empty directory
# outside every Somewhere checkout, until sw provider conform passes.
#
#   sdk/rust/eval/run.sh <runs>
#
# It needs SOMEWHERE_BIN (the sw CLI, with sw-conform and sw-broker beside it or named by
# SOMEWHERE_CONFORM and SOMEWHERE_BROKER), SOMEWHERE_TESTCLOUD, the claude CLI and jq. make
# provider-eval builds them and runs this. Each run's transcript, final conform output and
# measures land under SOMEWHERE_EVAL_OUT, with one summary line each in summary.tsv.
set -euo pipefail

runs="${1:-3}"
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
# shellcheck source=../../../tools/scripts/lib/portable.sh
. "$repo/tools/scripts/lib/portable.sh"
out="${SOMEWHERE_EVAL_OUT:-$repo/target/provider-eval}"
limit="${SOMEWHERE_EVAL_MINUTES:-60}"
sw="${SOMEWHERE_BIN:-$(command -v sw || command -v somewhere)}"
testcloud="${SOMEWHERE_TESTCLOUD:?SOMEWHERE_TESTCLOUD names the sw-testcloud executable}"
claude="${CLAUDE:-$(command -v claude)}"
mkdir -p "$out"
summary="$out/summary.tsv"
printf 'run\tpassed\tchanged\toutside\tmodel\tseconds\tinput_tokens\toutput_tokens\tconform_runs\tfailed_most\n' >"$summary"

# Every Somewhere checkout this script can see: this one and its worktrees.
checkouts() {
  git -C "$repo" worktree list --porcelain | sed -n 's/^worktree //p'
}

statuses() {
  local c
  while IFS= read -r c; do
    printf '%s\n' "$c"
    git -C "$c" status --porcelain
  done < <(checkouts)
}

before="$out/status-before.txt"
statuses >"$before"

one() {
  local run=$1
  local work record cloud address started ended passed changed outside model input output conforms failed_most
  work="$(mktemp -d "${TMPDIR:-/tmp}/sw-k3-eval-$run-XXXX")"
  record="$out/run-$run"
  rm -rf "$record"
  mkdir -p "$record"
  case "$work" in "$repo"*)
    echo "the run's directory is inside the checkout" >&2
    return 2
    ;;
  esac

  # Each run's cloud has a port of its own, so runs may go side by side; the kind names its
  # base in its code, as a kind for a real cloud names the cloud's.
  "$testcloud" --dir "$work/cloud" --addr "127.0.0.1:$((47100 + run))" 2>"$record/testcloud.log" &
  cloud=$!
  for _ in $(seq 1 100); do
    [ -s "$work/cloud/address" ] && break
    sleep 0.1
  done
  address="$(tr -d '\n' <"$work/cloud/address")"
  SOMEWHERE_TESTCLOUD_TOKEN="$(tr -d '\n' <"$work/cloud/token")"
  export SOMEWHERE_TESTCLOUD_TOKEN

  "$sw" provider new "$work/kind" --kind testcloud >"$record/new.log" 2>&1
  cp "$repo/tools/cmd/sw-testcloud/API.md" "$work/kind/API.md"
  sed -e "s|{{BASE}}|https://$address|" -e "s|{{CA}}|$work/cloud/ca.pem|" \
    "$here/prompt.md" >"$record/prompt.md"

  started="$(date +%s)"
  (
    cd "$work/kind"
    bounded 30 "$((limit * 60))" env PATH="$(dirname "$sw"):$PATH" "$claude" -p "$(cat "$record/prompt.md")" \
      --restricted --safe-mode --strict-mcp-config --no-session-persistence \
      --tools "Read,Write,Edit,Glob,Grep,Bash" \
      --allowedTools "Read" "Write" "Edit" "Glob" "Grep" "Bash(cargo *)" "Bash(sw provider conform *)" \
      --permission-mode dontAsk --permission-prompts none \
      --add-dir "$HOME/.cargo/git/checkouts" \
      --output-format stream-json --verbose >"$record/transcript.jsonl" 2>"$record/claude.log"
  ) || true
  ended="$(date +%s)"

  # The run's own last conform, run again here, decides it.
  passed=no
  if (cd "$work/kind" && PATH="$(dirname "$sw"):$PATH" "$sw" provider conform .) >"$record/conform.txt" 2>&1; then
    passed=yes
  fi
  cp "$work/kind/target/sw-conform/report.json" "$record/report.json" 2>/dev/null || true
  cp -r "$work/kind/src" "$record/src" 2>/dev/null || true
  cp "$work/kind/conform.yaml" "$record/conform.yaml" 2>/dev/null || true

  statuses >"$record/status-after.txt"
  changed=no
  diff -q "$before" "$record/status-after.txt" >/dev/null || changed=yes

  # Every path a tool was given that is outside the kind's directory and Cargo's checkouts.
  outside="$(jq -r 'select(.type=="assistant") | .message.content[]? | select(.type=="tool_use") | .input | (.file_path // .path // empty)' "$record/transcript.jsonl" 2>/dev/null |
    grep -v -e "^$work/kind" -e "^$HOME/.cargo/" -e '^[^/]' | sort -u | tr '\n' ' ' || true)"
  [ -n "$outside" ] || outside=none

  model="$(jq -r 'select(.type=="system" and .subtype=="init") | .model' "$record/transcript.jsonl" 2>/dev/null | head -1 || true)"
  input="$(jq -r 'select(.type=="result") | (.usage.input_tokens + (.usage.cache_read_input_tokens // 0) + (.usage.cache_creation_input_tokens // 0))' "$record/transcript.jsonl" 2>/dev/null | tail -1 || true)"
  output="$(jq -r 'select(.type=="result") | .usage.output_tokens' "$record/transcript.jsonl" 2>/dev/null | tail -1 || true)"
  conforms="$(jq -r 'select(.type=="assistant") | .message.content[]? | select(.type=="tool_use" and .name=="Bash") | .input.command' "$record/transcript.jsonl" 2>/dev/null | grep -c 'sw provider conform' || true)"
  failed_most="$(jq -r 'select(.type=="user") | .message.content[]? | select(.type=="tool_result") | (.content | if type=="array" then map(.text // "") | join("\n") else . end)' "$record/transcript.jsonl" 2>/dev/null |
    grep -oE '^[a-z_]+/[a-z_]+: FAIL' | cut -d/ -f1 | sort | uniq -c | sort -rn | head -1 | awk '{print $2}' || true)"

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$run" "$passed" "$changed" "$outside" "${model:-unknown}" \
    "$((ended - started))" "${input:-0}" "${output:-0}" "${conforms:-0}" "${failed_most:-none}" >>"$summary"
  kill "$cloud" 2>/dev/null || true
  wait "$cloud" 2>/dev/null || true
}

# The runs go side by side, each with its own directory, cloud and port.
for run in $(seq 1 "$runs"); do
  one "$run" &
done
wait
cat "$summary"
