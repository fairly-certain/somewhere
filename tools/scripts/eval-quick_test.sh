#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Fake forge-eval binary that logs invocations and writes one JSONL scorecard line.
cat >"$tmp/fake-eval" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$FAKE_LOG"
case "$1" in
  run)
    mkdir -p "$tmp_dir/run1"
    echo "$tmp_dir/run1"
    ;;
  scorecard)
    out=""
    shift
    while [ $# -gt 0 ]; do
      if [ "$1" = "--out" ]; then out="$2"; shift 2; else shift; fi
    done
    printf '{"metric":"eval.score","value":1,"commit":"%s"}\n' "$SOMEWHERE_SCORECARD_COMMIT" >>"$out"
    ;;
esac
SH
chmod +x "$tmp/fake-eval"
printf 'harness-v1' >"$tmp/harness"

export FAKE_LOG="$tmp/invocations.log"
export tmp_dir="$tmp"
export SOMEWHERE_EVAL_BIN="$tmp/fake-eval"
export SOMEWHERE_SWD_HARNESS="$tmp/harness"
export SOMEWHERE_EVAL_CACHE_DIR="$tmp/cache"
export EVAL_STATE="$tmp/state"

# 1. Cold run populates cache.
SCORECARD="$tmp/out1.jsonl" SCORECARD_COMMIT="aaa111" "$script_dir/eval-quick.sh"
grep -q '"commit":"aaa111"' "$tmp/out1.jsonl"
[ "$(wc -l <"$FAKE_LOG")" -eq 2 ]

# 2. Warm run with different commit hits cache without invoking fake-eval, and rewrites commit.
SCORECARD="$tmp/out2.jsonl" SCORECARD_COMMIT="bbb222" "$script_dir/eval-quick.sh"
grep -q '"commit":"bbb222"' "$tmp/out2.jsonl"
[ "$(wc -l <"$FAKE_LOG")" -eq 2 ]

# 3. Changing forged-harness invalidates the cache.
printf 'harness-v2' >"$tmp/harness"
SCORECARD="$tmp/out3.jsonl" SCORECARD_COMMIT="ccc333" "$script_dir/eval-quick.sh"
grep -q '"commit":"ccc333"' "$tmp/out3.jsonl"
[ "$(wc -l <"$FAKE_LOG")" -eq 4 ]

# 4. SOMEWHERE_EVAL_FRESH=1 bypasses the cache.
SOMEWHERE_EVAL_FRESH=1 SCORECARD="$tmp/out4.jsonl" SCORECARD_COMMIT="ddd444" "$script_dir/eval-quick.sh"
grep -q '"commit":"ddd444"' "$tmp/out4.jsonl"
[ "$(wc -l <"$FAKE_LOG")" -eq 6 ]

echo "eval-quick.sh: ok"
