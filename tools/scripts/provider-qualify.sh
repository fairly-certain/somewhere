#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2329
# Repeatable provider qualification harness for any configured Somewhere compute
# provider instance (boat, daytona, modal, docker, apple, firecracker, ...).
#
# Runs four tiers of real checks through the `sw` CLI:
#   smoke    lifecycle and CLI contract
#   standard smoke + transfers, spill boundaries, servers, forwarding, previews
#   full     standard + real Rust/Node dev-sandbox workflows
#
# Every machine created after a successful `machine create` is tracked and
# destroyed from an EXIT/INT/TERM trap. The run exits non-zero if a check or
# cleanup fails, and emits a JSON + Markdown scorecard.
set -euo pipefail

SOMEWHERE_BIN="${SOMEWHERE_BIN:-sw}"
PROVIDER=""
TIER="smoke"
OUT_PATH=""
PROJECT_DIR=""
TIMEOUT=300
PREFIX="qual-$$"
DRY_RUN=0
LIST_CHECKS=0
DESTROY_RETRY_DELAY="${QUALIFY_DESTROY_RETRY_DELAY:-2}"

MACHINE_NAME=""
TARGET=""
TMP_DIR=""
MACHINES_FILE=""
FORWARD_PIDS_FILE=""
RESULTS_FILE=""
RUN_STARTED_MS=0
RUN_STARTED_AT=""
CLEANUP_DONE=0
INTERRUPTED=0
CHECK_METRICS="{}"
CHECK_DETAIL=""
HTTP_GUEST_PORT=""
HTTP_SERVER_READY=0
WEB_REPO=""
WEB_REPO_DIR=""
WEB_NAME=""
WEB_TARGET=""

CHECKS=(
  "lifecycle.create|smoke|Create a machine on the provider instance"
  "lifecycle.list_inspect|smoke|List and inspect the machine through the CLI"
  "lifecycle.exec|smoke|Run a simple command through machine exec"
  "lifecycle.parallel_exec|smoke|Run five concurrent execs and verify all results"
  "lifecycle.nonzero_exit_table|smoke|Propagate a non-zero exit status with table output"
  "lifecycle.nonzero_exit_json|smoke|Propagate a non-zero exit status with --output json"
  "lifecycle.bad_input|smoke|Refuse exec on a missing machine and duplicate create"
  "lifecycle.stop_start|smoke|Stop, verify exec refusal, start, and exec again"
  "lifecycle.destroy|smoke|Destroy the machine and verify it is gone"
  "transfer.size_0b|standard|Upload and download a 0 B file with SHA-256 verification"
  "transfer.size_100k|standard|Upload and download a 100 KiB file with SHA-256 and throughput"
  "transfer.size_5m|standard|Upload and download a 5 MiB file with SHA-256 and throughput"
  "transfer.size_20m|full|Upload and download a 20 MiB file with SHA-256 and throughput"
  "transfer.replace_file|standard|ReplaceFile overwrites an existing remote file"
  "transfer.unicode_paths|standard|Unicode, spaces and nested directories survive transfers"
  "transfer.concurrent_uploads|standard|Three concurrent uploads complete and match SHA-256"
  "spill.boundary_2047|standard|Exec preserves exactly 2047 B on stdout and stderr"
  "spill.boundary_2048|standard|Exec preserves exactly 2048 B on stdout and stderr"
  "spill.boundary_2049|standard|Exec preserves exactly 2049 B on stdout and stderr"
  "spill.large_512k|standard|Exec preserves 512 KiB on stdout and stderr"
  "spill.large_2_5m|standard|Exec preserves 2.5 MiB on stdout and stderr"
  "spill.stream_separation|standard|Exec keeps stdout and stderr separate"
  "spill.binary_non_utf8|standard|Exec preserves binary non-UTF-8 bytes"
  "server.http_forward|standard|Forward a guest Python HTTP server and run 10 concurrent curls"
  "server.preview_url|standard|Resolve a machine preview URL and curl it live"
  "server.vite_dev|standard|Run a Vite dev server when node/npm or bun exists on the guest"
  "dev.rust_sync_mtime|full|sw dev sync recompiles an edited Rust test and removes a deleted file"
  "dev.web_project_http|full|sw dev up installs, builds and serves a web project with HTTP 200"
  "dev.down_up_destroy|full|sw dev down releases, up reuses, down --destroy removes the sandbox"
)

usage() {
  cat <<'EOF'
Usage:
  provider-qualify.sh --provider <instance> [options]

Options:
  --provider <instance>     Provider instance to qualify (required for runs and --dry-run)
  --tier <smoke|standard|full>  Check tier (default: smoke)
  --out <path>              Write JSON + Markdown scorecards. A .json path writes a
                            sibling .md and vice versa; a bare path writes <path>.json
                            and <path>.md. Use `--out -` for JSON on stdout.
  --project-dir <path>      Real project directory for the full-tier web workflow
  --prefix <name>           Machine name prefix (default: qual-<pid>)
  --timeout <seconds>       Per-exec timeout in seconds (default: 300)
  --dry-run                 Print selected checks without calling sw
  --list-checks             Print every check id, tier and description
  -h, --help                Show this help
EOF
}

log() {
  printf 'provider-qualify: %s\n' "$*" >&2
}

tier_rank() {
  case "$1" in
    smoke) printf '1' ;;
    standard) printf '2' ;;
    full) printf '3' ;;
    *) printf '0' ;;
  esac
}

tier_selected() {
  local check_tier="$1"
  local want selected
  want="$(tier_rank "$TIER")"
  selected="$(tier_rank "$check_tier")"
  [ "$selected" -le "$want" ]
}

now_ms() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import time; print(int(time.time()*1000))'
  elif command -v perl >/dev/null 2>&1; then
    perl -MTime::HiRes=time -e 'printf "%.0f\n", time()*1000'
  else
    date +%s | awk '{print $1 * 1000}'
  fi
}

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}

validate_utf8() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys; sys.stdin.buffer.read().decode("utf-8")' <"$1" >/dev/null 2>&1
  elif command -v iconv >/dev/null 2>&1; then
    iconv -f UTF-8 -t UTF-8 <"$1" >/dev/null 2>&1
  else
    return 1
  fi
}

json_escape() {
  printf '%s' "$1" | tr '\n\r\t' '   ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/[[:cntrl:]]//g'
}

sanitize_field() {
  printf '%s' "$1" | tr '\n\r\t' '   ' | cut -c 1-4000
}

mark_skip() {
  CHECK_DETAIL="$1"
  printf 'SKIP: %s\n' "$1" >&2
}

fail_check() {
  CHECK_DETAIL="$1"
  printf 'FAIL: %s\n' "$1" >&2
}

pick_free_port() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
  else
    printf '%s\n' "$((20000 + ($$ % 20000)))"
  fi
}

track_machine() {
  local target="$1"
  [ -n "$target" ] || return 0
  if ! grep -Fxq "$target" "$MACHINES_FILE" 2>/dev/null; then
    printf '%s\n' "$target" >>"$MACHINES_FILE"
  fi
}

untrack_machine() {
  local target="$1"
  [ -f "$MACHINES_FILE" ] || return 0
  local tmpf="${MACHINES_FILE}.tmp"
  grep -Fxv "$target" "$MACHINES_FILE" >"$tmpf" 2>/dev/null || true
  mv "$tmpf" "$MACHINES_FILE"
}

# ---------------------------------------------------------------------------
# Tier 1: lifecycle and CLI contract
# ---------------------------------------------------------------------------

check_lifecycle_create() {
  if ! "$SOMEWHERE_BIN" machine create "$MACHINE_NAME" --instance "$PROVIDER" \
    --no-credentials --no-agent-credentials >"$TMP_DIR/create.out" 2>"$TMP_DIR/create.err"; then
    fail_check "machine create failed: $(tail -n 8 "$TMP_DIR/create.err" | tr '\n' ' ')"
    return 1
  fi
  track_machine "$TARGET"
  CHECK_DETAIL="created $TARGET"
}

check_lifecycle_list_inspect() {
  if ! "$SOMEWHERE_BIN" machine list --output json >"$TMP_DIR/list.json" 2>"$TMP_DIR/list.err"; then
    fail_check "machine list --output json failed: $(tail -n 8 "$TMP_DIR/list.err" | tr '\n' ' ')"
    return 1
  fi
  if ! grep -Fq "$MACHINE_NAME" "$TMP_DIR/list.json"; then
    fail_check "machine list --output json did not include $MACHINE_NAME"
    return 1
  fi
  if ! "$SOMEWHERE_BIN" machine inspect "$TARGET" >"$TMP_DIR/inspect.out" 2>"$TMP_DIR/inspect.err"; then
    fail_check "machine inspect failed: $(tail -n 8 "$TMP_DIR/inspect.err" | tr '\n' ' ')"
    return 1
  fi
  if ! grep -Fq "$MACHINE_NAME" "$TMP_DIR/inspect.out"; then
    fail_check "machine inspect output did not mention $MACHINE_NAME"
    return 1
  fi
  CHECK_DETAIL="listed and inspected $TARGET"
}

check_lifecycle_exec() {
  if ! "$SOMEWHERE_BIN" -q -o table exec --timeout "$TIMEOUT" "$TARGET" -- \
    sh -c 'printf qualify-exec-ok' >"$TMP_DIR/exec.out" 2>"$TMP_DIR/exec.err"; then
    fail_check "exec failed: $(tail -n 8 "$TMP_DIR/exec.err" | tr '\n' ' ')"
    return 1
  fi
  local got
  got="$(cat "$TMP_DIR/exec.out")"
  if [ "$got" != "qualify-exec-ok" ]; then
    fail_check "exec stdout mismatch: got '$got'"
    return 1
  fi
  CHECK_DETAIL="exec returned expected output"
}

check_lifecycle_parallel_exec() {
  local pids=()
  local i=0
  while [ "$i" -lt 5 ]; do
    (
      if "$SOMEWHERE_BIN" -q -o table exec --timeout "$TIMEOUT" "$TARGET" -- \
        sh -c "printf 'par-${i}'" >"$TMP_DIR/par-${i}.out" 2>"$TMP_DIR/par-${i}.err"; then
        echo 0 >"$TMP_DIR/par-${i}.rc"
      else
        echo $? >"$TMP_DIR/par-${i}.rc"
      fi
    ) &
    pids+=("$!")
    i=$((i + 1))
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || true
  done
  i=0
  while [ "$i" -lt 5 ]; do
    if [ "$(cat "$TMP_DIR/par-${i}.rc" 2>/dev/null || echo 1)" != "0" ]; then
      fail_check "parallel exec $i failed: $(tail -n 5 "$TMP_DIR/par-${i}.err" 2>/dev/null | tr '\n' ' ')"
      return 1
    fi
    if [ "$(cat "$TMP_DIR/par-${i}.out" 2>/dev/null || true)" != "par-${i}" ]; then
      fail_check "parallel exec $i output mismatch"
      return 1
    fi
    i=$((i + 1))
  done
  CHECK_DETAIL="5 concurrent execs succeeded"
}

check_lifecycle_nonzero_exit_table() {
  local rc=0
  "$SOMEWHERE_BIN" -q -o table exec --timeout "$TIMEOUT" "$TARGET" -- \
    sh -c 'echo nz-table-out; echo nz-table-err >&2; exit 7' \
    >"$TMP_DIR/nz-table.out" 2>"$TMP_DIR/nz-table.err" || rc=$?
  if [ "$rc" -ne 7 ]; then
    fail_check "table exec expected exit 7, got $rc"
    return 1
  fi
  if ! grep -Fq 'nz-table-out' "$TMP_DIR/nz-table.out" || ! grep -Fq 'nz-table-err' "$TMP_DIR/nz-table.err"; then
    fail_check "table exec did not preserve output on non-zero exit"
    return 1
  fi
  CHECK_DETAIL="exit status 7 propagated with table output"
}

check_lifecycle_nonzero_exit_json() {
  local rc=0
  "$SOMEWHERE_BIN" -q --output json exec --timeout "$TIMEOUT" "$TARGET" -- \
    sh -c 'echo nz-json-out; echo nz-json-err >&2; exit 7' \
    >"$TMP_DIR/nz-json.out" 2>"$TMP_DIR/nz-json.err" || rc=$?
  if [ "$rc" -ne 7 ]; then
    fail_check "--output json exec expected exit 7, got $rc"
    return 1
  fi
  CHECK_DETAIL="exit status 7 propagated with --output json"
}

check_lifecycle_bad_input() {
  local missing="${PROVIDER}/qual-missing-${PREFIX}"
  if "$SOMEWHERE_BIN" -q -o table exec --timeout 15 "$missing" -- true >/dev/null 2>&1; then
    fail_check "exec on nonexistent machine $missing unexpectedly succeeded"
    return 1
  fi
  if ! grep -Fxq "$TARGET" "$MACHINES_FILE" 2>/dev/null; then
    fail_check "primary machine $TARGET is not present; cannot test duplicate create"
    return 1
  fi
  if "$SOMEWHERE_BIN" machine create "$MACHINE_NAME" --instance "$PROVIDER" \
    --no-credentials --no-agent-credentials >/dev/null 2>&1; then
    fail_check "duplicate create of $MACHINE_NAME unexpectedly succeeded"
    return 1
  fi
  CHECK_DETAIL="nonexistent machine and duplicate create refused"
}

check_lifecycle_stop_start() {
  if ! "$SOMEWHERE_BIN" machine stop "$TARGET" >"$TMP_DIR/stop.out" 2>"$TMP_DIR/stop.err"; then
    fail_check "machine stop failed: $(tail -n 8 "$TMP_DIR/stop.err" | tr '\n' ' ')"
    return 1
  fi
  if "$SOMEWHERE_BIN" -q -o table exec --timeout 15 "$TARGET" -- true >/dev/null 2>&1; then
    fail_check "exec succeeded on a stopped machine"
    return 1
  fi
  if ! "$SOMEWHERE_BIN" machine start "$TARGET" >"$TMP_DIR/start.out" 2>"$TMP_DIR/start.err"; then
    fail_check "machine start failed: $(tail -n 8 "$TMP_DIR/start.err" | tr '\n' ' ')"
    return 1
  fi
  if ! "$SOMEWHERE_BIN" -q -o table exec --timeout "$TIMEOUT" "$TARGET" -- \
    sh -c 'printf started-ok' >"$TMP_DIR/started.out" 2>"$TMP_DIR/started.err"; then
    fail_check "exec after start failed: $(tail -n 8 "$TMP_DIR/started.err" | tr '\n' ' ')"
    return 1
  fi
  if [ "$(cat "$TMP_DIR/started.out")" != "started-ok" ]; then
    fail_check "exec after start returned unexpected output"
    return 1
  fi
  CHECK_DETAIL="stop refused exec; start restored exec"
}

check_lifecycle_destroy() {
  local destroy_target="$TARGET"
  if [ "$TIER" != "smoke" ]; then
    local destroy_name="${MACHINE_NAME}-destroy"
    destroy_target="${PROVIDER}/${destroy_name}"
    if ! "$SOMEWHERE_BIN" machine create "$destroy_name" --instance "$PROVIDER" \
      --no-credentials --no-agent-credentials >"$TMP_DIR/destroy-create.out" 2>"$TMP_DIR/destroy-create.err"; then
      fail_check "disposable create failed: $(tail -n 8 "$TMP_DIR/destroy-create.err" | tr '\n' ' ')"
      return 1
    fi
    track_machine "$destroy_target"
  fi
  if ! "$SOMEWHERE_BIN" machine destroy "$destroy_target" --yes --force \
    >"$TMP_DIR/destroy.out" 2>"$TMP_DIR/destroy.err"; then
    fail_check "machine destroy failed: $(tail -n 8 "$TMP_DIR/destroy.err" | tr '\n' ' ')"
    return 1
  fi
  if "$SOMEWHERE_BIN" machine inspect "$destroy_target" >/dev/null 2>&1; then
    track_machine "$destroy_target"
    fail_check "destroyed machine $destroy_target is still inspectable"
    return 1
  fi
  untrack_machine "$destroy_target"
  CHECK_DETAIL="destroyed $destroy_target"
}

# ---------------------------------------------------------------------------
# Tier 2: transfers, spill boundaries and binary framing
# ---------------------------------------------------------------------------

run_transfer_size() {
  local label="$1"
  local bytes="$2"
  local payload="$TMP_DIR/payload-${label}.bin"
  local download="$TMP_DIR/download-${label}.bin"
  local remote="/tmp/sw-qualify-${PREFIX}/${label}.bin"
  if [ "$bytes" -eq 0 ]; then
    : >"$payload"
  else
    dd if=/dev/urandom of="$payload" bs=1024 count=$((bytes / 1024)) 2>/dev/null
  fi
  local up_start up_end down_start down_end
  up_start="$(now_ms)"
  if ! "$SOMEWHERE_BIN" machine cp "$payload" "${TARGET}:${remote}" \
    >"$TMP_DIR/cp-up-${label}.log" 2>&1; then
    fail_check "upload ${label} failed: $(tail -n 8 "$TMP_DIR/cp-up-${label}.log" | tr '\n' ' ')"
    return 1
  fi
  up_end="$(now_ms)"
  down_start="$(now_ms)"
  if ! "$SOMEWHERE_BIN" machine cp "${TARGET}:${remote}" "$download" \
    >"$TMP_DIR/cp-down-${label}.log" 2>&1; then
    fail_check "download ${label} failed: $(tail -n 8 "$TMP_DIR/cp-down-${label}.log" | tr '\n' ' ')"
    return 1
  fi
  down_end="$(now_ms)"
  local expected_hash actual_hash
  expected_hash="$(hash_file "$payload")"
  actual_hash="$(hash_file "$download")"
  if [ -z "$expected_hash" ] || [ "$expected_hash" != "$actual_hash" ]; then
    fail_check "SHA-256 mismatch for ${label}: expected ${expected_hash}, got ${actual_hash}"
    return 1
  fi
  local up_ms down_ms up_mbps down_mbps
  up_ms=$((up_end - up_start))
  down_ms=$((down_end - down_start))
  [ "$up_ms" -lt 1 ] && up_ms=1
  [ "$down_ms" -lt 1 ] && down_ms=1
  up_mbps="$(awk -v b="$bytes" -v ms="$up_ms" 'BEGIN { printf "%.3f", (b/1048576)/(ms/1000) }')"
  down_mbps="$(awk -v b="$bytes" -v ms="$down_ms" 'BEGIN { printf "%.3f", (b/1048576)/(ms/1000) }')"
  CHECK_METRICS="$(printf '{"size_bytes":%s,"upload_mb_per_s":%s,"download_mb_per_s":%s}' \
    "$bytes" "$up_mbps" "$down_mbps")"
  CHECK_DETAIL="sha256=${actual_hash} upload=${up_ms}ms download=${down_ms}ms"
}

check_transfer_size_0b() { run_transfer_size "0b" 0; }
check_transfer_size_100k() { run_transfer_size "100k" 102400; }
check_transfer_size_5m() { run_transfer_size "5m" 5242880; }
check_transfer_size_20m() { run_transfer_size "20m" 20971520; }

check_transfer_replace_file() {
  local stale="$TMP_DIR/replace-stale.bin"
  local fresh="$TMP_DIR/replace-fresh.bin"
  local download="$TMP_DIR/replace-download.bin"
  local remote="/tmp/sw-qualify-${PREFIX}/replace.bin"
  printf 'stale-payload\n' >"$stale"
  dd if=/dev/urandom of="$fresh" bs=1024 count=8 2>/dev/null
  if ! "$SOMEWHERE_BIN" machine cp "$stale" "${TARGET}:${remote}" \
    >"$TMP_DIR/replace-up-stale.log" 2>&1; then
    fail_check "stale upload failed: $(tail -n 8 "$TMP_DIR/replace-up-stale.log" | tr '\n' ' ')"
    return 1
  fi
  if ! "$SOMEWHERE_BIN" machine cp "$fresh" "${TARGET}:${remote}" \
    >"$TMP_DIR/replace-up-fresh.log" 2>&1; then
    fail_check "replace upload failed: $(tail -n 8 "$TMP_DIR/replace-up-fresh.log" | tr '\n' ' ')"
    return 1
  fi
  if ! "$SOMEWHERE_BIN" machine cp "${TARGET}:${remote}" "$download" \
    >"$TMP_DIR/replace-down.log" 2>&1; then
    fail_check "replace download failed: $(tail -n 8 "$TMP_DIR/replace-down.log" | tr '\n' ' ')"
    return 1
  fi
  local fresh_hash stale_hash actual_hash
  fresh_hash="$(hash_file "$fresh")"
  stale_hash="$(hash_file "$stale")"
  actual_hash="$(hash_file "$download")"
  if [ "$actual_hash" != "$fresh_hash" ] || [ "$actual_hash" = "$stale_hash" ]; then
    fail_check "ReplaceFile did not overwrite stale file (got ${actual_hash})"
    return 1
  fi
  CHECK_DETAIL="ReplaceFile overwrote remote path"
}

check_transfer_unicode_paths() {
  local payload="$TMP_DIR/unicode-payload.bin"
  local download="$TMP_DIR/unicode-download.bin"
  local remote="/tmp/sw-qualify-${PREFIX}/nested dir/naïve café-😀.bin"
  printf 'unicode-transfer-payload\n' >"$payload"
  if ! "$SOMEWHERE_BIN" machine cp "$payload" "${TARGET}:${remote}" \
    >"$TMP_DIR/unicode-up.log" 2>&1; then
    fail_check "unicode upload failed: $(tail -n 8 "$TMP_DIR/unicode-up.log" | tr '\n' ' ')"
    return 1
  fi
  if ! "$SOMEWHERE_BIN" machine cp "${TARGET}:${remote}" "$download" \
    >"$TMP_DIR/unicode-down.log" 2>&1; then
    fail_check "unicode download failed: $(tail -n 8 "$TMP_DIR/unicode-down.log" | tr '\n' ' ')"
    return 1
  fi
  if ! cmp -s "$payload" "$download"; then
    fail_check "unicode path round-trip content mismatch"
    return 1
  fi
  CHECK_DETAIL="unicode/space/nested path round-tripped"
}

check_transfer_concurrent_uploads() {
  local pids=()
  local i=0
  while [ "$i" -lt 3 ]; do
    local payload="$TMP_DIR/concurrent-${i}.bin"
    dd if=/dev/urandom of="$payload" bs=1024 count=$(((i + 1) * 64)) 2>/dev/null
    local remote="/tmp/sw-qualify-${PREFIX}/concurrent-${i}.bin"
    (
      if "$SOMEWHERE_BIN" machine cp "$payload" "${TARGET}:${remote}" \
        >"$TMP_DIR/conc-up-${i}.log" 2>&1; then
        echo 0 >"$TMP_DIR/conc-${i}.rc"
      else
        echo $? >"$TMP_DIR/conc-${i}.rc"
      fi
    ) &
    pids+=("$!")
    i=$((i + 1))
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || true
  done
  i=0
  while [ "$i" -lt 3 ]; do
    if [ "$(cat "$TMP_DIR/conc-${i}.rc" 2>/dev/null || echo 1)" != "0" ]; then
      fail_check "concurrent upload $i failed: $(tail -n 8 "$TMP_DIR/conc-up-${i}.log" 2>/dev/null | tr '\n' ' ')"
      return 1
    fi
    local payload="$TMP_DIR/concurrent-${i}.bin"
    local download="$TMP_DIR/concurrent-down-${i}.bin"
    local remote="/tmp/sw-qualify-${PREFIX}/concurrent-${i}.bin"
    if ! "$SOMEWHERE_BIN" machine cp "${TARGET}:${remote}" "$download" \
      >"$TMP_DIR/conc-down-${i}.log" 2>&1; then
      fail_check "concurrent download $i failed: $(tail -n 8 "$TMP_DIR/conc-down-${i}.log" | tr '\n' ' ')"
      return 1
    fi
    if ! cmp -s "$payload" "$download"; then
      fail_check "concurrent upload $i content mismatch"
      return 1
    fi
    i=$((i + 1))
  done
  CHECK_DETAIL="3 concurrent uploads matched SHA-256"
}

run_spill_boundary() {
  local n="$1"
  local out="$TMP_DIR/spill-${n}.out"
  local err="$TMP_DIR/spill-${n}.err"
  local script="head -c $n /dev/zero | tr '\\000' O; head -c $n /dev/zero | tr '\\000' E >&2"
  if ! "$SOMEWHERE_BIN" -q -o table exec --timeout "$TIMEOUT" "$TARGET" -- \
    sh -c "$script" >"$out" 2>"$err"; then
    fail_check "spill exec ${n} failed: $(tail -n 8 "$err" | tr '\n' ' ')"
    return 1
  fi
  local out_bytes err_bytes bad_out bad_err
  out_bytes="$(wc -c <"$out" | tr -d '[:space:]')"
  err_bytes="$(wc -c <"$err" | tr -d '[:space:]')"
  if [ "$out_bytes" -ne "$n" ]; then
    fail_check "stdout expected ${n} B, got ${out_bytes} B"
    return 1
  fi
  if [ "$err_bytes" -ne "$n" ]; then
    fail_check "stderr expected ${n} B, got ${err_bytes} B"
    return 1
  fi
  bad_out="$(tr -d 'O' <"$out" | wc -c | tr -d '[:space:]')"
  bad_err="$(tr -d 'E' <"$err" | wc -c | tr -d '[:space:]')"
  if [ "$bad_out" -ne 0 ] || [ "$bad_err" -ne 0 ]; then
    fail_check "spill content mismatch at ${n} B"
    return 1
  fi
  CHECK_METRICS="$(printf '{"bytes":%s}' "$n")"
  CHECK_DETAIL="preserved ${n} B on each stream"
}

check_spill_boundary_2047() { run_spill_boundary 2047; }
check_spill_boundary_2048() { run_spill_boundary 2048; }
check_spill_boundary_2049() { run_spill_boundary 2049; }
check_spill_large_512k() { run_spill_boundary 524288; }
check_spill_large_2_5m() { run_spill_boundary 2621440; }

check_spill_stream_separation() {
  local out="$TMP_DIR/stream-sep.out"
  local err="$TMP_DIR/stream-sep.err"
  local script="printf 'OUT-MARKER-ONLY\\n'; printf 'ERR-MARKER-ONLY\\n' >&2"
  if ! "$SOMEWHERE_BIN" -q -o table exec --timeout "$TIMEOUT" "$TARGET" -- \
    sh -c "$script" >"$out" 2>"$err"; then
    fail_check "stream separation exec failed: $(tail -n 8 "$err" | tr '\n' ' ')"
    return 1
  fi
  if ! grep -Fq 'OUT-MARKER-ONLY' "$out" || grep -Fq 'ERR-MARKER-ONLY' "$out"; then
    fail_check "stdout stream contained wrong markers"
    return 1
  fi
  if ! grep -Fq 'ERR-MARKER-ONLY' "$err" || grep -Fq 'OUT-MARKER-ONLY' "$err"; then
    fail_check "stderr stream contained wrong markers"
    return 1
  fi
  CHECK_DETAIL="stdout and stderr remained separate"
}

check_spill_binary_non_utf8() {
  local out="$TMP_DIR/binary-exec.out"
  local err="$TMP_DIR/binary-exec.err"
  local script="printf '\\000\\001\\377\\376BIN\\000END'"
  if ! "$SOMEWHERE_BIN" -q -o table exec --timeout "$TIMEOUT" "$TARGET" -- \
    sh -c "$script" >"$out" 2>"$err"; then
    fail_check "binary exec failed: $(tail -n 8 "$err" | tr '\n' ' ')"
    return 1
  fi
  local out_bytes
  out_bytes="$(wc -c <"$out" | tr -d '[:space:]')"
  if [ "$out_bytes" -eq 0 ]; then
    fail_check "binary non-UTF-8 stdout was empty"
    return 1
  fi
  if ! validate_utf8 "$out"; then
    fail_check "binary non-UTF-8 stdout was not valid UTF-8 ($out_bytes B)"
    return 1
  fi
  CHECK_DETAIL="binary non-UTF-8 exec exited 0 with ${out_bytes} B valid UTF-8 stdout"
}

# ---------------------------------------------------------------------------
# Tier 3: servers, forwarding and previews
# ---------------------------------------------------------------------------

check_server_http_forward() {
  HTTP_SERVER_READY=0
  local guest_port=$((20000 + ($$ % 20000)))
  local local_port
  local_port="$(pick_free_port)"
  local http_dir="/tmp/sw-qualify-${PREFIX}/http"
  local start_script="py=\$(command -v python3 || command -v python || true)
if [ -z \"\$py\" ]; then exit 42; fi
mkdir -p '$http_dir'
printf 'qualify-http-ok' > '$http_dir/index.html'
cd '$http_dir'
\"\$py\" -m http.server $guest_port --bind 0.0.0.0 </dev/null >'$http_dir/server.log' 2>&1 &
echo \$! > '$http_dir/server.pid'"
  local start_rc=0
  "$SOMEWHERE_BIN" -q -o table exec --timeout 60 "$TARGET" -- \
    sh -c "$start_script" >"$TMP_DIR/http-start.out" 2>"$TMP_DIR/http-start.err" || start_rc=$?
  if [ "$start_rc" -eq 42 ]; then
    mark_skip "python is not installed on the guest"
    return 77
  fi
  if [ "$start_rc" -ne 0 ]; then
    fail_check "starting Python HTTP server failed: $(tail -n 8 "$TMP_DIR/http-start.err" | tr '\n' ' ')"
    return 1
  fi
  "$SOMEWHERE_BIN" machine forward "$TARGET" "$guest_port" --listen-port "$local_port" \
    >"$TMP_DIR/forward.log" 2>&1 &
  local forward_pid=$!
  printf '%s\n' "$forward_pid" >>"$FORWARD_PIDS_FILE"
  local ready=0 i=0 body=""
  while [ "$i" -lt 60 ]; do
    if body="$(curl -fsS --max-time 2 "http://127.0.0.1:${local_port}/" 2>/dev/null)" \
      && [ "$body" = "qualify-http-ok" ]; then
      ready=1
      break
    fi
    if ! kill -0 "$forward_pid" 2>/dev/null; then
      break
    fi
    sleep 1
    i=$((i + 1))
  done
  if [ "$ready" -ne 1 ]; then
    fail_check "forwarded HTTP not ready on 127.0.0.1:${local_port}: $(tail -n 8 "$TMP_DIR/forward.log" | tr '\n' ' ')"
    return 1
  fi
  local pids=()
  i=0
  while [ "$i" -lt 10 ]; do
    (
      if curl -fsS --max-time 5 "http://127.0.0.1:${local_port}/" \
        >"$TMP_DIR/curl-${i}.out" 2>"$TMP_DIR/curl-${i}.err"; then
        echo 0 >"$TMP_DIR/curl-${i}.rc"
      else
        echo $? >"$TMP_DIR/curl-${i}.rc"
      fi
    ) &
    pids+=("$!")
    i=$((i + 1))
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || true
  done
  i=0
  while [ "$i" -lt 10 ]; do
    if [ "$(cat "$TMP_DIR/curl-${i}.rc" 2>/dev/null || echo 1)" != "0" ]; then
      fail_check "concurrent curl $i failed: $(tail -n 5 "$TMP_DIR/curl-${i}.err" 2>/dev/null | tr '\n' ' ')"
      return 1
    fi
    if [ "$(cat "$TMP_DIR/curl-${i}.out" 2>/dev/null || true)" != "qualify-http-ok" ]; then
      fail_check "concurrent curl $i returned unexpected body"
      return 1
    fi
    i=$((i + 1))
  done
  kill -TERM "$forward_pid" 2>/dev/null || true
  wait "$forward_pid" 2>/dev/null || true
  local released=0
  i=0
  while [ "$i" -lt 10 ]; do
    if ! curl -fsS --max-time 1 "http://127.0.0.1:${local_port}/" >/dev/null 2>&1; then
      released=1
      break
    fi
    sleep 1
    i=$((i + 1))
  done
  if [ "$released" -ne 1 ]; then
    fail_check "forward port ${local_port} still served after cancel"
    return 1
  fi
  HTTP_GUEST_PORT="$guest_port"
  HTTP_SERVER_READY=1
  CHECK_DETAIL="10 concurrent curls through forward; port released on cancel"
}

check_server_preview_url() {
  if [ "$HTTP_SERVER_READY" -ne 1 ]; then
    mark_skip "HTTP server from server.http_forward is not running"
    return 77
  fi
  local url="" body=""
  url="$("$SOMEWHERE_BIN" machine url "$TARGET" --port "$HTTP_GUEST_PORT" --wait 30s \
    2>"$TMP_DIR/url.err" | tail -n 1 | tr -d '\r')" || url=""
  if [ -n "$url" ]; then
    body="$(curl -fsS --max-time 20 "$url" 2>"$TMP_DIR/url-curl.err")" || body=""
  fi
  if [ "$body" != "qualify-http-ok" ]; then
    local token_url=""
    token_url="$("$SOMEWHERE_BIN" machine url "$TARGET" --port "$HTTP_GUEST_PORT" --token --wait 30s \
      2>"$TMP_DIR/url-token.err" | tail -n 1 | tr -d '\r')" || token_url=""
    if [ -n "$token_url" ]; then
      body="$(curl -fsS --max-time 20 "$token_url" 2>"$TMP_DIR/url-token-curl.err")" || body=""
      url="$token_url"
    fi
  fi
  if [ "$body" != "qualify-http-ok" ]; then
    fail_check "preview URL did not serve expected body (url=${url:-<empty>}): $(tail -n 8 "$TMP_DIR/url.err" 2>/dev/null | tr '\n' ' ')"
    return 1
  fi
  "$SOMEWHERE_BIN" -q -o table exec --timeout 30 "$TARGET" -- \
    sh -c "kill \$(cat '/tmp/sw-qualify-${PREFIX}/http/server.pid') 2>/dev/null || true" \
    >/dev/null 2>&1 || true
  HTTP_SERVER_READY=0
  CHECK_DETAIL="preview URL served HTTP 200"
}

check_server_vite_dev() {
  local pm=""
  pm="$("$SOMEWHERE_BIN" -q -o table exec --timeout 30 "$TARGET" -- \
    sh -c 'for c in bun npm; do if command -v "$c" >/dev/null 2>&1; then echo "$c"; exit 0; fi; done; exit 1' \
    2>/dev/null)" || pm=""
  if [ -z "$pm" ]; then
    mark_skip "node/npm/bun is not available on the guest"
    return 77
  fi
  local vdir="/tmp/sw-qualify-${PREFIX}/vite"
  printf '<!doctype html><title>qualify</title><div id="app">qualify-vite-ok</div><script type="module" src="/main.js"></script>\n' \
    >"$TMP_DIR/vite-index.html"
  printf "document.getElementById('app').textContent = 'qualify-vite-ok';\n" >"$TMP_DIR/vite-main.js"
  printf '{"name":"qualify-vite","private":true,"version":"0.0.0","type":"module"}\n' >"$TMP_DIR/vite-package.json"
  if ! "$SOMEWHERE_BIN" machine cp "$TMP_DIR/vite-index.html" "${TARGET}:${vdir}/index.html" >/dev/null 2>&1 \
    || ! "$SOMEWHERE_BIN" machine cp "$TMP_DIR/vite-main.js" "${TARGET}:${vdir}/main.js" >/dev/null 2>&1 \
    || ! "$SOMEWHERE_BIN" machine cp "$TMP_DIR/vite-package.json" "${TARGET}:${vdir}/package.json" >/dev/null 2>&1; then
    fail_check "uploading Vite fixture failed"
    return 1
  fi
  local install_cmd start_cmd port
  port=$((21000 + ($$ % 20000)))
  if [ "$pm" = "bun" ]; then
    install_cmd="bun add -d vite"
    start_cmd="bun x vite --host 0.0.0.0 --port $port"
  else
    install_cmd="npm install --no-audit --no-fund vite"
    start_cmd="./node_modules/.bin/vite --host 0.0.0.0 --port $port"
  fi
  if ! "$SOMEWHERE_BIN" -q -o table exec --timeout 300 "$TARGET" -- \
    sh -c "cd '$vdir' && $install_cmd" >"$TMP_DIR/vite-install.log" 2>&1; then
    fail_check "Vite install failed: $(tail -n 8 "$TMP_DIR/vite-install.log" | tr '\n' ' ')"
    return 1
  fi
  if ! "$SOMEWHERE_BIN" -q -o table exec --timeout 60 "$TARGET" -- \
    sh -c "cd '$vdir' && ($start_cmd </dev/null >'$vdir/vite.log' 2>&1 & echo \$! >'$vdir/vite.pid')" \
    >"$TMP_DIR/vite-start.log" 2>&1; then
    fail_check "Vite start failed: $(tail -n 8 "$TMP_DIR/vite-start.log" | tr '\n' ' ')"
    return 1
  fi
  local poll_script="i=0; while [ \$i -lt 45 ]; do body=\$(curl -fsS --max-time 2 http://127.0.0.1:$port/ 2>/dev/null || true); case \"\$body\" in *qualify-vite-ok*) exit 0;; esac; i=\$((i+1)); sleep 2; done; cat '$vdir/vite.log' >&2; exit 1"
  if ! "$SOMEWHERE_BIN" -q -o table exec --timeout 120 "$TARGET" -- \
    sh -c "$poll_script" >"$TMP_DIR/vite-poll.log" 2>&1; then
    fail_check "Vite dev server did not serve marker: $(tail -n 8 "$TMP_DIR/vite-poll.log" | tr '\n' ' ')"
    return 1
  fi
  "$SOMEWHERE_BIN" -q -o table exec --timeout 30 "$TARGET" -- \
    sh -c "kill \$(cat '$vdir/vite.pid') 2>/dev/null || true" >/dev/null 2>&1 || true
  CHECK_DETAIL="Vite dev server served marker via $pm"
}

# ---------------------------------------------------------------------------
# Tier 4: real project workflows
# ---------------------------------------------------------------------------

dev_git_init() {
  local dir="$1"
  git -C "$dir" init -q
  git -C "$dir" config user.email "qualify@local"
  git -C "$dir" config user.name "Qualify"
  git -C "$dir" add -A
  git -C "$dir" commit -q -m "qualify fixture"
}

check_dev_rust_sync_mtime() {
  local repo="$TMP_DIR/rust-repo"
  mkdir -p "$repo/src"
  cat >"$repo/Cargo.toml" <<'EOF'
[package]
name = "qualify-crate"
version = "0.1.0"
edition = "2021"
EOF
  cat >"$repo/src/lib.rs" <<'EOF'
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds() {
        assert_eq!(add(2, 2), 4);
    }
}
EOF
  printf 'remove-me\n' >"$repo/extra.txt"
  dev_git_init "$repo"
  local name="${PREFIX}-dev-rust"
  local target="${PROVIDER}/${name}"
  local guest_dir="/tmp/sw-qualify-${PREFIX}/rust"
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev up --provider "$PROVIDER" --name "$name" \
    --repo-dir "$guest_dir" --destroy-on-error --no-reuse) >"$TMP_DIR/dev-rust-up.log" 2>&1; then
    fail_check "sw dev up failed: $(tail -n 10 "$TMP_DIR/dev-rust-up.log" | tr '\n' ' ')"
    return 1
  fi
  track_machine "$target"
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev run --timeout 300 -- cargo test) \
    >"$TMP_DIR/dev-rust-test1.log" 2>&1; then
    fail_check "initial cargo test failed: $(tail -n 15 "$TMP_DIR/dev-rust-test1.log" | tr '\n' ' ')"
    return 1
  fi
  if ! grep -q 'test result: ok' "$TMP_DIR/dev-rust-test1.log"; then
    fail_check "initial cargo test did not report ok: $(tail -n 15 "$TMP_DIR/dev-rust-test1.log" | tr '\n' ' ')"
    return 1
  fi
  cat >"$repo/src/lib.rs" <<'EOF'
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds() {
        assert_eq!(add(2, 2), 5);
    }
}
EOF
  rm -f "$repo/extra.txt"
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev sync) >"$TMP_DIR/dev-rust-sync.log" 2>&1; then
    fail_check "sw dev sync failed: $(tail -n 10 "$TMP_DIR/dev-rust-sync.log" | tr '\n' ' ')"
    return 1
  fi
  if (cd "$repo" && "$SOMEWHERE_BIN" dev exec --timeout 300 -- cargo test) \
    >"$TMP_DIR/dev-rust-test2.log" 2>&1; then
    fail_check "cargo test passed after editing it to fail; sync likely skipped recompilation (mtime=0 regression)"
    return 1
  fi
  if ! grep -Eq 'FAILED|assertion.*failed|test result: FAILED' "$TMP_DIR/dev-rust-test2.log"; then
    fail_check "cargo test failed without expected assertion output: $(tail -n 15 "$TMP_DIR/dev-rust-test2.log" | tr '\n' ' ')"
    return 1
  fi
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev exec --timeout 60 -- sh -c 'test ! -e extra.txt') \
    >"$TMP_DIR/dev-rust-deleted.log" 2>&1; then
    fail_check "deleted file still present after sw dev sync"
    return 1
  fi
  CHECK_DETAIL="sync recompiled edited test failure and removed deleted file"
}

write_static_server() {
  local path="$1"
  cat >"$path" <<'JS'
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, resolve } from 'node:path';

const rootArg = process.argv[2] || '.';
const port = Number(process.argv[3] || 30000);
const root = resolve(rootArg);
const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
};

createServer(async (req, res) => {
  try {
    let pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
    if (pathname.endsWith('/')) pathname += 'index.html';
    const file = normalize(join(root, pathname));
    if (!file.startsWith(root)) {
      res.writeHead(403);
      res.end('forbidden');
      return;
    }
    const body = await readFile(file);
    res.writeHead(200, { 'content-type': types[extname(file)] || 'application/octet-stream' });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end('not found');
  }
}).listen(port, '0.0.0.0');
JS
}

check_dev_web_project_http() {
  local repo="$TMP_DIR/web-repo"
  mkdir -p "$repo"
  local project_kind="fixture"
  if [ -n "$PROJECT_DIR" ]; then
    if [ ! -d "$PROJECT_DIR" ]; then
      fail_check "project directory not found: $PROJECT_DIR"
      return 1
    fi
    project_kind="project"
    if ! (cd "$PROJECT_DIR" && tar --exclude .git --exclude node_modules \
      --exclude target --exclude dist --exclude build -cf - .) | tar -C "$repo" -xf -; then
      fail_check "copying project directory failed: $PROJECT_DIR"
      return 1
    fi
  else
    cat >"$repo/package.json" <<'EOF'
{
  "name": "qualify-web",
  "private": true,
  "version": "0.0.0",
  "type": "module",
  "scripts": {
    "build": "node build.mjs"
  }
}
EOF
    cat >"$repo/build.mjs" <<'EOF'
import { mkdirSync, writeFileSync } from 'node:fs';
mkdirSync('dist', { recursive: true });
writeFileSync('dist/index.html', '<!doctype html><title>qualify</title><h1>qualify-web-ok</h1>\n');
EOF
  fi
  dev_git_init "$repo"
  local name="${PREFIX}-dev-web"
  local target="${PROVIDER}/${name}"
  local guest_dir="/tmp/sw-qualify-${PREFIX}/web"
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev up --provider "$PROVIDER" --name "$name" \
    --repo-dir "$guest_dir" --destroy-on-error --no-reuse) >"$TMP_DIR/dev-web-up.log" 2>&1; then
    fail_check "sw dev up failed: $(tail -n 10 "$TMP_DIR/dev-web-up.log" | tr '\n' ' ')"
    return 1
  fi
  track_machine "$target"
  WEB_REPO="$repo"
  WEB_REPO_DIR="$guest_dir"
  WEB_NAME="$name"
  WEB_TARGET="$target"
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev exec --timeout 30 -- sh -c 'command -v node >/dev/null 2>&1') \
    >"$TMP_DIR/dev-web-node.log" 2>&1; then
    mark_skip "node is not installed on the guest; sandbox $target remains tracked for cleanup"
    return 77
  fi
  local install_script='if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; elif [ -f bun.lock ] || [ -f bun.lockb ]; then bun install; elif [ -f pnpm-lock.yaml ]; then pnpm install; elif [ -f package.json ]; then if command -v npm >/dev/null 2>&1; then npm install --no-audit --no-fund; elif command -v bun >/dev/null 2>&1; then bun install; else exit 0; fi; fi'
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev exec --timeout 600 -- sh -c "$install_script") \
    >"$TMP_DIR/dev-web-install.log" 2>&1; then
    fail_check "web project install failed: $(tail -n 12 "$TMP_DIR/dev-web-install.log" | tr '\n' ' ')"
    return 1
  fi
  local build_script='if [ -f package.json ] && grep -q "\"build\"" package.json; then if [ -f bun.lock ] || [ -f bun.lockb ]; then bun run build; elif command -v npm >/dev/null 2>&1; then npm run build; elif command -v bun >/dev/null 2>&1; then bun run build; else exit 1; fi; fi'
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev exec --timeout 600 -- sh -c "$build_script") \
    >"$TMP_DIR/dev-web-build.log" 2>&1; then
    fail_check "web project build failed: $(tail -n 12 "$TMP_DIR/dev-web-build.log" | tr '\n' ' ')"
    return 1
  fi
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev exec --timeout 60 -- \
    sh -c 'for d in dist build .; do if [ -f "$d/index.html" ]; then cd "$d" && pwd; exit 0; fi; done; exit 1') \
    >"$TMP_DIR/dev-web-serve-dir.out" 2>"$TMP_DIR/dev-web-serve-dir.err"; then
    fail_check "no index.html found after build: $(tail -n 8 "$TMP_DIR/dev-web-serve-dir.err" | tr '\n' ' ')"
    return 1
  fi
  local serve_dir
  serve_dir="$(tail -n 1 "$TMP_DIR/dev-web-serve-dir.out" | tr -d '\r')"
  write_static_server "$TMP_DIR/static-server.mjs"
  if ! "$SOMEWHERE_BIN" machine cp "$TMP_DIR/static-server.mjs" \
    "${target}:/tmp/sw-qualify-${PREFIX}/static-server.mjs" >/dev/null 2>&1; then
    fail_check "uploading static server helper failed"
    return 1
  fi
  local port=$((22000 + ($$ % 20000)))
  local start_script="(node '/tmp/sw-qualify-${PREFIX}/static-server.mjs' '$serve_dir' $port </dev/null >'/tmp/sw-qualify-${PREFIX}/web-server.log' 2>&1 & echo \$! >'/tmp/sw-qualify-${PREFIX}/web-server.pid')"
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev exec --timeout 60 -- sh -c "$start_script") \
    >"$TMP_DIR/dev-web-start.log" 2>&1; then
    fail_check "starting static server failed: $(tail -n 8 "$TMP_DIR/dev-web-start.log" | tr '\n' ' ')"
    return 1
  fi
  local poll_script="i=0; while [ \$i -lt 30 ]; do code=\$(curl -sS -o '/tmp/sw-qualify-${PREFIX}/web-body' -w '%{http_code}' --max-time 2 http://127.0.0.1:${port}/ 2>/dev/null || echo 000); if [ \"\$code\" = \"200\" ]; then exit 0; fi; i=\$((i+1)); sleep 1; done; cat '/tmp/sw-qualify-${PREFIX}/web-server.log' >&2; exit 1"
  if ! (cd "$repo" && "$SOMEWHERE_BIN" dev exec --timeout 90 -- sh -c "$poll_script") \
    >"$TMP_DIR/dev-web-poll.log" 2>&1; then
    fail_check "web server did not return HTTP 200: $(tail -n 8 "$TMP_DIR/dev-web-poll.log" | tr '\n' ' ')"
    return 1
  fi
  if [ "$project_kind" = "fixture" ]; then
    if ! (cd "$repo" && "$SOMEWHERE_BIN" dev exec --timeout 30 -- \
      sh -c "grep -q 'qualify-web-ok' '/tmp/sw-qualify-${PREFIX}/web-body'") >/dev/null 2>&1; then
      fail_check "fixture web build did not serve expected marker"
      return 1
    fi
  fi
  (cd "$repo" && "$SOMEWHERE_BIN" dev exec --timeout 30 -- \
    sh -c "kill \$(cat '/tmp/sw-qualify-${PREFIX}/web-server.pid') 2>/dev/null || true") >/dev/null 2>&1 || true
  CHECK_DETAIL="install/build ok; HTTP 200 from ${serve_dir}"
}

check_dev_down_up_destroy() {
  if [ -z "$WEB_NAME" ] || [ -z "$WEB_REPO" ]; then
    mark_skip "web project dev sandbox was not created"
    return 77
  fi
  if ! (cd "$WEB_REPO" && "$SOMEWHERE_BIN" dev down) >"$TMP_DIR/dev-down.log" 2>&1; then
    fail_check "sw dev down (release) failed: $(tail -n 10 "$TMP_DIR/dev-down.log" | tr '\n' ' ')"
    return 1
  fi
  if ! (cd "$WEB_REPO" && "$SOMEWHERE_BIN" dev up --provider "$PROVIDER" \
    --name "$WEB_NAME" --repo-dir "$WEB_REPO_DIR" --destroy-on-error) >"$TMP_DIR/dev-reup.log" 2>&1; then
    fail_check "sw dev up (reuse) failed: $(tail -n 10 "$TMP_DIR/dev-reup.log" | tr '\n' ' ')"
    return 1
  fi
  track_machine "$WEB_TARGET"
  if ! (cd "$WEB_REPO" && "$SOMEWHERE_BIN" dev status) >"$TMP_DIR/dev-status.log" 2>&1 \
    || ! grep -Fq "$WEB_TARGET" "$TMP_DIR/dev-status.log"; then
    fail_check "sw dev status did not show reused target $WEB_TARGET: $(tail -n 8 "$TMP_DIR/dev-status.log" | tr '\n' ' ')"
    return 1
  fi
  if ! (cd "$WEB_REPO" && "$SOMEWHERE_BIN" dev exec --timeout 60 -- sh -c 'printf reuse-ok') \
    >"$TMP_DIR/dev-reuse-exec.out" 2>"$TMP_DIR/dev-reuse-exec.err"; then
    fail_check "exec on reused sandbox failed: $(tail -n 8 "$TMP_DIR/dev-reuse-exec.err" | tr '\n' ' ')"
    return 1
  fi
  if [ "$(cat "$TMP_DIR/dev-reuse-exec.out")" != "reuse-ok" ]; then
    fail_check "exec on reused sandbox returned unexpected stdout: $(tail -n 8 "$TMP_DIR/dev-reuse-exec.out" | tr '\n' ' ')"
    return 1
  fi
  if ! (cd "$WEB_REPO" && "$SOMEWHERE_BIN" dev down --destroy) >"$TMP_DIR/dev-destroy.log" 2>&1; then
    fail_check "sw dev down --destroy failed: $(tail -n 10 "$TMP_DIR/dev-destroy.log" | tr '\n' ' ')"
    return 1
  fi
  if "$SOMEWHERE_BIN" machine inspect "$WEB_TARGET" >/dev/null 2>&1; then
    track_machine "$WEB_TARGET"
    fail_check "dev sandbox $WEB_TARGET still exists after down --destroy"
    return 1
  fi
  untrack_machine "$WEB_TARGET"
  CHECK_DETAIL="released, reused same target, then destroyed"
}

# ---------------------------------------------------------------------------
# Cleanup, result recording and scorecard
# ---------------------------------------------------------------------------

kill_forward_pids() {
  [ -f "$FORWARD_PIDS_FILE" ] || return 0
  while IFS= read -r pid; do
    [ -n "$pid" ] || continue
    if kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      local i=0
      while [ "$i" -lt 10 ] && kill -0 "$pid" 2>/dev/null; do
        sleep 0.2
        i=$((i + 1))
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
      fi
      wait "$pid" 2>/dev/null || true
    fi
  done <"$FORWARD_PIDS_FILE"
  : >"$FORWARD_PIDS_FILE"
}

cleanup_all() {
  local failed=0
  kill_forward_pids
  if [ -s "$MACHINES_FILE" ]; then
    log "destroying tracked machines..."
    while IFS= read -r target; do
      [ -n "$target" ] || continue
      local attempt=1 destroyed=0
      while [ "$attempt" -le 3 ]; do
        if "$SOMEWHERE_BIN" machine destroy "$target" --yes --force >/dev/null 2>&1; then
          destroyed=1
          break
        fi
        if [ "$attempt" -lt 3 ] && [ "$DESTROY_RETRY_DELAY" -gt 0 ]; then
          sleep "$DESTROY_RETRY_DELAY"
        fi
        attempt=$((attempt + 1))
      done
      if [ "$destroyed" -ne 1 ]; then
        log "error: failed to destroy $target after 3 attempts"
        failed=1
      else
        log "destroyed $target"
      fi
    done <"$MACHINES_FILE"
  fi
  return "$failed"
}

run_check() {
  local id="$1"
  local ctier="$2"
  local desc="$3"
  local fn
  fn="check_$(printf '%s' "$id" | tr '.' '_')"
  CHECK_METRICS="{}"
  CHECK_DETAIL=""
  local start end elapsed rc status
  start="$(now_ms)"
  log "running [$ctier] $id - $desc"
  set +e
  "$fn" >"$TMP_DIR/check-${id}.log" 2>&1
  rc=$?
  set -e
  end="$(now_ms)"
  elapsed=$((end - start))
  if [ "$rc" -eq 0 ]; then
    status="PASS"
  elif [ "$rc" -eq 77 ]; then
    status="SKIP"
  else
    status="FAIL"
    if [ -z "$CHECK_DETAIL" ]; then
      CHECK_DETAIL="check exited with status $rc"
    fi
    local tail_text
    tail_text="$(tail -n 20 "$TMP_DIR/check-${id}.log" 2>/dev/null | tr '\n\r\t' '   ')"
    if [ -n "$tail_text" ]; then
      CHECK_DETAIL="${CHECK_DETAIL} | ${tail_text}"
    fi
  fi
  local detail_field metrics_field
  detail_field="$(sanitize_field "$CHECK_DETAIL")"
  metrics_field="$CHECK_METRICS"
  if [ -z "$metrics_field" ]; then
    metrics_field='{}'
  fi
  case "$metrics_field" in
    \{*\}) ;;
    *) metrics_field='{}' ;;
  esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$id" "$ctier" "$status" "$elapsed" "$metrics_field" "$detail_field" >>"$RESULTS_FILE"
  log "$status $id (${elapsed}ms)${detail_field:+ - $detail_field}"
}

write_scorecard() {
  local cleanup_ok="$1"
  local counts pass fail skip total
  counts="$(awk -F '\t' '{
    if ($3 == "PASS") p++;
    else if ($3 == "FAIL") f++;
    else if ($3 == "SKIP") s++;
  } END { printf "%d %d %d", p + 0, f + 0, s + 0 }' "$RESULTS_FILE")"
  pass="$(printf '%s' "$counts" | awk '{print $1}')"
  fail="$(printf '%s' "$counts" | awk '{print $2}')"
  skip="$(printf '%s' "$counts" | awk '{print $3}')"
  total=$((pass + fail + skip))
  local elapsed_ms elapsed_s result cleanup_label
  elapsed_ms=$(( $(now_ms) - RUN_STARTED_MS ))
  [ "$elapsed_ms" -lt 0 ] && elapsed_ms=0
  elapsed_s="$(awk -v ms="$elapsed_ms" 'BEGIN { printf "%.3f", ms / 1000 }')"
  result="PASS"
  if [ "$INTERRUPTED" -eq 1 ]; then
    result="INTERRUPTED"
  elif [ "$fail" -ne 0 ] || [ "$cleanup_ok" -ne 1 ]; then
    result="FAIL"
  fi
  if [ "$cleanup_ok" -eq 1 ]; then cleanup_label="ok"; else cleanup_label="FAILED"; fi
  {
    printf '# Provider Qualification Scorecard\n\n'
    printf -- '- Provider: `%s`\n' "$PROVIDER"
    printf -- '- Tier: `%s`\n' "$TIER"
    printf -- '- Result: **%s**\n' "$result"
    printf -- '- Elapsed: %ss\n' "$elapsed_s"
    printf -- '- Summary: %s passed, %s failed, %s skipped (%s total)\n' "$pass" "$fail" "$skip" "$total"
    printf -- '- Cleanup: %s\n\n' "$cleanup_label"
    printf '| Status | Check | Tier | Elapsed | Metrics | Detail |\n'
    printf '| --- | --- | --- | ---: | --- | --- |\n'
    while IFS=$'\t' read -r id ctier status ems metrics detail; do
      local md_detail md_metrics
      md_detail="$(printf '%s' "$detail" | sed -e 's/|/\\|/g')"
      md_metrics="$(printf '%s' "$metrics" | sed -e 's/|/\\|/g')"
      printf '| %s | `%s` | %s | %sms | `%s` | %s |\n' \
        "$status" "$id" "$ctier" "$ems" "$md_metrics" "$md_detail"
    done <"$RESULTS_FILE"
  } >"$TMP_DIR/scorecard.md"
  {
    printf '{\n'
    printf '  "provider": "%s",\n' "$(json_escape "$PROVIDER")"
    printf '  "tier": "%s",\n' "$(json_escape "$TIER")"
    printf '  "prefix": "%s",\n' "$(json_escape "$PREFIX")"
    printf '  "started_at": "%s",\n' "$(json_escape "$RUN_STARTED_AT")"
    printf '  "elapsed_seconds": %s,\n' "$elapsed_s"
    printf '  "result": "%s",\n' "$result"
    printf '  "summary": {"pass": %s, "fail": %s, "skip": %s, "total": %s},\n' \
      "$pass" "$fail" "$skip" "$total"
    printf '  "cleanup": {"ok": %s},\n' "$([ "$cleanup_ok" -eq 1 ] && printf true || printf false)"
    printf '  "checks": ['
    local first=1
    while IFS=$'\t' read -r id ctier status ems metrics detail; do
      if [ "$first" -eq 1 ]; then
        printf '\n'
        first=0
      else
        printf ',\n'
      fi
      printf '    {"id": "%s", "tier": "%s", "status": "%s", "elapsed_ms": %s, "metrics": %s, "detail": "%s"}' \
        "$(json_escape "$id")" "$(json_escape "$ctier")" "$status" "$ems" "$metrics" \
        "$(json_escape "$detail")"
    done <"$RESULTS_FILE"
    if [ "$first" -eq 0 ]; then
      printf '\n  '
    fi
    printf ']\n}\n'
  } >"$TMP_DIR/scorecard.json"
  if [ "$OUT_PATH" = "-" ]; then
    cat "$TMP_DIR/scorecard.json"
    cat "$TMP_DIR/scorecard.md" >&2
  else
    if [ -n "$OUT_PATH" ]; then
      local json_path md_path
      case "$OUT_PATH" in
        *.json)
          json_path="$OUT_PATH"
          md_path="${OUT_PATH%.json}.md"
          ;;
        *.md)
          md_path="$OUT_PATH"
          json_path="${OUT_PATH%.md}.json"
          ;;
        *)
          json_path="${OUT_PATH}.json"
          md_path="${OUT_PATH}.md"
          ;;
      esac
      mkdir -p "$(dirname "$json_path")" "$(dirname "$md_path")" 2>/dev/null || true
      cp "$TMP_DIR/scorecard.json" "$json_path"
      cp "$TMP_DIR/scorecard.md" "$md_path"
      log "scorecard written: $json_path and $md_path"
    fi
    cat "$TMP_DIR/scorecard.md"
  fi
}

# shellcheck disable=SC2317,SC2329 # invoked via trap
finalize() {
  local rc=$?
  trap - EXIT INT TERM
  local cleanup_rc=0
  if [ "$CLEANUP_DONE" -ne 1 ]; then
    set +e
    cleanup_all
    cleanup_rc=$?
    set -e
    CLEANUP_DONE=1
  fi
  local cleanup_ok=0
  if [ "$cleanup_rc" -eq 0 ]; then
    cleanup_ok=1
  fi
  set +e
  write_scorecard "$cleanup_ok"
  local write_rc=$?
  set -e
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
  if [ "$rc" -eq 0 ] && [ "$cleanup_rc" -ne 0 ]; then
    rc=1
  fi
  if [ "$rc" -eq 0 ] && [ "$write_rc" -ne 0 ]; then
    rc=1
  fi
  exit "$rc"
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

while [ $# -gt 0 ]; do
  case "$1" in
    --provider)
      PROVIDER="${2:?--provider requires a value}"
      shift 2
      ;;
    --tier)
      TIER="${2:?--tier requires a value}"
      shift 2
      ;;
    --out)
      OUT_PATH="${2:?--out requires a value}"
      shift 2
      ;;
    --project-dir)
      PROJECT_DIR="${2:?--project-dir requires a value}"
      shift 2
      ;;
    --prefix)
      PREFIX="${2:?--prefix requires a value}"
      shift 2
      ;;
    --timeout)
      TIMEOUT="${2:?--timeout requires a value}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --list-checks)
      LIST_CHECKS=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "provider-qualify: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$TIER" in
  smoke|standard|full) ;;
  *)
    echo "provider-qualify: unsupported --tier: $TIER (expected smoke, standard or full)" >&2
    exit 2
    ;;
esac

if [ "$LIST_CHECKS" -eq 1 ]; then
  printf '%-9s %-30s %s\n' "TIER" "CHECK" "DESCRIPTION"
  for entry in "${CHECKS[@]}"; do
    IFS='|' read -r id ctier desc <<<"$entry"
    printf '%-9s %-30s %s\n' "$ctier" "$id" "$desc"
  done
  exit 0
fi

if [ -z "$PROVIDER" ]; then
  echo "provider-qualify: --provider <instance> is required" >&2
  usage >&2
  exit 2
fi

MACHINE_NAME="${PREFIX}"
TARGET="${PROVIDER}/${MACHINE_NAME}"

if [ "$DRY_RUN" -eq 1 ]; then
  printf 'provider=%s tier=%s prefix=%s machine=%s\n' "$PROVIDER" "$TIER" "$PREFIX" "$TARGET"
  for entry in "${CHECKS[@]}"; do
    IFS='|' read -r id ctier desc <<<"$entry"
    if tier_selected "$ctier"; then
      printf '  DRY-RUN [%s] %s - %s\n' "$ctier" "$id" "$desc"
    fi
  done
  exit 0
fi

TMP_DIR="$(mktemp -d)"
MACHINES_FILE="${TMP_DIR}/machines.list"
FORWARD_PIDS_FILE="${TMP_DIR}/forwards.pids"
RESULTS_FILE="${TMP_DIR}/results.tsv"
: >"$MACHINES_FILE"
: >"$FORWARD_PIDS_FILE"
: >"$RESULTS_FILE"
RUN_STARTED_MS="$(now_ms)"
RUN_STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
trap finalize EXIT
trap 'INTERRUPTED=1; exit 130' INT
trap 'INTERRUPTED=1; exit 143' TERM

overall_rc=0
for entry in "${CHECKS[@]}"; do
  IFS='|' read -r id ctier desc <<<"$entry"
  if ! tier_selected "$ctier"; then
    continue
  fi
  run_check "$id" "$ctier" "$desc"
  last_status="$(tail -n 1 "$RESULTS_FILE" | awk -F '\t' '{print $3}')"
  if [ "$last_status" = "FAIL" ]; then
    overall_rc=1
    if [ "$id" = "lifecycle.create" ]; then
      log "lifecycle.create failed; aborting remaining checks"
      break
    fi
  fi
done

log "qualification finished (tier=${TIER}, provider=${PROVIDER})"
exit "$overall_rc"
