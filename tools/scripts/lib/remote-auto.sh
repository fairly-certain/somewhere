#!/usr/bin/env bash
# Auto-offload advisor and anti-stampede dispatcher for cli/Makefile (MAYBE_REMOTE_EXEC).
#
# Calls `forge offload advise <target> -o json` with a portable 500ms timeout:
#   - Missing forge, offline daemon, timeout, or invalid JSON -> prints
#     `[exec: local (auto fallback)]` and exits 10 so Make runs locally.
#   - decision=local -> prints `[exec: local (<reason>)]` and exits 10.
#   - decision=ask_approval / needs_approval=true / billing_model=payg / decision=refused ->
#     prints an informative `[exec: local (...)]` line and exits 10 (never spends payg silently).
#   - decision=remote / reuse_bound -> applies randomized sub-second admission jitter and a
#     per-pool anti-stampede lock, re-checks advise if contended, then dispatches remotely.
set -euo pipefail

LOCAL_FALLBACK_RC=10

SOMEWHERE_BIN="${SOMEWHERE_BIN:-sw}"
TIMEOUT_MS="${SOMEWHERE_REMOTE_AUTO_TIMEOUT_MS:-500}"
JITTER_MAX_MS="${SOMEWHERE_REMOTE_AUTO_JITTER_MS:-400}"
LOCK_WAIT_MS="${SOMEWHERE_REMOTE_AUTO_LOCK_WAIT_MS:-30000}"

MAKE_TARGET=""
REMOTE_CMD=""
ENV_FILE=""

usage() {
  cat <<'EOF'
Usage:
  remote-auto.sh --target <make-target> --cmd <remote-cmd> [--env-file <path>] [--forge-bin <bin>]
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      MAKE_TARGET="${2-}"
      shift 2
      ;;
    --cmd)
      REMOTE_CMD="${2-}"
      shift 2
      ;;
    --env-file)
      ENV_FILE="${2-}"
      shift 2
      ;;
    --forge-bin)
      SOMEWHERE_BIN="${2-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "remote-auto: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$MAKE_TARGET" ] || [ -z "$REMOTE_CMD" ]; then
  echo "remote-auto: --target and --cmd are required" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RDEV_SCRIPT="${SOMEWHERE_REMOTE_DEV_SCRIPT:-$SCRIPT_DIR/../remote-dev.sh}"

TMP_FILES=()
ACTIVE_LOCK_DIR=""
LOCK_FD_OPEN=0

# shellcheck disable=SC2329 # invoked by EXIT/INT/TERM/HUP traps.
cleanup() {
  local f
  if [ "$LOCK_FD_OPEN" -eq 1 ]; then
    flock -u 9 2>/dev/null || true
    exec 9>&- 2>/dev/null || true
    LOCK_FD_OPEN=0
  fi
  if [ -n "$ACTIVE_LOCK_DIR" ] && [ -d "$ACTIVE_LOCK_DIR" ]; then
    rm -rf "$ACTIVE_LOCK_DIR" 2>/dev/null || true
    ACTIVE_LOCK_DIR=""
  fi
  for f in ${TMP_FILES[@]+"${TMP_FILES[@]}"}; do
    rm -f "$f" 2>/dev/null || true
  done
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

make_tmp() {
  local f
  f="$(mktemp "${TMPDIR:-/tmp}/forge-remote-auto.XXXXXX")"
  TMP_FILES+=("$f")
  printf '%s' "$f"
}

# Portable sub-second timeout (macOS has no timeout(1) and ast-grep bans it).
run_bounded_ms() {
  local timeout_ms=$1 out_file=$2 err_file=$3
  shift 3
  local max_ticks=$(( (timeout_ms + 19) / 20 ))
  if [ "$max_ticks" -lt 1 ]; then
    max_ticks=1
  fi
  local marker pid watcher status=0
  marker="$(make_tmp)"
  : >"$marker"
  set -m
  "$@" >"$out_file" 2>"$err_file" &
  pid=$!
  set +m
  (
    waited=0
    while [ "$waited" -lt "$max_ticks" ] && kill -0 "$pid" 2>/dev/null; do
      sleep 0.02
      waited=$((waited + 1))
    done
    if kill -0 "$pid" 2>/dev/null; then
      printf 'timeout\n' >"$marker"
      kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
      sleep 0.05
      if kill -0 "$pid" 2>/dev/null; then
        kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
      fi
    fi
  ) &
  watcher=$!
  wait "$pid" 2>/dev/null || status=$?
  kill "$watcher" 2>/dev/null || true
  wait "$watcher" 2>/dev/null || true
  if [ -s "$marker" ]; then
    return 124
  fi
  return "$status"
}

parse_advice_json() {
  local json_file=$1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$json_file" <<'PY' 2>/dev/null || return 1
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
if not isinstance(data, dict):
    sys.exit(1)
def s(v):
    if v is None:
        return ""
    return str(v).replace("\r", " ").replace("\n", " ").strip()
hp = data.get("host_pressure")
band = hp.get("band", "") if isinstance(hp, dict) else ""
pool = data.get("pool") or data.get("account_scope") or ""
vals = [
    s(data.get("decision", "")),
    s(data.get("instance", "")),
    s(data.get("owner", "")),
    s(pool),
    s(data.get("billing_model", "")),
    "1" if data.get("needs_approval") is True else "0",
    s(band),
    s(data.get("reason", "")),
]
for v in vals:
    print(v)
PY
    return 0
  fi
  if command -v jq >/dev/null 2>&1; then
    jq -er '
      def clean: tostring | gsub("[\r\n]+"; " ");
      [
        (.decision // "" | clean),
        (.instance // "" | clean),
        (.owner // "" | clean),
        (.pool // .account_scope // "" | clean),
        (.billing_model // "" | clean),
        (if .needs_approval == true then "1" else "0" end),
        (.host_pressure.band // "" | clean),
        (.reason // "" | clean)
      ] | .[]
    ' "$json_file" 2>/dev/null || return 1
    return 0
  fi
  return 1
}

ADV_DECISION=""
ADV_INSTANCE=""
ADV_OWNER=""
ADV_POOL=""
ADV_BILLING=""
ADV_NEEDS_APPROVAL="0"
ADV_HOST_BAND=""
ADV_REASON=""

query_advise() {
  local out_file err_file parsed rc=0
  out_file="$(make_tmp)"
  err_file="$(make_tmp)"
  run_bounded_ms "$TIMEOUT_MS" "$out_file" "$err_file" "$SOMEWHERE_BIN" offload advise "$MAKE_TARGET" -o json || rc=$?
  if [ "$rc" -ne 0 ] || [ ! -s "$out_file" ]; then
    return 1
  fi
  parsed="$(parse_advice_json "$out_file")" || return 1
  {
    IFS= read -r ADV_DECISION || true
    IFS= read -r ADV_INSTANCE || true
    IFS= read -r ADV_OWNER || true
    IFS= read -r ADV_POOL || true
    IFS= read -r ADV_BILLING || true
    IFS= read -r ADV_NEEDS_APPROVAL || true
    IFS= read -r ADV_HOST_BAND || true
    IFS= read -r ADV_REASON || true
  } <<<"$parsed"
  [ -n "$ADV_DECISION" ]
}

sanitize_key() {
  local raw=$1 cleaned
  cleaned="$(printf '%s' "$raw" | tr '/:' '--' | tr -cd 'A-Za-z0-9._-')"
  if [ -z "$cleaned" ]; then
    cleaned="default"
  fi
  printf '%s' "$cleaned"
}

derive_pool_key() {
  local raw=""
  if [ -n "$ADV_POOL" ]; then
    raw="$ADV_POOL"
  elif [ -n "$ADV_INSTANCE" ]; then
    local base="${ADV_INSTANCE%%/*}"
    case "$base" in
      *-*) raw="${base%%-*}" ;;
      *) raw="$base" ;;
    esac
  elif [ -n "$ADV_OWNER" ]; then
    raw="$ADV_OWNER"
  fi
  sanitize_key "$raw"
}

resolve_lock_dir() {
  if [ -n "${SOMEWHERE_REMOTE_AUTO_LOCK_DIR:-}" ]; then
    if mkdir -p "$SOMEWHERE_REMOTE_AUTO_LOCK_DIR" 2>/dev/null; then
      printf '%s' "$SOMEWHERE_REMOTE_AUTO_LOCK_DIR"
      return 0
    fi
  fi
  local common_dir=""
  common_dir="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
  if [ -z "$common_dir" ]; then
    common_dir="$(git rev-parse --git-common-dir 2>/dev/null || true)"
    if [ -n "$common_dir" ]; then
      case "$common_dir" in
        /*) ;;
        *) common_dir="$(pwd)/$common_dir" ;;
      esac
    fi
  fi
  if [ -n "$common_dir" ]; then
    local candidate="${common_dir}/forge"
    if mkdir -p "$candidate" 2>/dev/null; then
      printf '%s' "$candidate"
      return 0
    fi
  fi
  local fallback="${TMPDIR:-/tmp}/forge-remote-auto-locks"
  mkdir -p "$fallback"
  printf '%s' "$fallback"
}

apply_jitter() {
  local max_ms="$JITTER_MAX_MS"
  if [ "$max_ms" -le 0 ] 2>/dev/null; then
    return 0
  fi
  local jitter_ms=$(( RANDOM % (max_ms + 1) ))
  if [ "$jitter_ms" -gt 0 ]; then
    local jitter_s
    jitter_s="$(awk -v ms="$jitter_ms" 'BEGIN { printf "%.3f", ms / 1000 }')"
    sleep "$jitter_s"
  fi
}

LOCK_CONTENDED=0

acquire_pool_lock() {
  local lock_dir="$1" pool_key="$2"
  LOCK_CONTENDED=0
  if command -v flock >/dev/null 2>&1; then
    local lock_file="${lock_dir}/remote-auto-${pool_key}.lock"
    exec 9>"$lock_file"
    LOCK_FD_OPEN=1
    if ! flock -n 9; then
      LOCK_CONTENDED=1
      local wait_s
      wait_s="$(awk -v ms="$LOCK_WAIT_MS" 'BEGIN { s = int((ms + 999) / 1000); if (s < 1) s = 1; print s }')"
      flock -w "$wait_s" 9
    fi
    return 0
  fi

  local lock_subdir="${lock_dir}/remote-auto-${pool_key}.lockdir"
  local max_ticks=$(( (LOCK_WAIT_MS + 49) / 50 ))
  if [ "$max_ticks" -lt 1 ]; then
    max_ticks=1
  fi
  local ticks=0
  while ! mkdir "$lock_subdir" 2>/dev/null; do
    LOCK_CONTENDED=1
    if [ -f "${lock_subdir}/pid" ]; then
      local holder_pid
      holder_pid="$(cat "${lock_subdir}/pid" 2>/dev/null || true)"
      if [ -n "$holder_pid" ] && ! kill -0 "$holder_pid" 2>/dev/null; then
        rm -rf "$lock_subdir" 2>/dev/null || true
        continue
      fi
    fi
    if [ "$ticks" -ge "$max_ticks" ]; then
      return 1
    fi
    sleep 0.05
    ticks=$((ticks + 1))
  done
  printf '%s\n' "$$" >"${lock_subdir}/pid" 2>/dev/null || true
  ACTIVE_LOCK_DIR="$lock_subdir"
}

release_pool_lock() {
  if [ "$LOCK_FD_OPEN" -eq 1 ]; then
    flock -u 9 2>/dev/null || true
    exec 9>&- 2>/dev/null || true
    LOCK_FD_OPEN=0
  fi
  if [ -n "$ACTIVE_LOCK_DIR" ] && [ -d "$ACTIVE_LOCK_DIR" ]; then
    rm -rf "$ACTIVE_LOCK_DIR" 2>/dev/null || true
    ACTIVE_LOCK_DIR=""
  fi
}

handle_non_remote_decision() {
  case "$ADV_DECISION" in
    local)
      if [ -n "$ADV_REASON" ]; then
        echo "[exec: local (${ADV_REASON})]"
      elif [ "$ADV_HOST_BAND" = "quiet" ]; then
        echo "[exec: local (host quiet)]"
      else
        echo "[exec: local]"
      fi
      return 0
      ;;
    ask_approval)
      echo "[exec: local (approval required; skipping payg${ADV_REASON:+: $ADV_REASON})]"
      return 0
      ;;
    refused)
      echo "[exec: local (remote refused${ADV_REASON:+: $ADV_REASON})]"
      return 0
      ;;
    remote|reuse_bound)
      if [ "$ADV_NEEDS_APPROVAL" = "1" ] || [ "$ADV_BILLING" = "payg" ]; then
        echo "[exec: local (approval required; skipping payg${ADV_REASON:+: $ADV_REASON})]"
        return 0
      fi
      return 1
      ;;
    *)
      echo "[exec: local (auto fallback)]"
      return 0
      ;;
  esac
}

if ! command -v "$SOMEWHERE_BIN" >/dev/null 2>&1; then
  echo "[exec: local (auto fallback)]"
  exit "$LOCAL_FALLBACK_RC"
fi

if ! query_advise; then
  echo "[exec: local (auto fallback)]"
  exit "$LOCAL_FALLBACK_RC"
fi

if handle_non_remote_decision; then
  exit "$LOCAL_FALLBACK_RC"
fi

pool_key="$(derive_pool_key)"
apply_jitter
lock_dir="$(resolve_lock_dir)"
if acquire_pool_lock "$lock_dir" "$pool_key"; then
  if [ "$LOCK_CONTENDED" -eq 1 ]; then
    if ! query_advise; then
      release_pool_lock
      echo "[exec: local (auto fallback)]"
      exit "$LOCAL_FALLBACK_RC"
    fi
    if handle_non_remote_decision; then
      release_pool_lock
      exit "$LOCAL_FALLBACK_RC"
    fi
  fi
fi

validate_remote_env_file() {
  local file="$1"
  awk '
    { sub(/\r$/, "") }
    /^[[:space:]]*$/ || /^[[:space:]]*#/ { next }
    /^(REMOTE_DEV_TARGET|REMOTE_DEV_REPO_DIR|REMOTE_DEV_BASE_SHA|WORKTREE_PATH)='\''[^'\''$`\\]*'\''$/ { next }
    /^(REMOTE_DEV_TARGET|REMOTE_DEV_REPO_DIR|REMOTE_DEV_BASE_SHA|WORKTREE_PATH)="[^"$`\\]*"$/ { next }
    /^(REMOTE_DEV_TARGET|REMOTE_DEV_REPO_DIR|REMOTE_DEV_BASE_SHA|WORKTREE_PATH)=[A-Za-z0-9._\/+-]*$/ { next }
    { exit 1 }
  ' "$file" 2>/dev/null
}

read_remote_dev_target() {
  local file="$1" raw=""
  validate_remote_env_file "$file" || return 1
  raw="$(awk '
    { sub(/\r$/, "") }
    /^REMOTE_DEV_TARGET=/ {
      found = 1
      val = substr($0, 19)
    }
    END {
      if (found) printf "%s", val
      else exit 2
    }
  ' "$file" 2>/dev/null)" || return 0
  case "$raw" in
    "'"*"'")
      raw="${raw#\'}"
      raw="${raw%\'}"
      ;;
    '"'*'"')
      raw="${raw#\"}"
      raw="${raw%\"}"
      ;;
  esac
  if [ -n "$raw" ] && [[ ! "$raw" =~ ^[A-Za-z0-9._/-]+$ ]]; then
    return 1
  fi
  printf '%s' "$raw"
}

bound_target=""
if [ -n "$ENV_FILE" ] && [ -f "$ENV_FILE" ]; then
  bound_target="$(read_remote_dev_target "$ENV_FILE" || true)"
fi

rc=0
if [ "$ADV_DECISION" = "reuse_bound" ] && [ -n "$bound_target" ] && [ -f "$RDEV_SCRIPT" ]; then
  echo "[exec: remote ${ADV_INSTANCE:-$bound_target}]"
  SOMEWHERE_BIN="$SOMEWHERE_BIN" bash "$RDEV_SCRIPT" run -- "$REMOTE_CMD" || rc=$?
else
  echo "[exec: remote ${ADV_INSTANCE:-remote}]"
  "$SOMEWHERE_BIN" offload run "$MAKE_TARGET" --mode auto -- "$REMOTE_CMD" || rc=$?
fi
release_pool_lock

if [ "$rc" -eq "$LOCAL_FALLBACK_RC" ]; then
  exit 1
fi
exit "$rc"
