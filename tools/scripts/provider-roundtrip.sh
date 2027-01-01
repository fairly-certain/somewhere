#!/usr/bin/env bash
# Opt-in provider round-trip conformance gate for configured compute instances.
#
# Per provider instance this creates a disposable machine, uploads a file with
# ReplaceFile semantics, runs an exec that spills both stdout and stderr past
# 2048 bytes, downloads the file back and verifies its SHA-256, checks routing
# across instances, and always destroys every created machine from an EXIT trap.
set -euo pipefail

SOMEWHERE_BIN="${SOMEWHERE_BIN:-sw}"
PROVIDERS_CSV=""
PREFIX="rt-$$"
TIMEOUT=300
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage:
  provider-roundtrip.sh [options]

Options:
  --providers <a,b,c>   Comma-separated provider instances (default: auto-discover healthy remote instances)
  --prefix <name>       Machine name prefix (default: rt-<pid>)
  --timeout <seconds>   Per-exec timeout in seconds (default: 300)
  --dry-run             Print the planned machines without creating them
  -h, --help            Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --providers)
      PROVIDERS_CSV="${2:?--providers requires a value}"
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
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "provider-roundtrip: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

PROVIDERS=()
if [ -n "$PROVIDERS_CSV" ]; then
  IFS=',' read -r -a raw_list <<<"$PROVIDERS_CSV"
  for item in "${raw_list[@]}"; do
    trimmed="$(printf '%s' "$item" | tr -d '[:space:]')"
    [ -n "$trimmed" ] && PROVIDERS+=("$trimmed")
  done
else
  seen_kinds=" "
  if command -v jq >/dev/null 2>&1; then
    list_json="$("$SOMEWHERE_BIN" provider list --output json 2>/dev/null || true)"
    while IFS=$'\t' read -r inst kind health; do
      case "$inst" in
        ""|local|local\*) continue ;;
      esac
      [ "$health" = "ok" ] || continue
      case "$kind" in
        firecracker|apple|docker) continue ;;
      esac
      case "$seen_kinds" in
        *" ${kind} "*) continue ;;
      esac
      seen_kinds="${seen_kinds}${kind} "
      PROVIDERS+=("$inst")
    done < <(printf '%s' "$list_json" | jq -r '
      (if type == "array" then . else (.rows // []) end)[]
      | [(.key // ""), (.current.kind // ""), (.current.health // "")]
      | @tsv' 2>/dev/null || true)
  else
    list_out="$("$SOMEWHERE_BIN" provider list 2>/dev/null || true)"
    seen_kinds=" "
    while IFS= read -r line; do
      inst="$(printf '%s\n' "$line" | awk '{print $1}')"
      kind="$(printf '%s\n' "$line" | awk '{print $(NF-1)}')"
      health="$(printf '%s\n' "$line" | awk '{print $NF}')"
      case "$inst" in
        ""|INSTANCE|local|local\*) continue ;;
      esac
      [ "$health" = "ok" ] || continue
      case "$kind" in
        firecracker|apple|docker) continue ;;
      esac
      case "$seen_kinds" in
        *" ${kind} "*) continue ;;
      esac
      seen_kinds="${seen_kinds}${kind} "
      PROVIDERS+=("$inst")
    done <<<"$list_out"
  fi
fi

if [ "${#PROVIDERS[@]}" -eq 0 ]; then
  echo "provider-roundtrip: no matching providers found (pass --providers boat,exe,...)" >&2
  exit 1
fi

# Routing needs at least two machines. With one instance, exercise two machines on it.
if [ "${#PROVIDERS[@]}" -eq 1 ]; then
  PROVIDERS+=("${PROVIDERS[0]}")
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "providers=${#PROVIDERS[@]} prefix=${PREFIX} timeout=${TIMEOUT}s"
  i=0
  while [ "$i" -lt "${#PROVIDERS[@]}" ]; do
    printf '  %s: %s machine create %s-%d --instance %s\n' \
      "${PROVIDERS[$i]}" "$SOMEWHERE_BIN" "$PREFIX" "$i" "${PROVIDERS[$i]}"
    i=$((i + 1))
  done
  exit 0
fi

tmp_dir="$(mktemp -d)"
machines_file="${tmp_dir}/machines.list"
: >"$machines_file"
TARGETS=()
TARGET_PROVIDERS=()

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}

destroy_machine() {
  local target="$1"
  local attempt=1
  while [ "$attempt" -le 3 ]; do
    if "$SOMEWHERE_BIN" machine destroy "$target" --yes --force >/dev/null 2>&1; then
      return 0
    fi
    if [ "$attempt" -lt 3 ]; then
      sleep 2
    fi
    attempt=$((attempt + 1))
  done
  return 1
}

# shellcheck disable=SC2317,SC2329 # invoked via trap
cleanup() {
  local rc=$?
  local cleanup_rc=0
  set +e
  if [ -s "$machines_file" ]; then
    echo "provider-roundtrip: destroying test machines..." >&2
    while IFS= read -r target; do
      [ -n "$target" ] || continue
      if ! destroy_machine "$target"; then
        echo "provider-roundtrip: error: failed to destroy $target after 3 attempts" >&2
        cleanup_rc=1
      fi
    done <"$machines_file"
  fi
  rm -rf "$tmp_dir"
  if [ "$rc" -eq 0 ] && [ "$cleanup_rc" -ne 0 ]; then
    exit "$cleanup_rc"
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_quiet() {
  local log="$1"
  shift
  if ! "$@" >"$log" 2>&1; then
    echo "provider-roundtrip: command failed: $*" >&2
    cat "$log" >&2 || true
    return 1
  fi
}

# 1. Create every machine first; record only after create succeeds so we never
# destroy a pre-existing machine if create fails with SW_MACHINE_EXISTS.
i=0
while [ "$i" -lt "${#PROVIDERS[@]}" ]; do
  provider="${PROVIDERS[$i]}"
  name="${PREFIX}-${i}"
  target="${provider}/${name}"
  echo "provider-roundtrip: creating $target" >&2
  run_quiet "${tmp_dir}/create-${i}.log" \
    "$SOMEWHERE_BIN" machine create "$name" --instance "$provider" \
    --no-credentials --no-agent-credentials
  printf '%s\n' "$target" >>"$machines_file"
  TARGETS+=("$target")
  TARGET_PROVIDERS+=("$provider")
  i=$((i + 1))
done

# 2. Per-machine transfer, large exec spill, and download integrity checks.
i=0
while [ "$i" -lt "${#TARGETS[@]}" ]; do
  target="${TARGETS[$i]}"
  provider="${TARGET_PROVIDERS[$i]}"
  echo "provider-roundtrip: exercising $target" >&2

  payload="${tmp_dir}/payload-${i}.bin"
  stale="${tmp_dir}/stale-${i}.bin"
  printf 'stale-%s-%s\n' "$provider" "$i" >"$stale"
  line=0
  while [ "$line" -lt 600 ]; do
    printf 'roundtrip-%s-%s-%04d-abcdefghijklmnopqrstuvwxyz0123456789\n' \
      "$provider" "$i" "$line"
    line=$((line + 1))
  done >"$payload"
  remote_file="/tmp/sw-roundtrip-${PREFIX}-${i}.bin"

  # ReplaceFile: upload a stale file, then replace it at the same remote path.
  run_quiet "${tmp_dir}/cp-stale-${i}.log" \
    "$SOMEWHERE_BIN" machine cp "$stale" "${target}:${remote_file}"
  run_quiet "${tmp_dir}/cp-payload-${i}.log" \
    "$SOMEWHERE_BIN" machine cp "$payload" "${target}:${remote_file}"

  token="${provider}-${i}"
  exec_script="i=0
while [ \"\$i\" -lt 80 ]; do
  printf 'OUT-${token}-%04d-abcdefghijklmnopqrstuvwxyz0123456789\n' \"\$i\"
  printf 'ERR-${token}-%04d-abcdefghijklmnopqrstuvwxyz0123456789\n' \"\$i\" >&2
  i=\$((i+1))
done"
  expected_out="${tmp_dir}/expected-out-${i}"
  expected_err="${tmp_dir}/expected-err-${i}"
  exec_out="${tmp_dir}/exec-out-${i}"
  exec_err="${tmp_dir}/exec-err-${i}"
  sh -c "$exec_script" >"$expected_out" 2>"$expected_err"

  if ! "$SOMEWHERE_BIN" -q -o table exec --timeout "$TIMEOUT" "$target" -- \
      sh -c "$exec_script" >"$exec_out" 2>"$exec_err"; then
    echo "provider-roundtrip: exec failed on $target" >&2
    cat "$exec_err" >&2 || true
    exit 1
  fi
  out_bytes="$(wc -c <"$exec_out" | tr -d '[:space:]')"
  err_bytes="$(wc -c <"$exec_err" | tr -d '[:space:]')"
  if [ "$out_bytes" -le 2048 ] || [ "$err_bytes" -le 2048 ]; then
    echo "provider-roundtrip: expected >2048 B stdout and stderr on $target (got ${out_bytes}/${err_bytes})" >&2
    exit 1
  fi
  if ! cmp -s "$exec_out" "$expected_out"; then
    echo "provider-roundtrip: stdout mismatch on $target (${out_bytes} B)" >&2
    exit 1
  fi
  if ! cmp -s "$exec_err" "$expected_err"; then
    echo "provider-roundtrip: stderr mismatch on $target (${err_bytes} B)" >&2
    exit 1
  fi

  download="${tmp_dir}/download-${i}.bin"
  run_quiet "${tmp_dir}/cp-download-${i}.log" \
    "$SOMEWHERE_BIN" machine cp "${target}:${remote_file}" "$download"
  expected_hash="$(hash_file "$payload")"
  actual_hash="$(hash_file "$download")"
  if [ -z "$expected_hash" ] || [ "$expected_hash" != "$actual_hash" ]; then
    echo "provider-roundtrip: download SHA-256 mismatch on $target (expected ${expected_hash}, got ${actual_hash})" >&2
    exit 1
  fi
  i=$((i + 1))
done

# 3. Multi-instance routing: write a distinct marker on every machine, then read all back.
i=0
while [ "$i" -lt "${#TARGETS[@]}" ]; do
  target="${TARGETS[$i]}"
  marker="route-${TARGET_PROVIDERS[$i]}-${i}-$(printf '%s' "$target" | cksum | awk '{print $1}')"
  run_quiet "${tmp_dir}/route-write-${i}.log" \
    "$SOMEWHERE_BIN" -q -o table exec --timeout "$TIMEOUT" "$target" -- \
    sh -c "printf '%s\\n' '$marker' > .sw-roundtrip-route"
  i=$((i + 1))
done

i=0
while [ "$i" -lt "${#TARGETS[@]}" ]; do
  target="${TARGETS[$i]}"
  expected_marker="route-${TARGET_PROVIDERS[$i]}-${i}-$(printf '%s' "$target" | cksum | awk '{print $1}')"
  actual_marker="$("$SOMEWHERE_BIN" -q -o table exec --timeout "$TIMEOUT" "$target" -- \
    cat .sw-roundtrip-route 2>"${tmp_dir}/route-read-${i}.err")" || {
    echo "provider-roundtrip: routing read failed on $target" >&2
    cat "${tmp_dir}/route-read-${i}.err" >&2 || true
    exit 1
  }
  if [ "$actual_marker" != "$expected_marker" ]; then
    echo "provider-roundtrip: routing mismatch on $target (expected ${expected_marker}, got ${actual_marker})" >&2
    exit 1
  fi
  i=$((i + 1))
done

echo "provider-roundtrip: ok (${#TARGETS[@]} machines across ${#PROVIDERS[@]} provider slots)" >&2
