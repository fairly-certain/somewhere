#!/usr/bin/env bash
# Run `forge provider bench --mode generic` (or `forge provider conform`) across multiple
# configured compute providers in parallel and print a unified summary table.
#
# Examples:
#   cli/scripts/provider-matrix.sh
#   cli/scripts/provider-matrix.sh --providers boat,exe,daytona
#   cli/scripts/provider-matrix.sh --mode conform --providers boat,daytona,e2b
set -euo pipefail

SOMEWHERE_BIN="${SOMEWHERE_BIN:-sw}"
MODE="bench"
BENCH_MODE="generic"
PROVIDERS_CSV=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage:
  provider-matrix.sh [options]

Options:
  --mode <bench|conform>     Action to run per provider (default: bench)
  --bench-mode <mode>        Benchmark mode passed to `forge provider bench` (default: generic)
  --providers <a,b,c>        Comma-separated list of provider instances (default: auto-discover remote ok instances)
  --dry-run                  Print the planned commands without running them
  -h, --help                 Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --mode)
      MODE="${2:?--mode requires a value}"
      shift 2
      ;;
    --bench-mode)
      BENCH_MODE="${2:?--bench-mode requires a value}"
      shift 2
      ;;
    --providers)
      PROVIDERS_CSV="${2:?--providers requires a value}"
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
      echo "provider-matrix: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$MODE" in
  bench|conform) ;;
  *)
    echo "provider-matrix: unsupported --mode: $MODE (expected bench or conform)" >&2
    exit 2
    ;;
esac

PROVIDERS=()
if [ -n "$PROVIDERS_CSV" ]; then
  IFS=',' read -r -a raw_list <<<"$PROVIDERS_CSV"
  for item in "${raw_list[@]}"; do
    trimmed="$(printf '%s' "$item" | tr -d '[:space:]')"
    [ -n "$trimmed" ] && PROVIDERS+=("$trimmed")
  done
else
  # Auto-discover healthy non-local provider instances (skipping duplicate snapshots of the same kind).
  list_out="$("$SOMEWHERE_BIN" provider list 2>/dev/null || true)"
  seen_kinds=" "
  while IFS= read -r line; do
    inst="$(printf '%s\n' "$line" | awk '{print $1}')"
    kind="$(printf '%s\n' "$line" | awk '{print $3}')"
    health="$(printf '%s\n' "$line" | awk '{print $4}')"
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

if [ "${#PROVIDERS[@]}" -eq 0 ]; then
  echo "provider-matrix: no matching providers found (pass --providers boat,exe,...)" >&2
  exit 1
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "mode=${MODE} bench_mode=${BENCH_MODE} providers=${#PROVIDERS[@]}"
  for p in "${PROVIDERS[@]}"; do
    if [ "$MODE" = "bench" ]; then
      printf '  %s: %s provider bench %s --mode %s\n' "$p" "$SOMEWHERE_BIN" "$p" "$BENCH_MODE"
    else
      printf '  %s: %s provider conform %s\n' "$p" "$SOMEWHERE_BIN" "$p"
    fi
  done
  exit 0
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

pids=()
i=0
while [ "$i" -lt "${#PROVIDERS[@]}" ]; do
  p="${PROVIDERS[$i]}"
  log_file="${tmp_dir}/p-${i}.log"
  rc_file="${tmp_dir}/p-${i}.rc"
  (
    set +e
    start_s="$(date +%s)"
    if [ "$MODE" = "bench" ]; then
      "$SOMEWHERE_BIN" provider bench "$p" --mode "$BENCH_MODE" >"$log_file" 2>&1
    else
      "$SOMEWHERE_BIN" provider conform "$p" >"$log_file" 2>&1
    fi
    rc=$?
    end_s="$(date +%s)"
    echo "$rc $((end_s - start_s))" >"$rc_file"
    exit "$rc"
  ) &
  pids+=("$!")
  i=$((i + 1))
done

overall_rc=0
for pid in "${pids[@]}"; do
  if ! wait "$pid"; then
    overall_rc=1
  fi
done

echo ""
echo "=== provider-matrix (${MODE}) ==="
i=0
while [ "$i" -lt "${#PROVIDERS[@]}" ]; do
  p="${PROVIDERS[$i]}"
  rc_line="$(cat "${tmp_dir}/p-${i}.rc" 2>/dev/null || echo "1 0")"
  rc="$(printf '%s' "$rc_line" | awk '{print $1}')"
  dur="$(printf '%s' "$rc_line" | awk '{print $2}')"
  status="PASS"
  if [ "$rc" -ne 0 ]; then
    status="FAIL(${rc})"
  fi
  printf '  %-20s  %-8s  %4ss\n' "$p" "$status" "${dur:-0}"
  if [ "$rc" -ne 0 ]; then
    echo "--- ${p} log tail ---"
    tail -n 30 "${tmp_dir}/p-${i}.log" 2>/dev/null || true
    echo "--- end ${p} ---"
  fi
  i=$((i + 1))
done

exit "$overall_rc"
