#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
qualify="${script_dir}/provider-qualify.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fakebin="${tmp}/bin"
mkdir -p "$fakebin"
cat >"${fakebin}/sw" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
state="${FAKE_SW_STATE:?}"
log="${FAKE_SW_LOG:?}"
printf '%s\n' "$*" >>"$log"

args=("$@")
idx=0
while [ "$idx" -lt "${#args[@]}" ]; do
  case "${args[$idx]}" in
    -q|--quiet|-v|--verbose|--non-interactive|--no-color)
      idx=$((idx + 1))
      ;;
    -o|--output|--context|--backend|--config)
      idx=$((idx + 2))
      ;;
    *)
      break
      ;;
  esac
done
cmd="${args[$idx]:-}"
idx=$((idx + 1))

fail_on="${FAKE_SW_FAIL_ON:-}"
check_fail() {
  if [ -n "$fail_on" ] && [ "$fail_on" = "$1" ]; then
    echo "fake sw: injected failure on $1" >&2
    exit 1
  fi
}

case "$cmd" in
  machine)
    sub="${args[$idx]:-}"
    idx=$((idx + 1))
    case "$sub" in
      create)
        check_fail create
        if [ "${FAKE_SW_INTERRUPT_ON:-}" = "create" ]; then
          kill -TERM "$PPID" 2>/dev/null || true
          exit 130
        fi
        name="${args[$idx]:-}"
        idx=$((idx + 1))
        instance=""
        while [ "$idx" -lt "${#args[@]}" ]; do
          case "${args[$idx]}" in
            --instance)
              instance="${args[$((idx + 1))]:-}"
              idx=$((idx + 2))
              ;;
            --no-credentials|--no-agent-credentials)
              idx=$((idx + 1))
              ;;
            *)
              idx=$((idx + 1))
              ;;
          esac
        done
        [ -n "$name" ] && [ -n "$instance" ]
        target="${instance}/${name}"
        home="${state}/home/${target}"
        if [ -e "$home" ]; then
          echo "fake sw: machine $target already exists" >&2
          exit 1
        fi
        mkdir -p "$home"
        printf 'running\n' >"$home/.fake-state"
        ;;
      list)
        check_fail list
        printf '{"rows":['
        first=1
        for dir in "${state}"/home/*/*; do
          [ -d "$dir" ] || continue
          rel="${dir#"${state}"/home/}"
          if [ "$first" -eq 1 ]; then
            first=0
          else
            printf ','
          fi
          printf '{"key":"%s","current":{"name":"%s"}}' "$rel" "${rel#*/}"
        done
        printf ']}\n'
        ;;
      inspect)
        check_fail inspect
        target="${args[$idx]:-}"
        home="${state}/home/${target}"
        if [ ! -d "$home" ]; then
          echo "fake sw: machine not found: $target" >&2
          exit 1
        fi
        printf 'name: %s\ninstance: %s\n' "${target#*/}" "${target%%/*}"
        ;;
      stop)
        check_fail stop
        target="${args[$idx]:-}"
        home="${state}/home/${target}"
        if [ ! -d "$home" ]; then
          echo "fake sw: machine not found: $target" >&2
          exit 1
        fi
        printf 'stopped\n' >"$home/.fake-state"
        ;;
      start)
        check_fail start
        target="${args[$idx]:-}"
        home="${state}/home/${target}"
        if [ ! -d "$home" ]; then
          echo "fake sw: machine not found: $target" >&2
          exit 1
        fi
        printf 'running\n' >"$home/.fake-state"
        ;;
      destroy)
        target="${args[$idx]:-}"
        [ -n "$target" ] || { echo "fake sw: destroy missing target" >&2; exit 2; }
        if [ "$fail_on" = "destroy-once" ] && [ ! -f "${state}/destroy-failed-once" ]; then
          : >"${state}/destroy-failed-once"
          echo "fake sw: transient destroy failure" >&2
          exit 1
        fi
        check_fail destroy
        home="${state}/home/${target}"
        if [ ! -d "$home" ]; then
          echo "fake sw: machine not found: $target" >&2
          exit 1
        fi
        rm -rf "$home" "${state}/remote/${target}"
        ;;
      cp)
        check_fail cp
        src="${args[$idx]:-}"
        dst="${args[$((idx + 1))]:-}"
        if [ "${dst#*:}" != "$dst" ]; then
          target="${dst%%:*}"
          rpath="${dst#*:}"
          rpath="${rpath#/}"
          mkdir -p "${state}/remote/${target}/files/$(dirname "$rpath")"
          cp "$src" "${state}/remote/${target}/files/${rpath}"
        elif [ "${src#*:}" != "$src" ]; then
          target="${src%%:*}"
          rpath="${src#*:}"
          rpath="${rpath#/}"
          mkdir -p "$(dirname "$dst")"
          cp "${state}/remote/${target}/files/${rpath}" "$dst"
        else
          echo "fake sw: cp needs one remote path" >&2
          exit 2
        fi
        ;;
      *)
        echo "fake sw: unsupported machine subcommand $sub" >&2
        exit 2
        ;;
    esac
    ;;
  exec)
    check_fail exec
    while [ "$idx" -lt "${#args[@]}" ]; do
      case "${args[$idx]}" in
        --timeout|--key|--result-file|--repo|--cwd|--script|--stdin|--tail|--log-file|--max-bytes)
          idx=$((idx + 2))
          ;;
        --)
          idx=$((idx + 1))
          break
          ;;
        -*)
          idx=$((idx + 1))
          ;;
        *)
          break
          ;;
      esac
    done
    target="${args[$idx]:-}"
    idx=$((idx + 1))
    if [ "${args[$idx]:-}" = "--" ]; then
      idx=$((idx + 1))
    fi
    [ -n "$target" ] || { echo "fake sw: exec missing target" >&2; exit 2; }
    home="${state}/home/${target}"
    if [ ! -d "$home" ]; then
      echo "fake sw: machine not found: $target" >&2
      exit 1
    fi
    if [ "$(cat "$home/.fake-state" 2>/dev/null || echo running)" != "running" ]; then
      echo "fake sw: machine $target is stopped" >&2
      exit 1
    fi
    cmdargs=("${args[@]:$idx}")
    cd "$home"
    exec "${cmdargs[@]}"
    ;;
  *)
    echo "fake sw: unsupported command $cmd" >&2
    exit 2
    ;;
esac
FAKE
chmod +x "${fakebin}/sw"

# 1. --list-checks lists every tier and representative check ids.
list_out="$("$qualify" --list-checks)"
printf '%s\n' "$list_out" | grep -q 'lifecycle.create'
printf '%s\n' "$list_out" | grep -q 'transfer.size_20m'
printf '%s\n' "$list_out" | grep -q 'server.http_forward'
printf '%s\n' "$list_out" | grep -q 'dev.rust_sync_mtime'
printf '%s\n' "$list_out" | grep -q 'dev.down_up_destroy'

# 2. --dry-run selects checks by tier and never invokes sw.
export FAKE_SW_STATE="${tmp}/state-dry"
export FAKE_SW_LOG="${tmp}/log-dry"
: >"$FAKE_SW_LOG"
dry_out="$(PATH="${fakebin}:$PATH" "$qualify" --provider boat --tier standard --dry-run)"
printf '%s\n' "$dry_out" | grep -q 'provider=boat tier=standard'
printf '%s\n' "$dry_out" | grep -q 'DRY-RUN \[smoke\] lifecycle.create'
printf '%s\n' "$dry_out" | grep -q 'DRY-RUN \[standard\] server.http_forward'
if printf '%s\n' "$dry_out" | grep -q 'dev.rust_sync_mtime'; then
  echo "dry-run included a full-tier check for standard tier" >&2
  exit 1
fi
if [ -s "$FAKE_SW_LOG" ]; then
  echo "dry-run invoked sw" >&2
  exit 1
fi

# 3. Happy path smoke run passes, writes JSON + Markdown scorecards, and destroys machines.
export FAKE_SW_STATE="${tmp}/state-ok"
export FAKE_SW_LOG="${tmp}/log-ok"
: >"$FAKE_SW_LOG"
PATH="${fakebin}:$PATH" "$qualify" --provider boat --tier smoke --prefix qok \
  --out "${tmp}/score.json" >"${tmp}/ok.out" 2>"${tmp}/ok.err" || {
  cat "${tmp}/ok.out" >&2
  cat "${tmp}/ok.err" >&2
  exit 1
}
[ -s "${tmp}/score.json" ]
[ -s "${tmp}/score.md" ]
jq -e '.provider == "boat" and .tier == "smoke" and .result == "PASS" and .summary.fail == 0 and .summary.pass > 0 and .cleanup.ok == true' \
  "${tmp}/score.json" >/dev/null
grep -q 'PASS' "${tmp}/score.md"
grep -q '^machine create qok --instance boat' "$FAKE_SW_LOG"
grep -q '^machine destroy boat/qok ' "$FAKE_SW_LOG"
[ ! -d "${FAKE_SW_STATE}/home/boat/qok" ]

# 4. Failure path still runs trap cleanup, destroys the machine, and exits non-zero.
# A transient destroy failure makes lifecycle.destroy fail while the machine stays tracked;
# the EXIT trap retries and destroys it.
export FAKE_SW_STATE="${tmp}/state-fail"
export FAKE_SW_LOG="${tmp}/log-fail"
export FAKE_SW_FAIL_ON=destroy-once
: >"$FAKE_SW_LOG"
set +e
PATH="${fakebin}:$PATH" "$qualify" --provider boat --tier smoke --prefix qfail \
  --out "${tmp}/fail.json" >"${tmp}/fail.out" 2>"${tmp}/fail.err"
rc=$?
set -e
[ "$rc" -ne 0 ]
[ -s "${tmp}/fail.json" ]
jq -e '.result == "FAIL" and .summary.fail > 0 and .cleanup.ok == true' "${tmp}/fail.json" >/dev/null
[ "$(grep -c '^machine destroy boat/qfail ' "$FAKE_SW_LOG")" -ge 2 ]
[ ! -d "${FAKE_SW_STATE}/home/boat/qfail" ]
unset FAKE_SW_FAIL_ON

# 5. Cleanup failure is reported in the scorecard and makes the run fail.
export FAKE_SW_STATE="${tmp}/state-cleanup-fail"
export FAKE_SW_LOG="${tmp}/log-cleanup-fail"
export FAKE_SW_FAIL_ON=destroy
export QUALIFY_DESTROY_RETRY_DELAY=0
: >"$FAKE_SW_LOG"
set +e
PATH="${fakebin}:$PATH" "$qualify" --provider boat --tier smoke --prefix qclean \
  --out "${tmp}/cleanup-fail.json" >"${tmp}/cleanup-fail.out" 2>"${tmp}/cleanup-fail.err"
rc=$?
set -e
[ "$rc" -ne 0 ]
jq -e '.cleanup.ok == false and .result == "FAIL"' "${tmp}/cleanup-fail.json" >/dev/null
[ "$(grep -c '^machine destroy boat/qclean ' "$FAKE_SW_LOG")" -ge 3 ]
unset FAKE_SW_FAIL_ON QUALIFY_DESTROY_RETRY_DELAY

# 6. A failed lifecycle.create aborts the run and never touches a colliding machine.
export FAKE_SW_STATE="${tmp}/state-collision"
export FAKE_SW_LOG="${tmp}/log-collision"
: >"$FAKE_SW_LOG"
mkdir -p "${FAKE_SW_STATE}/home/boat/qcol"
printf 'running\n' >"${FAKE_SW_STATE}/home/boat/qcol/.fake-state"
printf 'pre-existing\n' >"${FAKE_SW_STATE}/home/boat/qcol/marker"
set +e
PATH="${fakebin}:$PATH" "$qualify" --provider boat --tier smoke --prefix qcol \
  --out "${tmp}/collision.json" >"${tmp}/collision.out" 2>"${tmp}/collision.err"
rc=$?
set -e
[ "$rc" -ne 0 ]
jq -e '.result == "FAIL" and .summary.fail == 1 and .cleanup.ok == true' "${tmp}/collision.json" >/dev/null
if grep -Eq '^(exec|machine (stop|start|destroy))' "$FAKE_SW_LOG"; then
  echo "failed create still ran lifecycle commands" >&2
  cat "$FAKE_SW_LOG" >&2
  exit 1
fi
[ -f "${FAKE_SW_STATE}/home/boat/qcol/marker" ]

# 7. An interrupted run records verdict INTERRUPTED, never PASS.
export FAKE_SW_STATE="${tmp}/state-int"
export FAKE_SW_LOG="${tmp}/log-int"
export FAKE_SW_INTERRUPT_ON=create
: >"$FAKE_SW_LOG"
set +e
PATH="${fakebin}:$PATH" "$qualify" --provider boat --tier smoke --prefix qint \
  --out "${tmp}/int.json" >"${tmp}/int.out" 2>"${tmp}/int.err"
rc=$?
set -e
unset FAKE_SW_INTERRUPT_ON
[ "$rc" -ne 0 ]
[ -s "${tmp}/int.json" ]
jq -e '.result == "INTERRUPTED"' "${tmp}/int.json" >/dev/null

echo "provider-qualify.sh: ok"
