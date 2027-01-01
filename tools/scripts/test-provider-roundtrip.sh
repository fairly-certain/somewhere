#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
roundtrip="${script_dir}/provider-roundtrip.sh"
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
  provider)
    sub="${args[$idx]:-}"
    if [ "$sub" = "list" ]; then
      check_fail list
      output_json=0
      while [ "$idx" -lt "${#args[@]}" ]; do
        case "${args[$idx]}" in
          --output|-o)
            [ "${args[$((idx + 1))]:-}" = "json" ] && output_json=1
            idx=$((idx + 2))
            ;;
          --format)
            idx=$((idx + 2))
            ;;
          *)
            idx=$((idx + 1))
            ;;
        esac
      done
      if [ "$output_json" -eq 1 ]; then
        cat <<'OUT'
{"contract_version":1,"view":"providers","rows":[{"key":"local*","current":{"kind":"firecracker","health":"ok"}},{"key":"boat","current":{"kind":"boat","health":"ok"}},{"key":"boat-small","current":{"kind":"boat","health":"ok"}},{"key":"exe","current":{"kind":"exe","health":"ok"}},{"key":"daytona","current":{"kind":"daytona","health":"down"}}]}
OUT
      else
        cat <<'OUT'
INSTANCE  OWNER  KIND  HEALTH  LOCALITY  MEMORY  BILLING  ECONOMICS
local*    local  firecracker  ok  local  57344  local  $0
boat      local  boat   ok  us  8192   pool  $0.036/h
exe       local  exe    ok  eu  65536  pool  $0.000/h
OUT
      fi
    fi
    ;;
  machine)
    sub="${args[$idx]:-}"
    idx=$((idx + 1))
    case "$sub" in
      create)
        check_fail create
        name="${args[$idx]:-}"
        idx=$((idx + 1))
        instance=""
        while [ "$idx" -lt "${#args[@]}" ]; do
          case "${args[$idx]}" in
            --instance)
              instance="${args[$((idx + 1))]:-}"
              idx=$((idx + 2))
              ;;
            *)
              idx=$((idx + 1))
              ;;
          esac
        done
        [ -n "$name" ] && [ -n "$instance" ]
        mkdir -p "${state}/home/${instance}/${name}"
        ;;
      cp)
        check_fail cp
        src="${args[$idx]:-}"
        dst="${args[$((idx + 1))]:-}"
        if [ "${dst#*:}" != "$dst" ]; then
          target="${dst%%:*}"
          rpath="${dst#*:}"
          rpath="${rpath#/}"
          dir="${state}/remote/${target}/files/$(dirname "$rpath")"
          mkdir -p "$dir"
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
      destroy)
        check_fail destroy
        target="${args[$idx]:-}"
        [ -n "$target" ]
        if [ -n "${FAKE_SW_DESTROY_FAIL_ONCE:-}" ] && [ ! -f "${state}/destroy-failed-once" ]; then
          : >"${state}/destroy-failed-once"
          echo "fake sw: transient destroy failure" >&2
          exit 1
        fi
        rm -rf "${state}/home/${target}" "${state}/remote/${target}"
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
    mkdir -p "$home"
    cmdargs=("${args[@]:$idx}")
    (cd "$home" && "${cmdargs[@]}")
    ;;
  *)
    echo "fake sw: unsupported command $cmd" >&2
    exit 2
    ;;
esac
FAKE
chmod +x "${fakebin}/sw"

# 1. Happy path: create, ReplaceFile upload, large exec, download hash, routing, destroy.
export FAKE_SW_STATE="${tmp}/state-ok"
export FAKE_SW_LOG="${tmp}/log-ok"
: >"$FAKE_SW_LOG"
PATH="${fakebin}:$PATH" "$roundtrip" --providers boat,exe >"${tmp}/ok.out" 2>"${tmp}/ok.err" || {
  cat "${tmp}/ok.out" >&2
  cat "${tmp}/ok.err" >&2
  exit 1
}
[ "$(grep -c '^machine create ' "$FAKE_SW_LOG")" -eq 2 ]
grep -q '^machine create .*--instance boat ' "$FAKE_SW_LOG"
grep -q '^machine create .*--instance exe ' "$FAKE_SW_LOG"
grep -q '^machine cp .* boat/' "$FAKE_SW_LOG"
grep -q '^machine cp .* boat/.*:/tmp/sw-roundtrip-' "$FAKE_SW_LOG"
grep -q '^machine cp boat/.*:/tmp/sw-roundtrip-.* .*' "$FAKE_SW_LOG"
grep -q 'exec .*boat/' "$FAKE_SW_LOG"
grep -q 'exec .*exe/' "$FAKE_SW_LOG"
[ "$(grep -c '^machine destroy ' "$FAKE_SW_LOG")" -eq 2 ]
grep -q '^machine destroy boat/' "$FAKE_SW_LOG"
grep -q '^machine destroy exe/' "$FAKE_SW_LOG"

# 2. Failure path: exec fails after every machine was created; cleanup still destroys all.
export FAKE_SW_STATE="${tmp}/state-fail"
export FAKE_SW_LOG="${tmp}/log-fail"
export FAKE_SW_FAIL_ON=exec
: >"$FAKE_SW_LOG"
set +e
PATH="${fakebin}:$PATH" "$roundtrip" --providers boat,exe >"${tmp}/fail.out" 2>"${tmp}/fail.err"
rc=$?
set -e
[ "$rc" -ne 0 ]
[ "$(grep -c '^machine create ' "$FAKE_SW_LOG")" -eq 2 ]
[ "$(grep -c '^machine destroy ' "$FAKE_SW_LOG")" -eq 2 ]
grep -q '^machine destroy boat/' "$FAKE_SW_LOG"
grep -q '^machine destroy exe/' "$FAKE_SW_LOG"
unset FAKE_SW_FAIL_ON

# 3. Auto-discovery uses `provider list --output json` and reads key/current.kind/current.health.
export FAKE_SW_STATE="${tmp}/state-auto"
export FAKE_SW_LOG="${tmp}/log-auto"
: >"$FAKE_SW_LOG"
PATH="${fakebin}:$PATH" "$roundtrip" --dry-run >"${tmp}/auto.out" 2>"${tmp}/auto.err" || {
  cat "${tmp}/auto.out" >&2
  cat "${tmp}/auto.err" >&2
  exit 1
}
grep -q 'providers=2' "${tmp}/auto.out"
grep -q 'boat: .*machine create .* --instance boat' "${tmp}/auto.out"
grep -q 'exe: .*machine create .* --instance exe' "${tmp}/auto.out"
if grep -q 'daytona' "${tmp}/auto.out"; then
  echo "auto-discovery included unhealthy daytona" >&2
  exit 1
fi
grep -q '^provider list --output json$' "$FAKE_SW_LOG"
if grep -q -- '--format json' "$FAKE_SW_LOG"; then
  echo "provider list still used --format json" >&2
  exit 1
fi

# 4. Cleanup retries a transient destroy failure and still succeeds.
export FAKE_SW_STATE="${tmp}/state-retry"
export FAKE_SW_LOG="${tmp}/log-retry"
export FAKE_SW_DESTROY_FAIL_ONCE=1
: >"$FAKE_SW_LOG"
PATH="${fakebin}:$PATH" "$roundtrip" --providers boat >"${tmp}/retry.out" 2>"${tmp}/retry.err" || {
  cat "${tmp}/retry.out" >&2
  cat "${tmp}/retry.err" >&2
  exit 1
}
[ "$(grep -c '^machine destroy boat/' "$FAKE_SW_LOG")" -eq 3 ]
unset FAKE_SW_DESTROY_FAIL_ONCE

echo "provider-roundtrip.sh: ok"
