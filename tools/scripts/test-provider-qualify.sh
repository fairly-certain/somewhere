#!/usr/bin/env bash
set -euo pipefail
unset SW_BIN

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../.." && pwd)"
if [ -n "${SW_QUALIFY_BIN:-}" ]; then
  qualify="${SW_QUALIFY_BIN}"
elif [ -x "${repo_root}/../somewhere-providers/bin/sw-qualify" ]; then
  qualify="${repo_root}/../somewhere-providers/bin/sw-qualify"
elif command -v sw-qualify >/dev/null 2>&1; then
  qualify="$(command -v sw-qualify)"
else
  echo "test-provider-qualify: sw-qualify not found; build it with 'make -C ../somewhere-providers build-qualify' or set SW_QUALIFY_BIN" >&2
  exit 1
fi
if [ ! -x "$qualify" ]; then
  echo "test-provider-qualify: not executable: $qualify" >&2
  exit 1
fi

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
output_mode="table"
while [ "$idx" -lt "${#args[@]}" ]; do
  case "${args[$idx]}" in
    -q|--quiet|-v|--verbose|--non-interactive|--no-color)
      idx=$((idx + 1))
      ;;
    -o|--output)
      output_mode="${args[$((idx + 1))]:-table}"
      idx=$((idx + 2))
      ;;
    --context|--backend|--config)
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
        printf 'name: %s\ninstance: %s\nstate: %s\n' \
          "${target#*/}" "${target%%/*}" "$(cat "$home/.fake-state" 2>/dev/null || echo running)"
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
    if [ "$output_mode" = "json" ]; then
      out_file="${state}/.exec-out.$$"
      err_file="${state}/.exec-err.$$"
      set +e
      (cd "$home" && "${cmdargs[@]}") >"$out_file" 2>"$err_file"
      rc=$?
      set -e
      out_json="$(jq -Rs . <"$out_file")"
      err_json="$(jq -Rs . <"$err_file")"
      printf '{"exit_code":%d,"stdout":%s,"stderr":%s}\n' "$rc" "$out_json" "$err_json"
      rm -f "$out_file" "$err_file"
      exit "$rc"
    fi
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
FAKE_SW="${fakebin}/sw"

# 1. --list-checks lists exactly 31 checks across smoke, standard and full.
list_out="$("$qualify" --sw-bin "$FAKE_SW" --list-checks)"
[ "$(printf '%s\n' "$list_out" | grep -Ec '^(smoke|standard|full) ')" -eq 31 ]
for check in lifecycle.create confinement.traversal_refused transfer.size_20m spill.boundary_2049 server.http_forward project.custom_dir; do
  printf '%s\n' "$list_out" | grep -q "$check"
done
if printf '%s\n' "$list_out" | grep -q 'eval.scripted'; then
  echo "list-checks unexpectedly included optional eval.scripted" >&2
  exit 1
fi

# 2. --dry-run selects checks by tier and never invokes sw.
export FAKE_SW_STATE="${tmp}/state-dry"
export FAKE_SW_LOG="${tmp}/log-dry"
: >"$FAKE_SW_LOG"
dry_out="$(PATH="${fakebin}:$PATH" "$qualify" --sw-bin "$FAKE_SW" --provider boat --tier standard --prefix qdry --dry-run)"
printf '%s\n' "$dry_out" | grep -q 'provider=boat tier=standard prefix=qdry machine=boat/qdry'
printf '%s\n' "$dry_out" | grep -q 'DRY-RUN \[smoke\] lifecycle.create'
printf '%s\n' "$dry_out" | grep -q 'DRY-RUN \[standard\] transfer.size_20m'
if printf '%s\n' "$dry_out" | grep -q 'project.custom_dir'; then
  echo "dry-run included a full-tier check for standard tier" >&2
  exit 1
fi
if [ -s "$FAKE_SW_LOG" ]; then
  echo "dry-run invoked sw" >&2
  exit 1
fi

# 3. Happy path smoke run passes, writes JSON + Markdown scorecards, and leaks nothing.
export FAKE_SW_STATE="${tmp}/state-ok"
export FAKE_SW_LOG="${tmp}/log-ok"
: >"$FAKE_SW_LOG"
PATH="${fakebin}:$PATH" "$qualify" --sw-bin "$FAKE_SW" --provider boat --tier smoke --prefix qok \
  --out "${tmp}/out-ok" >"${tmp}/ok.out" 2>"${tmp}/ok.err" || {
  cat "${tmp}/ok.out" >&2
  cat "${tmp}/ok.err" >&2
  exit 1
}
[ -s "${tmp}/out-ok/qok.json" ]
[ -s "${tmp}/out-ok/qok.md" ]
jq -e '.provider == "boat" and .tier == "smoke" and .verdict == "PASS" and .failed == 0 and .passed == 9 and .skipped == 0 and .cleanup_ok == true and .baseline_diff == null' \
  "${tmp}/out-ok/qok.json" >/dev/null
grep -q 'Verdict: \*\*PASS\*\*' "${tmp}/out-ok/qok.md"
grep -q '^machine create qok --instance boat --no-credentials --no-agent-credentials' "$FAKE_SW_LOG"
grep -q '^machine destroy boat/qok --yes --force' "$FAKE_SW_LOG"
[ ! -d "${FAKE_SW_STATE}/home/boat/qok" ]
[ -z "$(find "${FAKE_SW_STATE}/home" -mindepth 2 -maxdepth 2 -type d 2>/dev/null)" ]

# 4. --baseline diff compares a second run with a regression against the first scorecard.
export FAKE_SW_STATE="${tmp}/state-base"
export FAKE_SW_LOG="${tmp}/log-base"
export FAKE_SW_FAIL_ON=exec
: >"$FAKE_SW_LOG"
set +e
PATH="${fakebin}:$PATH" "$qualify" --sw-bin "$FAKE_SW" --provider boat --tier smoke --prefix qbase \
  --out "${tmp}/out-base" --baseline "${tmp}/out-ok/qok.json" \
  >"${tmp}/base.out" 2>"${tmp}/base.err"
rc=$?
set -e
unset FAKE_SW_FAIL_ON
[ "$rc" -ne 0 ]
[ -s "${tmp}/out-base/qbase.json" ]
jq -e '.verdict == "FAIL" and .baseline_diff != null and .baseline_diff.regressions > 0 and (.baseline_diff.deltas | map(select(.id == "lifecycle.exec" and .regression == true)) | length) == 1' \
  "${tmp}/out-base/qbase.json" >/dev/null
grep -q '## Baseline Delta' "${tmp}/out-base/qbase.md"
grep -q 'REGRESSION' "${tmp}/out-base/qbase.md"
grep -q 'REGRESSION lifecycle.exec' "${tmp}/base.out"

# 5. A failed lifecycle.create aborts immediately and never destroys a colliding machine.
export FAKE_SW_STATE="${tmp}/state-collision"
export FAKE_SW_LOG="${tmp}/log-collision"
: >"$FAKE_SW_LOG"
mkdir -p "${FAKE_SW_STATE}/home/boat/qcol"
printf 'running\n' >"${FAKE_SW_STATE}/home/boat/qcol/.fake-state"
printf 'pre-existing\n' >"${FAKE_SW_STATE}/home/boat/qcol/marker"
set +e
PATH="${fakebin}:$PATH" "$qualify" --sw-bin "$FAKE_SW" --provider boat --tier smoke --prefix qcol \
  --out "${tmp}/out-collision" >"${tmp}/collision.out" 2>"${tmp}/collision.err"
rc=$?
set -e
[ "$rc" -ne 0 ]
jq -e '.verdict == "FAIL" and .failed == 1 and .passed == 0 and .cleanup_ok == true' \
  "${tmp}/out-collision/qcol.json" >/dev/null
if grep -Eq '^(exec|machine (stop|start|destroy))' "$FAKE_SW_LOG"; then
  echo "failed create still ran lifecycle or destroy commands" >&2
  cat "$FAKE_SW_LOG" >&2
  exit 1
fi
[ "$(grep -c '^machine create qcol ' "$FAKE_SW_LOG")" -eq 1 ]
[ -f "${FAKE_SW_STATE}/home/boat/qcol/marker" ]

# 6. Cleanup failure is reported in the scorecard and makes the run fail.
export FAKE_SW_STATE="${tmp}/state-cleanup-fail"
export FAKE_SW_LOG="${tmp}/log-cleanup-fail"
export FAKE_SW_FAIL_ON=destroy
: >"$FAKE_SW_LOG"
set +e
PATH="${fakebin}:$PATH" "$qualify" --sw-bin "$FAKE_SW" --provider boat --tier smoke --prefix qclean \
  --out "${tmp}/out-cleanup-fail" >"${tmp}/cleanup-fail.out" 2>"${tmp}/cleanup-fail.err"
rc=$?
set -e
unset FAKE_SW_FAIL_ON
[ "$rc" -ne 0 ]
jq -e '.cleanup_ok == false and .verdict == "FAIL" and (.checks | map(.id) | index("cleanup.leaked") != null)' \
  "${tmp}/out-cleanup-fail/qclean.json" >/dev/null
[ "$(grep -c '^machine destroy boat/qclean ' "$FAKE_SW_LOG")" -ge 3 ]
[ -d "${FAKE_SW_STATE}/home/boat/qclean" ]

echo "test-provider-qualify.sh: ok"
