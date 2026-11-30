#!/usr/bin/env bash
# Fan out Forge development checks, builds, or N-iteration flake-stress runs across
# parallel remote or local Forge sandboxes (ephemeral via --provider or warm via --pool).
#
# Examples:
#   cli/scripts/remote-fanout.sh --provider boat -- 'make lint' 'make shellcheck'
#   cli/scripts/remote-fanout.sh --provider boat-dev --preset targeted
#   cli/scripts/remote-fanout.sh --pool forge-dev --preset stress --runs 200 --shards 10 \
#     --cmd 'cargo nextest run -p forge-kernel my_test'
set -euo pipefail

SOMEWHERE_BIN="${SOMEWHERE_BIN:-sw}"
PROVIDER="${SOMEWHERE_PROVIDER:-}"
POOL=""
PREFIX="fdev-$$"
REPO_DIR="${SOMEWHERE_REPO_DIR:-/workspace/somewhere}"
TIMEOUT_SEC=900
PRESET=""
STRESS_RUNS=200
STRESS_SHARDS=10
STRESS_CMD=""
NO_SYNC=0
KEEP=0
DRY_RUN=0
SHARDS=()
GIT_IDENTITY_EXPORTS="export GIT_AUTHOR_NAME=forge GIT_AUTHOR_EMAIL=forge@local GIT_COMMITTER_NAME=forge GIT_COMMITTER_EMAIL=forge@local"

usage() {
  cat <<'EOF'
Usage:
  remote-fanout.sh [options] -- <cmd1> [<cmd2> ...]
  remote-fanout.sh --preset <smoke|targeted|stress> [options]

Options:
  --provider <instance>   Create ephemeral sandboxes on this provider instance (default: boat)
  --pool <pool-name>      Borrow warm sandboxes from a configured Forge pool and return on exit
  --prefix <name>         Machine name prefix for ephemeral mode (default: fdev-<pid>)
  --repo-dir <path>       Checkout directory inside each sandbox (default: /workspace/somewhere)
  --timeout <seconds>     Per-shard forge exec timeout (default: 900)
  --preset <name>         Built-in shard preset: smoke | targeted | stress
  --runs <N>              Total iterations for --preset stress (default: 200)
  --shards <K>            Number of parallel sandboxes for --preset stress (default: 10)
  --cmd <shell-cmd>       Command to repeat for --preset stress
  --no-sync               Skip archiving and syncing the local checkout into each sandbox
  --keep                  Keep ephemeral sandboxes running after exit (ignored for --pool)
  --dry-run               Print the shard plan without creating machines or executing commands
  -h, --help              Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --provider)
      PROVIDER="${2:?--provider requires a value}"
      shift 2
      ;;
    --pool)
      POOL="${2:?--pool requires a value}"
      shift 2
      ;;
    --prefix)
      PREFIX="${2:?--prefix requires a value}"
      shift 2
      ;;
    --repo-dir)
      REPO_DIR="${2:?--repo-dir requires a value}"
      shift 2
      ;;
    --timeout)
      TIMEOUT_SEC="${2:?--timeout requires a value}"
      shift 2
      ;;
    --preset)
      PRESET="${2:?--preset requires a value}"
      shift 2
      ;;
    --runs)
      STRESS_RUNS="${2:?--runs requires a value}"
      shift 2
      ;;
    --shards)
      STRESS_SHARDS="${2:?--shards requires a value}"
      shift 2
      ;;
    --cmd)
      STRESS_CMD="${2:?--cmd requires a value}"
      shift 2
      ;;
    --no-sync)
      NO_SYNC=1
      shift
      ;;
    --keep)
      KEEP=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      while [ $# -gt 0 ]; do
        SHARDS+=("$1")
        shift
      done
      ;;
    *)
      echo "remote-fanout: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -n "$POOL" ] && [ -n "$PROVIDER" ]; then
  echo "remote-fanout: --pool and --provider are mutually exclusive" >&2
  exit 2
fi

if [ -z "$POOL" ] && [ -z "$PROVIDER" ]; then
  PROVIDER="boat"
fi

if [ -n "$PRESET" ]; then
  if [ "${#SHARDS[@]}" -gt 0 ]; then
    echo "remote-fanout: cannot combine --preset with explicit shard commands" >&2
    exit 2
  fi
  case "$PRESET" in
    smoke)
      SHARDS=(
        "make smoke BASE=HEAD"
        "make shell-syntax shellcheck doc-links spellcheck"
      )
      ;;
    targeted)
      SHARDS=(
        "make rust"
        "make rust-sweep"
        "make vet lint test"
        "make shell-syntax shellcheck doc-links spellcheck ast-grep"
      )
      ;;
    stress)
      if [ -z "$STRESS_CMD" ]; then
        echo "remote-fanout: --preset stress requires --cmd <command>" >&2
        exit 2
      fi
      if [ "$STRESS_RUNS" -lt 1 ] || [ "$STRESS_SHARDS" -lt 1 ]; then
        echo "remote-fanout: --runs and --shards must be >= 1" >&2
        exit 2
      fi
      if [ "$STRESS_SHARDS" -gt "$STRESS_RUNS" ]; then
        STRESS_SHARDS="$STRESS_RUNS"
      fi
      base_iters=$((STRESS_RUNS / STRESS_SHARDS))
      remainder=$((STRESS_RUNS % STRESS_SHARDS))
      i=0
      while [ "$i" -lt "$STRESS_SHARDS" ]; do
        iters="$base_iters"
        if [ "$i" -lt "$remainder" ]; then
          iters=$((iters + 1))
        fi
        SHARDS+=("for _i in \$(seq 1 ${iters}); do (${STRESS_CMD}) || exit \$?; done")
        i=$((i + 1))
      done
      ;;
    *)
      echo "remote-fanout: unknown preset: $PRESET (expected smoke, targeted, or stress)" >&2
      exit 2
      ;;
  esac
fi

if [ "${#SHARDS[@]}" -eq 0 ]; then
  echo "remote-fanout: no shard commands given (pass --preset or -- <cmd1> [<cmd2> ...])" >&2
  usage >&2
  exit 2
fi

num_shards="${#SHARDS[@]}"

if [ "$DRY_RUN" -eq 1 ]; then
  if [ -n "$POOL" ]; then
    echo "mode=pool pool=${POOL} shards=${num_shards} sync=$((1 - NO_SYNC)) timeout=${TIMEOUT_SEC}s repo_dir=${REPO_DIR}"
  else
    echo "mode=ephemeral provider=${PROVIDER} prefix=${PREFIX} shards=${num_shards} sync=$((1 - NO_SYNC)) keep=${KEEP} timeout=${TIMEOUT_SEC}s repo_dir=${REPO_DIR}"
  fi
  i=0
  while [ "$i" -lt "$num_shards" ]; do
    printf 'shard[%d]: %s\n' "$((i + 1))" "${SHARDS[$i]}"
    i=$((i + 1))
  done
  exit 0
fi

tmp_dir="$(mktemp -d)"
MACHINES_FILE="${tmp_dir}/machines.list"
: >"$MACHINES_FILE"

# shellcheck disable=SC2317,SC2329 # invoked via trap
cleanup() {
  local rc=$?
  if [ -f "$MACHINES_FILE" ] && [ -s "$MACHINES_FILE" ]; then
    if [ -n "$POOL" ]; then
      echo "remote-fanout: returning borrowed pool machines..." >&2
      while IFS= read -r target; do
        [ -z "$target" ] && continue
        "$SOMEWHERE_BIN" pool return "$POOL" "$target" >/dev/null 2>&1 &
      done <"$MACHINES_FILE"
      wait || true
    elif [ "$KEEP" -eq 0 ]; then
      echo "remote-fanout: destroying ephemeral sandboxes..." >&2
      while IFS= read -r target; do
        [ -z "$target" ] && continue
        "$SOMEWHERE_BIN" machine destroy "$target" --yes --force >/dev/null 2>&1 &
      done <"$MACHINES_FILE"
      wait || true
    else
      echo "remote-fanout: --keep set; leaving sandboxes running:" >&2
      cat "$MACHINES_FILE" >&2
    fi
  fi
  rm -rf "$tmp_dir"
  exit "$rc"
}
trap cleanup EXIT INT TERM

# Prepare a single source archive + working-tree patch when syncing is enabled.
ARCHIVE_PATH="${tmp_dir}/repo.tar.gz"
PATCH_PATH="${tmp_dir}/worktree.patch"
if [ "$NO_SYNC" -eq 0 ]; then
  repo_root="$(git rev-parse --show-toplevel)"
  echo "remote-fanout: archiving $(git -C "$repo_root" rev-parse --short HEAD)..." >&2
  git -C "$repo_root" archive --format=tar.gz -o "$ARCHIVE_PATH" HEAD
  git -C "$repo_root" diff HEAD >"$PATCH_PATH"
fi

# Provision or borrow all N sandboxes in parallel.
acquire_pids=()
i=0
while [ "$i" -lt "$num_shards" ]; do
  idx=$((i + 1))
  (
    if [ -n "$POOL" ]; then
      # Expect machine identifier on stdout (plain or JSON).
      raw="$("$SOMEWHERE_BIN" pool borrow "$POOL" --output json 2>/dev/null || "$SOMEWHERE_BIN" pool borrow "$POOL")"
      target="$(printf '%s\n' "$raw" | sed -n 's/.*"machine"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
      if [ -z "$target" ]; then
        target="$(printf '%s\n' "$raw" | awk 'NF {print $1; exit}')"
      fi
      if [ -z "$target" ]; then
        echo "remote-fanout: shard ${idx}: failed to parse borrowed machine from pool ${POOL}" >&2
        exit 1
      fi
      printf '%s\n' "$target" >"${tmp_dir}/machine-${idx}"
    else
      name="${PREFIX}-s${idx}"
      target="${PROVIDER}/${name}"
      "$SOMEWHERE_BIN" machine create "$name" --instance "$PROVIDER" >"${tmp_dir}/create-${idx}.log" 2>&1
      printf '%s\n' "$target" >"${tmp_dir}/machine-${idx}"
    fi
  ) &
  acquire_pids+=("$!")
  i=$((i + 1))
done

acquire_failed=0
for pid in "${acquire_pids[@]}"; do
  if ! wait "$pid"; then
    acquire_failed=1
  fi
done

i=0
while [ "$i" -lt "$num_shards" ]; do
  idx=$((i + 1))
  if [ -f "${tmp_dir}/machine-${idx}" ]; then
    cat "${tmp_dir}/machine-${idx}" >>"$MACHINES_FILE"
  fi
  i=$((i + 1))
done

if [ "$acquire_failed" -ne 0 ]; then
  echo "remote-fanout: failed to acquire one or more sandboxes:" >&2
  for f in "${tmp_dir}"/create-*.log; do
    [ -f "$f" ] && cat "$f" >&2
  done
  exit 1
fi

# Sync archive + run shard commands in parallel.
run_pids=()
i=0
while [ "$i" -lt "$num_shards" ]; do
  idx=$((i + 1))
  cmd="${SHARDS[$i]}"
  target="$(cat "${tmp_dir}/machine-${idx}")"
  log_file="${tmp_dir}/shard-${idx}.log"
  rc_file="${tmp_dir}/shard-${idx}.rc"
  (
    set +e
    start_s="$(date +%s)"
    if [ "$NO_SYNC" -eq 0 ]; then
      "$SOMEWHERE_BIN" machine cp "$ARCHIVE_PATH" "${target}:/tmp/forge-repo.tar.gz" >>"$log_file" 2>&1
      cp_rc=$?
      if [ "$cp_rc" -ne 0 ]; then
        echo "$cp_rc" >"$rc_file"
        exit "$cp_rc"
      fi
      if [ -s "$PATCH_PATH" ]; then
        "$SOMEWHERE_BIN" machine cp "$PATCH_PATH" "${target}:/tmp/forge-worktree.patch" >>"$log_file" 2>&1
        p_rc=$?
        if [ "$p_rc" -ne 0 ]; then
          echo "$p_rc" >"$rc_file"
          exit "$p_rc"
        fi
      fi
      sync_cmd="set -eu; ${GIT_IDENTITY_EXPORTS}; mkdir -p '${REPO_DIR}' 2>/dev/null || (sudo mkdir -p '${REPO_DIR}' && sudo chown \"\$(id -un):\$(id -gn)\" '${REPO_DIR}'); rm -rf '${REPO_DIR:?}'/* '${REPO_DIR}'/.[!.]*; tar -xzf /tmp/forge-repo.tar.gz -C '${REPO_DIR}'; rm -f /tmp/forge-repo.tar.gz; cd '${REPO_DIR}'; if command -v git >/dev/null 2>&1; then git init -q && git config user.email forge@local && git config user.name forge && git add -A && git commit -qm base; if [ -s /tmp/forge-worktree.patch ]; then git apply /tmp/forge-worktree.patch; rm -f /tmp/forge-worktree.patch; fi; fi"
      "$SOMEWHERE_BIN" exec --timeout 300 "$target" -- sh -lc "$sync_cmd" >>"$log_file" 2>&1
      s_rc=$?
      if [ "$s_rc" -ne 0 ]; then
        echo "$s_rc" >"$rc_file"
        exit "$s_rc"
      fi
    fi

    exec_cmd="if [ -f /etc/profile.d/forge-dev.sh ]; then . /etc/profile.d/forge-dev.sh; fi; ${GIT_IDENTITY_EXPORTS}; (mkdir -p '${REPO_DIR}' 2>/dev/null || (sudo mkdir -p '${REPO_DIR}' && sudo chown \"\$(id -un):\$(id -gn)\" '${REPO_DIR}')) && cd '${REPO_DIR}' && ${cmd}"
    "$SOMEWHERE_BIN" exec --timeout "$TIMEOUT_SEC" "$target" -- bash -lc "$exec_cmd" >>"$log_file" 2>&1
    rc=$?
    end_s="$(date +%s)"
    echo "$rc $((end_s - start_s))" >"$rc_file"
    exit "$rc"
  ) &
  run_pids+=("$!")
  i=$((i + 1))
done

overall_rc=0
for pid in "${run_pids[@]}"; do
  if ! wait "$pid"; then
    overall_rc=1
  fi
done

echo ""
echo "=== remote-fanout summary ==="
i=0
while [ "$i" -lt "$num_shards" ]; do
  idx=$((i + 1))
  target="$(cat "${tmp_dir}/machine-${idx}")"
  rc_line="$(cat "${tmp_dir}/shard-${idx}.rc" 2>/dev/null || echo "1 0")"
  rc="$(printf '%s' "$rc_line" | awk '{print $1}')"
  dur="$(printf '%s' "$rc_line" | awk '{print $2}')"
  status="PASS"
  if [ "$rc" -ne 0 ]; then
    status="FAIL(${rc})"
  fi
  printf '  shard %d  %-28s  %-8s  %4ss  %s\n' "$idx" "$target" "$status" "${dur:-0}" "${SHARDS[$i]}"
  if [ "$rc" -ne 0 ]; then
    echo "--- shard ${idx} log tail ---"
    tail -n 40 "${tmp_dir}/shard-${idx}.log" 2>/dev/null || true
    echo "--- end shard ${idx} ---"
  fi
  i=$((i + 1))
done

exit "$overall_rc"
