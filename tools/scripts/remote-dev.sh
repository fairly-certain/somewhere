#!/usr/bin/env bash
# Persistent per-worktree remote development sandbox with fast delta-sync.
#
# Binds the current Git worktree to one long-lived remote sandbox (for example on
# `boat-dev` or `exe`), syncs the full checkout once, and on every subsequent
# `sync` or `run` ships only the git diff + untracked files while preserving the
# remote `target/` and build caches.
#
# Usage:
#   cli/scripts/remote-dev.sh up [--provider boat-dev] [--name my-box]
#   cli/scripts/remote-dev.sh sync
#   cli/scripts/remote-dev.sh run [--timeout 900] -- <command>
#   cli/scripts/remote-dev.sh exec [--timeout 900] -- <command>
#   cli/scripts/remote-dev.sh status
#   cli/scripts/remote-dev.sh down
set -euo pipefail

SOMEWHERE_BIN="${SOMEWHERE_BIN:-sw}"
PROVIDER="${SOMEWHERE_PROVIDER:-boat-dev}"
NAME=""
TARGET=""
REPO_DIR="${SOMEWHERE_REPO_DIR:-/workspace/somewhere}"
TIMEOUT_SEC=900
DRY_RUN=0
LAST_DELTA_BYTES=0
GIT_IDENTITY_EXPORTS="export GIT_AUTHOR_NAME=forge GIT_AUTHOR_EMAIL=forge@local GIT_COMMITTER_NAME=forge GIT_COMMITTER_EMAIL=forge@local"

usage() {
  cat <<'EOF'
Usage:
  remote-dev.sh <up|sync|run|exec|status|down> [options] [-- <cmd>]

Subcommands:
  up       Create a persistent remote sandbox for this worktree and perform initial sync
  sync     Delta-sync only commits/edits/untracked files since the last sync
  run      Delta-sync then execute <cmd> inside the sandbox (keeps target/ warm)
  exec     Execute <cmd> inside the sandbox without syncing
  status   Show the worktree's bound remote sandbox
  down     Destroy the bound remote sandbox and remove its local binding

Options:
  --provider <instance>   Provider instance for `up` (default: boat-dev)
  --name <machine-name>   Machine name for `up` (default: derived from worktree/branch)
  --target <inst/name>    Override the bound sandbox target
  --repo-dir <path>       Checkout directory inside the sandbox (default: /workspace/somewhere)
  --timeout <seconds>     Command timeout for `run`/`exec` (default: 900)
  --dry-run               Print planned actions without calling forge
  -h, --help              Show this help
EOF
}

if [ $# -lt 1 ]; then
  usage >&2
  exit 2
fi

SUBCMD="$1"
shift
case "$SUBCMD" in
  -h|--help)
    usage
    exit 0
    ;;
  up|sync|run|exec|status|down) ;;
  *)
    echo "remote-dev: unknown subcommand: $SUBCMD" >&2
    usage >&2
    exit 2
    ;;
esac

CMD_ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --provider)
      PROVIDER="${2:?--provider requires a value}"
      shift 2
      ;;
    --name)
      NAME="${2:?--name requires a value}"
      shift 2
      ;;
    --target)
      TARGET="${2:?--target requires a value}"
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
        CMD_ARGS+=("$1")
        shift
      done
      ;;
    *)
      echo "remote-dev: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

repo_root="$(git rev-parse --show-toplevel)"
git_dir="$(git rev-parse --git-dir)"
case "$git_dir" in
  /*) ;;
  *) git_dir="${repo_root}/${git_dir}" ;;
esac
STATE_FILE="${git_dir}/sw-remote-dev.env"

validate_state_file() {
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

parse_state_value() {
  local file="$1" key="$2" raw=""
  raw="$(awk -v k="$key" '
    { sub(/\r$/, "") }
    index($0, k "=") == 1 {
      found = 1
      val = substr($0, length(k) + 2)
    }
    END {
      if (found) printf "%s", val
      else exit 2
    }
  ' "$file" 2>/dev/null)" || return $?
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
  printf '%s' "$raw"
}

load_state() {
  if [ -f "$STATE_FILE" ]; then
    if ! validate_state_file "$STATE_FILE"; then
      echo "remote-dev: invalid state file ${STATE_FILE}: only REMOTE_DEV_TARGET, REMOTE_DEV_REPO_DIR, REMOTE_DEV_BASE_SHA, and WORKTREE_PATH plain-data assignments are allowed" >&2
      exit 1
    fi
    local val="" rc=0
    val="$(parse_state_value "$STATE_FILE" REMOTE_DEV_TARGET)" || rc=$?
    if [ "$rc" -eq 0 ]; then
      if [ -n "$val" ] && [[ ! "$val" =~ ^[A-Za-z0-9._/-]+$ ]]; then
        echo "remote-dev: invalid REMOTE_DEV_TARGET in ${STATE_FILE}" >&2
        exit 1
      fi
      REMOTE_DEV_TARGET="$val"
    fi
    rc=0
    val="$(parse_state_value "$STATE_FILE" REMOTE_DEV_REPO_DIR)" || rc=$?
    if [ "$rc" -eq 0 ]; then
      if [ -n "$val" ] && [[ ! "$val" =~ ^[A-Za-z0-9._/-]+$ ]]; then
        echo "remote-dev: invalid REMOTE_DEV_REPO_DIR in ${STATE_FILE}" >&2
        exit 1
      fi
      REMOTE_DEV_REPO_DIR="$val"
    fi
    rc=0
    val="$(parse_state_value "$STATE_FILE" REMOTE_DEV_BASE_SHA)" || rc=$?
    if [ "$rc" -eq 0 ]; then
      if [ -n "$val" ] && [[ ! "$val" =~ ^[0-9a-fA-F]{7,64}$ ]]; then
        echo "remote-dev: invalid REMOTE_DEV_BASE_SHA in ${STATE_FILE}" >&2
        exit 1
      fi
      REMOTE_DEV_BASE_SHA="$val"
    fi
  fi
  if [ -z "$TARGET" ] && [ -n "${REMOTE_DEV_TARGET:-}" ]; then
    TARGET="$REMOTE_DEV_TARGET"
  fi
  if [ -n "${REMOTE_DEV_REPO_DIR:-}" ] && [ "$REPO_DIR" = "/workspace/somewhere" ]; then
    REPO_DIR="$REMOTE_DEV_REPO_DIR"
  fi
}

save_state() {
  local target="$1"
  local repo_dir="$2"
  local base_sha="$3"
  cat >"$STATE_FILE" <<EOF
REMOTE_DEV_TARGET='${target}'
REMOTE_DEV_REPO_DIR='${repo_dir}'
REMOTE_DEV_BASE_SHA='${base_sha}'
WORKTREE_PATH='${repo_root}'
EOF
}

probe_guest_base() {
  local target="$1"
  local guest_base
  guest_base="$("$SOMEWHERE_BIN" exec --timeout 60 "$target" -- sh -lc "cat '${REPO_DIR}/.git/forge-remote-base' 2>/dev/null || true" 2>/dev/null | tr -d '[:space:]' || true)"
  if [ -n "$guest_base" ] && printf '%s' "$guest_base" | grep -Eq '^[0-9a-fA-F]{7,64}$'; then
    if git -C "$repo_root" cat-file -e "${guest_base}^{commit}" 2>/dev/null; then
      printf '%s' "$guest_base"
      return 0
    fi
  fi
  return 1
}

sanitize_name() {
  printf '%s' "$1" | tr '[:upper:]/_' '[:lower:]--' | tr -cd 'a-z0-9-' | cut -c1-36 | sed 's/^-*//; s/-*$//'
}

file_bytes() {
  if [ -f "$1" ]; then
    wc -c <"$1" | tr -d '[:space:]'
  else
    echo 0
  fi
}

do_full_sync() {
  local target="$1"
  local head_sha
  head_sha="$(git -C "$repo_root" rev-parse HEAD)"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir:-}"; trap - RETURN' RETURN

  local archive_path="${tmp_dir}/repo.tar.gz"
  local branch_patch_path="${tmp_dir}/branch.patch"
  local patch_path="${tmp_dir}/worktree.patch"
  local untracked_path="${tmp_dir}/untracked.tar.gz"

  local host_main_sha=""
  host_main_sha="$(git -C "$repo_root" rev-parse --verify --quiet 'refs/heads/main^{commit}' 2>/dev/null || true)"
  if [ -z "$host_main_sha" ]; then
    host_main_sha="$(git -C "$repo_root" rev-parse --verify --quiet 'refs/remotes/origin/main^{commit}' 2>/dev/null || true)"
  fi
  local merge_base=""
  if [ -n "$host_main_sha" ]; then
    merge_base="$(git -C "$repo_root" merge-base HEAD "$host_main_sha" 2>/dev/null || true)"
  fi

  local split_branch=0
  local archive_ref="HEAD"
  local main_host_sha="$head_sha"
  local head_tree=""
  local has_branch_patch=0
  if [ -n "$merge_base" ] && [ "$merge_base" != "$head_sha" ]; then
    split_branch=1
    archive_ref="$merge_base"
    main_host_sha="$merge_base"
    head_tree="$(git -C "$repo_root" rev-parse --verify "${head_sha}^{tree}")" || return $?
    git -C "$repo_root" diff --binary --full-index "$merge_base" HEAD >"$branch_patch_path" || return $?
    if [ -s "$branch_patch_path" ]; then
      has_branch_patch=1
    fi
  fi

  echo "remote-dev: full sync $(printf '%.9s' "$head_sha") -> ${target}..." >&2
  git -C "$repo_root" archive --format=tar.gz -o "$archive_path" "$archive_ref" || return $?
  git -C "$repo_root" diff --binary HEAD >"$patch_path" || return $?
  local untracked_list="${tmp_dir}/untracked.list"
  git -C "$repo_root" ls-files --others --exclude-standard >"$untracked_list" || return $?
  if [ -s "$untracked_list" ]; then
    tar -C "$repo_root" -czf "$untracked_path" -T "$untracked_list" || return $?
  fi

  LAST_DELTA_BYTES="$(file_bytes "$archive_path")"
  "$SOMEWHERE_BIN" machine cp "$archive_path" "${target}:/tmp/forge-dev-repo.tar.gz" >/dev/null || return $?
  if [ "$has_branch_patch" -eq 1 ]; then
    LAST_DELTA_BYTES=$((LAST_DELTA_BYTES + $(file_bytes "$branch_patch_path")))
    "$SOMEWHERE_BIN" machine cp "$branch_patch_path" "${target}:/tmp/forge-dev-branch.patch" >/dev/null || return $?
  fi
  if [ -s "$patch_path" ]; then
    LAST_DELTA_BYTES=$((LAST_DELTA_BYTES + $(file_bytes "$patch_path")))
    "$SOMEWHERE_BIN" machine cp "$patch_path" "${target}:/tmp/forge-dev-worktree.patch" >/dev/null || return $?
  fi
  if [ -s "$untracked_path" ]; then
    LAST_DELTA_BYTES=$((LAST_DELTA_BYTES + $(file_bytes "$untracked_path")))
    "$SOMEWHERE_BIN" machine cp "$untracked_path" "${target}:/tmp/forge-dev-untracked.tar.gz" >/dev/null || return $?
  fi

  local branch_commit_cmd=""
  if [ "$split_branch" -eq 1 ]; then
    branch_commit_cmd="git checkout -q --detach main; \
if [ '${has_branch_patch}' -eq 1 ]; then git apply --index --allow-empty /tmp/forge-dev-branch.patch && rm -f /tmp/forge-dev-branch.patch; fi; \
git commit -qm branch --allow-empty; \
if [ \"\$(git rev-parse 'HEAD^{tree}')\" != '${head_tree}' ]; then echo 'remote-dev: full sync branch tree mismatch' >&2; exit 1; fi; "
  fi

  local guest_script
  guest_script="set -eu; \
${GIT_IDENTITY_EXPORTS}; \
mkdir -p '${REPO_DIR}' 2>/dev/null || (sudo mkdir -p '${REPO_DIR}' && sudo chown \"\$(id -un):\$(id -gn)\" '${REPO_DIR}'); \
cd '${REPO_DIR}'; \
find . -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +; \
tar -xzf /tmp/forge-dev-repo.tar.gz -C '${REPO_DIR}'; \
rm -f /tmp/forge-dev-repo.tar.gz; \
git init -q && git config user.email forge@local && git config user.name forge && git add -A && git commit -qm base && git branch -M main; \
printf '%s\n' '${main_host_sha}' > .git/forge-remote-main-host; \
${branch_commit_cmd}\
printf '%s\n' '${head_sha}' > .git/forge-remote-base; \
if [ -f /tmp/forge-dev-worktree.patch ]; then git apply --allow-empty /tmp/forge-dev-worktree.patch; rm -f /tmp/forge-dev-worktree.patch; fi; \
if [ -f /tmp/forge-dev-untracked.tar.gz ]; then tar -xzf /tmp/forge-dev-untracked.tar.gz -C '${REPO_DIR}'; rm -f /tmp/forge-dev-untracked.tar.gz; fi"

  "$SOMEWHERE_BIN" exec --timeout 300 "$target" -- sh -lc "$guest_script" >/dev/null || return $?
  save_state "$target" "$REPO_DIR" "$head_sha"
}

do_delta_sync() {
  local target="$1"
  local head_sha
  head_sha="$(git -C "$repo_root" rev-parse HEAD)"
  local remote_base="${REMOTE_DEV_BASE_SHA:-}"

  if [ -z "$remote_base" ] || ! git -C "$repo_root" cat-file -e "${remote_base}^{commit}" 2>/dev/null; then
    do_full_sync "$target"
    return
  fi

  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir:-}"; trap - RETURN' RETURN

  local main_patch="${tmp_dir}/main.patch"
  local base_patch="${tmp_dir}/base.patch"
  local wt_patch="${tmp_dir}/worktree.patch"
  local untracked_list="${tmp_dir}/untracked.list"
  local untracked_tar="${tmp_dir}/untracked.tar.gz"
  : >"$main_patch"
  : >"$base_patch"

  local host_main_sha=""
  host_main_sha="$(git -C "$repo_root" rev-parse --verify --quiet 'refs/heads/main^{commit}' 2>/dev/null || true)"
  if [ -z "$host_main_sha" ]; then
    host_main_sha="$(git -C "$repo_root" rev-parse --verify --quiet 'refs/remotes/origin/main^{commit}' 2>/dev/null || true)"
  fi
  local on_host_main=0
  if [ -z "$host_main_sha" ] || [ "$host_main_sha" = "$head_sha" ]; then
    on_host_main=1
  fi

  local pin_main=0
  local branch_base_sha=""
  if [ "$on_host_main" -eq 0 ]; then
    branch_base_sha="$(git -C "$repo_root" merge-base "$head_sha" "$host_main_sha" 2>/dev/null || true)"
    if [ -n "$branch_base_sha" ] && git -C "$repo_root" merge-base --is-ancestor "$remote_base" "$branch_base_sha" 2>/dev/null; then
      pin_main=1
      if [ "$remote_base" != "$branch_base_sha" ]; then
        if ! git -C "$repo_root" diff --binary "$remote_base" "$branch_base_sha" >"$main_patch"; then
          pin_main=0
          : >"$main_patch"
        fi
      fi
      if [ "$pin_main" -eq 1 ] && [ "$branch_base_sha" != "$head_sha" ]; then
        git -C "$repo_root" diff --binary "$branch_base_sha" "$head_sha" >"$base_patch" || return $?
      fi
    fi
  fi
  if [ "$on_host_main" -eq 1 ] || [ "$pin_main" -eq 0 ]; then
    : >"$main_patch"
    if [ "$remote_base" != "$head_sha" ]; then
      git -C "$repo_root" diff --binary "$remote_base" "$head_sha" >"$base_patch" || return $?
    fi
  fi

  local remote_base_tree=""
  local head_tree=""
  remote_base_tree="$(git -C "$repo_root" rev-parse --verify --quiet "${remote_base}^{tree}" 2>/dev/null || true)"
  head_tree="$(git -C "$repo_root" rev-parse --verify --quiet "${head_sha}^{tree}" 2>/dev/null || true)"

  git -C "$repo_root" diff --binary HEAD >"$wt_patch" || return $?
  git -C "$repo_root" ls-files --others --exclude-standard >"$untracked_list" || return $?
  if [ -s "$untracked_list" ]; then
    tar -C "$repo_root" -czf "$untracked_tar" -T "$untracked_list" || return $?
  fi

  local has_main=0
  local has_base=0
  local has_wt=0
  local has_untracked=0
  LAST_DELTA_BYTES=0
  if [ -s "$main_patch" ]; then
    has_main=1
    LAST_DELTA_BYTES=$((LAST_DELTA_BYTES + $(file_bytes "$main_patch")))
    "$SOMEWHERE_BIN" machine cp "$main_patch" "${target}:/tmp/forge-dev-main.patch" >/dev/null || return $?
  fi
  if [ -s "$base_patch" ]; then
    has_base=1
    LAST_DELTA_BYTES=$((LAST_DELTA_BYTES + $(file_bytes "$base_patch")))
    "$SOMEWHERE_BIN" machine cp "$base_patch" "${target}:/tmp/forge-dev-base.patch" >/dev/null || return $?
  fi
  if [ -s "$wt_patch" ]; then
    has_wt=1
    LAST_DELTA_BYTES=$((LAST_DELTA_BYTES + $(file_bytes "$wt_patch")))
    "$SOMEWHERE_BIN" machine cp "$wt_patch" "${target}:/tmp/forge-dev-worktree.patch" >/dev/null || return $?
  fi
  if [ -s "$untracked_tar" ]; then
    has_untracked=1
    LAST_DELTA_BYTES=$((LAST_DELTA_BYTES + $(file_bytes "$untracked_tar")))
    "$SOMEWHERE_BIN" machine cp "$untracked_tar" "${target}:/tmp/forge-dev-untracked.tar.gz" >/dev/null || return $?
  fi

  local persisted_base_sha="$head_sha"
  local branch_setup=""
  if [ "$on_host_main" -eq 1 ]; then
    branch_setup="if git show-ref --verify --quiet refs/heads/main && [ -f .git/forge-remote-main-host ] && [ \"\$(tr -d '[:space:]' < .git/forge-remote-main-host)\" = '${remote_base}' ]; then git checkout -q main; fi; \
if [ -n '${remote_base_tree}' ] && [ -d .git ] && [ \"\$(git rev-parse 'HEAD^{tree}')\" != '${remote_base_tree}' ]; then echo '__NEED_FULL_SYNC__'; exit 42; fi; \
if [ '${has_base}' -eq 1 ]; then git apply --allow-empty /tmp/forge-dev-base.patch; rm -f /tmp/forge-dev-base.patch; git add -A && git commit --allow-empty -qm sync; fi; \
if [ -n '${head_tree}' ] && [ -d .git ] && [ \"\$(git rev-parse 'HEAD^{tree}')\" != '${head_tree}' ]; then echo '__NEED_FULL_SYNC__'; exit 42; fi; \
git checkout -q -B main HEAD; \
printf '%s\n' '${head_sha}' > .git/forge-remote-main-host; "
  elif [ "$pin_main" -eq 1 ]; then
    persisted_base_sha="$branch_base_sha"
    branch_setup="if git show-ref --verify --quiet refs/heads/main && [ -f .git/forge-remote-main-host ] && [ \"\$(tr -d '[:space:]' < .git/forge-remote-main-host)\" = '${remote_base}' ]; then git checkout -q --detach refs/heads/main; else git checkout -q --detach HEAD; fi; \
if [ -n '${remote_base_tree}' ] && [ -d .git ] && [ \"\$(git rev-parse 'HEAD^{tree}')\" != '${remote_base_tree}' ]; then echo '__NEED_FULL_SYNC__'; exit 42; fi; \
if [ '${has_main}' -eq 1 ]; then git apply --allow-empty /tmp/forge-dev-main.patch; rm -f /tmp/forge-dev-main.patch; git add -A && git commit --allow-empty -qm main; fi; \
git branch -f main HEAD; \
printf '%s\n' '${branch_base_sha}' > .git/forge-remote-main-host; \
if [ '${has_base}' -eq 1 ]; then git apply --allow-empty /tmp/forge-dev-base.patch; rm -f /tmp/forge-dev-base.patch; git add -A && git commit --allow-empty -qm sync; fi; \
if [ -n '${head_tree}' ] && [ -d .git ] && [ \"\$(git rev-parse 'HEAD^{tree}')\" != '${head_tree}' ]; then echo '__NEED_FULL_SYNC__'; exit 42; fi; "
  else
    branch_setup="git checkout -q --detach HEAD; \
if [ -n '${remote_base_tree}' ] && [ -d .git ] && [ \"\$(git rev-parse 'HEAD^{tree}')\" != '${remote_base_tree}' ]; then echo '__NEED_FULL_SYNC__'; exit 42; fi; \
git show-ref --verify --quiet refs/heads/main || { git branch main HEAD; printf '%s\n' '${remote_base}' > .git/forge-remote-main-host; }; \
if [ '${has_base}' -eq 1 ]; then git apply --allow-empty /tmp/forge-dev-base.patch; rm -f /tmp/forge-dev-base.patch; git add -A && git commit --allow-empty -qm sync; fi; \
if [ -n '${head_tree}' ] && [ -d .git ] && [ \"\$(git rev-parse 'HEAD^{tree}')\" != '${head_tree}' ]; then echo '__NEED_FULL_SYNC__'; exit 42; fi; "
  fi

  local guest_script
  guest_script="set -eu; \
${GIT_IDENTITY_EXPORTS}; \
if [ ! -f '${REPO_DIR}/.git/forge-remote-base' ]; then echo '__NEED_FULL_SYNC__'; exit 42; fi; \
cd '${REPO_DIR}'; \
git checkout -- . ; \
git clean -fd -e target -e tools/bin -e clients/cli/bin -e runtime/bin >/dev/null; \
${branch_setup}\
printf '%s\n' '${persisted_base_sha}' > .git/forge-remote-base; \
if [ '${has_wt}' -eq 1 ]; then git apply --allow-empty /tmp/forge-dev-worktree.patch; rm -f /tmp/forge-dev-worktree.patch; fi; \
if [ '${has_untracked}' -eq 1 ]; then tar -xzf /tmp/forge-dev-untracked.tar.gz -C '${REPO_DIR}'; rm -f /tmp/forge-dev-untracked.tar.gz; fi"

  set +e
  "$SOMEWHERE_BIN" exec --timeout 180 "$target" -- sh -lc "$guest_script" >/dev/null 2>&1
  local rc=$?
  set -e
  if [ "$rc" -eq 42 ]; then
    do_full_sync "$target"
    return
  fi
  if [ "$rc" -ne 0 ]; then
    echo "remote-dev: delta sync failed (exit ${rc}); falling back to full sync..." >&2
    do_full_sync "$target"
    return
  fi
  save_state "$target" "$REPO_DIR" "$persisted_base_sha"
}

destroy_with_retry() {
  local target="$1"
  local attempt=1
  local max_attempts=5
  local out=""
  local rc=0
  while [ "$attempt" -le "$max_attempts" ]; do
    set +e
    out="$("$SOMEWHERE_BIN" machine destroy "$target" --yes --force 2>&1)"
    rc=$?
    set -e
    if [ "$rc" -eq 0 ]; then
      return 0
    fi
    if [ "$attempt" -lt "$max_attempts" ] && printf '%s' "$out" | grep -Eqi 'archiving|SW_PROVIDER_ACTION_UNSUPPORTED|temporarily|busy'; then
      echo "remote-dev: destroy ${target} retrying (${attempt}/${max_attempts}) after transient provider state..." >&2
      sleep 3
      attempt=$((attempt + 1))
      continue
    fi
    printf '%s\n' "$out" >&2
    return "$rc"
  done
  return "$rc"
}

load_state

case "$SUBCMD" in
  up)
    if [ -z "$NAME" ]; then
      branch="$(git -C "$repo_root" rev-parse --abbrev-ref HEAD 2>/dev/null || echo main)"
      slug="$(sanitize_name "$branch")"
      [ -z "$slug" ] && slug="dev"
      NAME="rdev-${slug}-$$"
    fi
    target="${PROVIDER}/${NAME}"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "action=up target=${target} repo_dir=${REPO_DIR} state=${STATE_FILE}"
      exit 0
    fi
    if [ -n "$TARGET" ]; then
      echo "remote-dev: worktree already bound to ${TARGET} (run 'remote-dev.sh down' first)" >&2
      exit 1
    fi
    echo "remote-dev: creating ${target}..." >&2
    "$SOMEWHERE_BIN" machine create "$NAME" --instance "$PROVIDER" >/dev/null
    sync_ok=0
    if guest_base="$(probe_guest_base "$target")"; then
      echo "remote-dev: snapshot base $(printf '%.9s' "$guest_base") found on ${target}; using delta sync..." >&2
      REMOTE_DEV_BASE_SHA="$guest_base"
      if do_delta_sync "$target"; then
        sync_ok=1
      fi
    else
      if do_full_sync "$target"; then
        sync_ok=1
      fi
    fi
    if [ "$sync_ok" -ne 1 ]; then
      echo "remote-dev: initial sync failed; cleaning up ${target}..." >&2
      destroy_with_retry "$target" >/dev/null 2>&1 || true
      rm -f "$STATE_FILE"
      exit 1
    fi
    echo "$target"
    ;;
  sync)
    if [ -z "$TARGET" ]; then
      echo "remote-dev: no sandbox bound to this worktree (run 'remote-dev.sh up' first)" >&2
      exit 1
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "action=sync target=${TARGET} base=${REMOTE_DEV_BASE_SHA:-none} head=$(git -C "$repo_root" rev-parse HEAD)"
      exit 0
    fi
    do_delta_sync "$TARGET"
    echo "synced ${TARGET} ($(git -C "$repo_root" rev-parse --short HEAD))"
    ;;
  run|exec)
    if [ -z "$TARGET" ]; then
      echo "remote-dev: no sandbox bound to this worktree (run 'remote-dev.sh up' first)" >&2
      exit 1
    fi
    if [ "${#CMD_ARGS[@]}" -eq 0 ]; then
      echo "remote-dev: ${SUBCMD} requires a command after --" >&2
      exit 2
    fi
    cmd_str="${CMD_ARGS[*]}"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "action=${SUBCMD} target=${TARGET} timeout=${TIMEOUT_SEC}s cmd=${cmd_str}"
      exit 0
    fi
    if [ "$SUBCMD" = "run" ]; then
      do_delta_sync "$TARGET"
      printf '[forge-remote] %s (delta %sB) -> %s\n' "$TARGET" "$LAST_DELTA_BYTES" "$cmd_str" >&2
    fi
    exec_script="if [ -f /etc/profile.d/forge-dev.sh ]; then . /etc/profile.d/forge-dev.sh; fi; ${GIT_IDENTITY_EXPORTS}; cd '${REPO_DIR}' && ${cmd_str}"
    "$SOMEWHERE_BIN" exec --timeout "$TIMEOUT_SEC" "$TARGET" -- bash -lc "$exec_script"
    ;;
  status)
    if [ -z "$TARGET" ]; then
      echo "unbound (state file: ${STATE_FILE})"
      exit 0
    fi
    echo "target=${TARGET} repo_dir=${REPO_DIR} base=${REMOTE_DEV_BASE_SHA:-unknown} state=${STATE_FILE}"
    ;;
  down)
    if [ -z "$TARGET" ]; then
      echo "remote-dev: no sandbox bound to this worktree" >&2
      exit 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "action=down target=${TARGET} state=${STATE_FILE}"
      exit 0
    fi
    echo "remote-dev: destroying ${TARGET}..." >&2
    destroy_with_retry "$TARGET"
    rm -f "$STATE_FILE"
    echo "destroyed ${TARGET}"
    ;;
esac
