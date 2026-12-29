#!/usr/bin/env bash
# Select/update an independent checkout copied from a stopped disk or fetched
# from authenticated GitLab. Never reset or hide dirty work.
#
# The policy is the workspace branch selection rule:
#  1. the remote branch of the requested name, fast-forwarding a local branch of
#     that name only when it is an ancestor; local history ahead of it or
#     diverged from it is kept and reported, never reset;
#  2. a local branch of the requested name when the remote has none
#     (remote-absent) or cannot be read (remote-unavailable, still online);
#  3. the default branch only when neither has it (branch-absent).
# Offline mode reads "the remote" as the origin refs copied with the disk.
# The report is: path, requested, selected, commit, mode, ref source, reason
# ("-" when the remote head of the requested branch was taken).
set -euo pipefail

relative=${1:?repository path required}
url=${2:?GitLab URL required}
requested=${3:?requested branch required}
mode=${4:?online|offline required}
stack_dir="$HOME/stack"
destination="$stack_dir/$relative"

[[ "$relative" != /* && "$relative" != *..* && "$relative" != *//* ]] || {
  echo 'apple repository: unsafe path' >&2; exit 2;
}
case "$mode" in
  online) ;;
  offline) ;;
  *) echo 'apple repository: mode must be online or offline' >&2; exit 2 ;;
esac

selected=''
retryable_git_error() {
  [[ "$1" == *'early EOF'* || "$1" == *'index-pack died'* ||
     "$1" == *'remote transport reported error'* || "$1" == *'Connection reset'* ||
     "$1" == *'timed out'* ]]
}

retry_git() {
  local phase=$1 output attempt
  shift
  for attempt in 1 2 3; do
    if output=$("$@" 2>&1); then
      printf '%s' "$output"
      return 0
    fi
    if (( attempt == 3 )) || ! retryable_git_error "$output"; then
      printf 'apple repository: %s failed (attempt %s/3)\n%s\n' "$phase" "$attempt" "$output" >&2
      return 1
    fi
    printf 'apple repository: %s transfer interrupted; retrying (%s/3)\n' "$phase" "$attempt" >&2
    sleep "$attempt"
  done
}

remote_available=yes
remote_requested=''
remote_default=''
remote_default_commit=''
if [[ "$mode" == online ]]; then
  # Resolve current remote heads before cloning. A full-history clone of MIS
  # is large and unnecessary for a fresh ticket checkout. An unreadable remote
  # is not an absent branch: it is recorded, and only a local branch of the
  # requested name can then be selected.
  if heads=$(retry_git ls-remote git ls-remote --heads "$url" "$requested" master main); then
    head_of() { printf '%s\n' "$heads" | awk -v wanted="refs/heads/$1" '$2 == wanted { print $1; exit }'; }
    remote_requested=$(head_of "$requested")
    for candidate in master main; do
      remote_default_commit=$(head_of "$candidate")
      if [[ -n "$remote_default_commit" ]]; then
        remote_default=$candidate
        break
      fi
    done
    [[ -n "$remote_requested" || -n "$remote_default" ]] || {
      echo "apple repository: no requested/master/main remote ref in $relative" >&2; exit 1;
    }
  else
    remote_available=no
  fi
fi

if [[ -e "$destination" && ! -e "$destination/.git" ]]; then
  echo "apple repository: refusing non-repository destination $relative" >&2
  exit 1
fi
if [[ -e "$destination/.git" ]]; then
  # Tracked changes would be lost or conflict with the fast-forward below, so
  # they stop the run. Untracked files (a local .env, scratch notes) are left
  # alone by fetch, switch and ff-only merge, so they do not.
  [[ -z $(git -C "$destination" status --porcelain --untracked-files=no) ]] || {
    echo "apple repository: refusing dirty checkout $relative; not switched (dirty-worktree)" >&2; exit 1;
  }
else
  mkdir -p "$(dirname "$destination")"
  if [[ "$mode" == online && "$remote_available" == no ]]; then
    echo "apple repository: cannot read $url and $relative has no checkout to select from" >&2; exit 1
  elif [[ "$mode" == online ]]; then
    clone_branch=$remote_default
    [[ -z "$remote_requested" ]] || clone_branch=$requested
    clone_args=(--quiet --depth=1 --single-branch --branch "$clone_branch" "$url")
    clone_phase=online-clone
  else
    echo "apple repository: offline checkout missing from copied disk: $relative" >&2; exit 2
  fi
  staging="$destination.forge-clone-$$"
  [[ ! -e "$staging" ]] || { echo "apple repository: staging path already exists for $relative" >&2; exit 1; }
  trap 'rm -rf -- "$staging"' EXIT
  for attempt in 1 2 3; do
    if output=$(git clone "${clone_args[@]}" "$staging" 2>&1); then
      break
    fi
    rm -rf -- "$staging"
    if (( attempt == 3 )) || ! retryable_git_error "$output"; then
      printf 'apple repository: %s failed (attempt %s/3)\n%s\n' "$clone_phase" "$attempt" "$output" >&2
      exit 1
    fi
    printf 'apple repository: %s interrupted; retrying (%s/3)\n' "$clone_phase" "$attempt" >&2
    sleep "$attempt"
  done
  [[ ! -e "$destination" ]] || { echo "apple repository: destination appeared during clone for $relative" >&2; exit 1; }
  mv -- "$staging" "$destination"
  trap - EXIT

fi

# fetch_remote makes refs/remotes/origin/$1 the remote head $2, fetching only
# when the copied disk's ref is stale.
fetch_remote() {
  local cached
  cached=$(git -C "$destination" rev-parse -q --verify "refs/remotes/origin/$1" || true)
  if [[ "$cached" != "$2" ]]; then
    retry_git fetch git -C "$destination" fetch --quiet origin "+refs/heads/$1:refs/remotes/origin/$1" >/dev/null
  fi
}
has_ref() { git -C "$destination" show-ref --verify --quiet "$1"; }

if [[ "$mode" == offline ]]; then
  # The copied disk's origin refs stand in for the remote.
  has_ref "refs/remotes/origin/$requested" && remote_requested=yes
  for candidate in master main; do
    if has_ref "refs/remotes/origin/$candidate"; then
      remote_default=$candidate
      break
    fi
  done
fi

ref_source=remote
reason=''
if [[ -n "$remote_requested" ]]; then
  selected=$requested
  [[ "$mode" == offline ]] || fetch_remote "$selected" "$remote_requested"
elif has_ref "refs/heads/$requested"; then
  selected=$requested
  ref_source=local
  reason=remote-absent
  [[ "$remote_available" == yes ]] || reason=remote-unavailable
elif [[ "$remote_available" == no ]]; then
  echo "apple repository: cannot read $url and $relative has no local $requested branch; not falling back to the default" >&2
  exit 1
elif [[ -n "$remote_default" ]]; then
  selected=$remote_default
  reason=branch-absent
  [[ "$mode" == offline ]] || fetch_remote "$selected" "$remote_default_commit"
else
  echo "apple repository: no requested/master/main ref in $relative" >&2; exit 1
fi

if [[ "$ref_source" == local ]]; then
  git -C "$destination" switch --quiet "$selected"
elif has_ref "refs/heads/$selected"; then
  git -C "$destination" switch --quiet "$selected"
  remote_ref="refs/remotes/origin/$selected"
  if git -C "$destination" merge-base --is-ancestor HEAD "$remote_ref"; then
    git -C "$destination" merge --quiet --ff-only "$remote_ref"
  else
    ref_source=local
    if git -C "$destination" merge-base --is-ancestor "$remote_ref" HEAD; then
      [[ -n "$reason" ]] || reason=local-ahead
      echo "apple repository: $relative has local commits beyond origin/$selected; preserving them" >&2
    else
      [[ -n "$reason" ]] || reason=local-diverged
      echo "apple repository: $relative has history diverged from origin/$selected; preserving it" >&2
    fi
  fi
else
  git -C "$destination" switch --quiet --create "$selected" --track "origin/$selected"
fi

commit=$(git -C "$destination" rev-parse HEAD)
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$relative" "$requested" "$selected" "$commit" "$mode" "$ref_source" "${reason:--}"
