#!/usr/bin/env bash
# Align a base/seed repository before local database setup. No stale-ref fallback,
# resets or stashes: failed network access and local work require human review.
set -euo pipefail
repo=${1:?usage: refresh-default-repo.sh REPOSITORY}
status=$(git -C "$repo" status --porcelain)
if [ -n "$status" ]; then
  echo "Cannot refresh $repo: uncommitted changes; preserving local work." >&2
  exit 1
fi
git -C "$repo" fetch -q --prune origin
selected=
for candidate in master main; do
  if git -C "$repo" show-ref --verify --quiet "refs/remotes/origin/$candidate"; then
    selected=$candidate
    break
  fi
done
if [ -z "$selected" ]; then
  echo "Cannot refresh $repo: origin has neither master nor main." >&2
  exit 1
fi
if git -C "$repo" show-ref --verify --quiet "refs/heads/$selected"; then
  git -C "$repo" checkout -q "$selected"
else
  git -C "$repo" checkout -q -t "origin/$selected"
fi
git -C "$repo" merge -q --ff-only "origin/$selected"
if [ "$(git -C "$repo" rev-parse HEAD)" != "$(git -C "$repo" rev-parse "origin/$selected")" ]; then
  echo "Cannot refresh $repo: local commits beyond origin/$selected; preserving them." >&2
  exit 1
fi
printf '   %-50s %s\n' "$repo" "$selected"
