#!/usr/bin/env bash
# Forge pre-merge-commit hook. Install with `make hooks`.
#
# A lane branch is linear (docs/contributing/README.md, "Requests and grants"): the merge
# queue rebases it on main, and a rebase replays a merge's parents and drops its resolution,
# so what landed would not be what the orchestrator read. Git runs this hook before it makes a
# merge commit, octopus and --no-ff merges included, and this refuses one on a branch under
# lane/<lane>/ but lane/orchestrator/. A merge that stops on a conflict is committed by git
# commit, whose pre-commit hook refuses it (forge-lane check sees MERGE_HEAD), and the queue
# refuses any merge commit in a lane branch whatever made it.
set -euo pipefail

branch="$(git symbolic-ref --quiet --short HEAD || true)"
case "$branch" in
lane/orchestrator/*) ;;
lane/*/*)
  echo "pre-merge-commit: $branch is a lane branch, and a lane branch is linear: rebase it on main instead of merging" >&2
  exit 1
  ;;
esac
