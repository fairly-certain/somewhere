#!/usr/bin/env bash
# Materialise a task pack's starting tree: its fixture with its overlay on top.
#
#   evals/scripts/lib/prepare-task.sh <task-dir> <dest-dir>
#
# The task's task.yaml names `fixture:` (relative to the repository root) and, optionally,
# `overlay:` (relative to the task directory). dest-dir must not exist or must be empty.
set -euo pipefail

usage() {
  echo "usage: $0 <task-dir> <dest-dir>" >&2
  exit 2
}

[[ $# -eq 2 ]] || usage
task_dir=$(cd "$1" && pwd)
dest=$2
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/../../.." && pwd)

# yaml_scalar <file> <key>: a top-level `key: value` scalar, unquoted.
yaml_scalar() {
  sed -n "s/^$2:[[:space:]]*//p" "$1" | head -n 1 | sed -e 's/[[:space:]]*#.*$//' -e "s/^[\"']//" -e "s/[\"']$//"
}

fixture=$(yaml_scalar "$task_dir/task.yaml" fixture)
overlay=$(yaml_scalar "$task_dir/task.yaml" overlay)
[[ -n "$fixture" ]] || { echo "$task_dir/task.yaml names no fixture" >&2; exit 2; }
[[ -d "$repo_root/$fixture" ]] || { echo "no fixture directory $repo_root/$fixture" >&2; exit 2; }

if [[ -e "$dest" ]] && [[ -n "$(ls -A "$dest")" ]]; then
  echo "$dest exists and is not empty" >&2
  exit 2
fi
mkdir -p "$dest"
(cd "$repo_root/$fixture" && tar --exclude=node_modules --exclude=.git -cf - .) | (cd "$dest" && tar -xf -)
if [[ -n "$overlay" ]]; then
  [[ -d "$task_dir/$overlay" ]] || { echo "no overlay directory $task_dir/$overlay" >&2; exit 2; }
  (cd "$task_dir/$overlay" && tar -cf - .) | (cd "$dest" && tar -xf -)
fi
