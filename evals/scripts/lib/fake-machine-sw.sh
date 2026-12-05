#!/usr/bin/env bash
# Test double for `sw`, for the hermetic tests of the eval scripts. It plays one machine whose
# home is the directory FAKE_GUEST_HOME, and really runs what it is given there, so a test can
# compare the tree a script seeded or read back with the tree it started from.
#
#   fs run <machine> [--root <dir>] -- <argv...>   runs argv in the home or the root
#   fs write <machine> <path> --root <dir> --from <file>
#   fs read <machine> <path> --root <dir>
#   fs eval <machine> --root <dir> --code <js>     prints the root's files as a JSON array
#
# FAKE_SW_LOG          every call appends "<verb> <subverb>" and its argument count here
# FAKE_GUEST_PATH      the PATH argv runs with; leave tar out of it to play a machine without tar
# FAKE_SW_CORRUPT_READ 1 makes `fs read` print bytes that are not base64 of a gzipped tar
# FAKE_SW_MAX_ARG_BYTES `fs run` fails, as a provider with a command limit does, when its
#                      argv is longer than this many bytes in total
# FAKE_SW_FAIL_RUN_CONTAINING  `fs run` fails before it runs anything when its argv holds
#                      this text: a call the provider lost
# FAKE_SW_EVAL_LISTING what `fs eval` prints in place of the root's real file list
set -euo pipefail

home=${FAKE_GUEST_HOME:?}
[[ -z "${FAKE_SW_LOG:-}" ]] || printf '%s %s argc=%d\n' "${1:-}" "${2:-}" "$#" >>"$FAKE_SW_LOG"

[[ "${1:-}" == fs ]] || { echo "fake sw: unexpected call: ${1:-} ${2:-}" >&2; exit 1; }
verb=${2:-}
shift 3 # fs <verb> <machine>

root="" from="" path="" argv=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) root=$2; shift 2 ;;
    --from) from=$2; shift 2 ;;
    --code) shift 2 ;;
    --) shift; argv=("$@"); break ;;
    *) path=$1; shift ;;
  esac
done
dir="$home${root:+/$root}"
if [[ -n "$root" && ! -d "$dir" ]]; then
  echo "SW_PROVIDER_FAILED: root_not_found: $root: no such directory" >&2
  exit 1
fi

case "$verb" in
  run)
    if [[ -n "${FAKE_SW_MAX_ARG_BYTES:-}" ]]; then
      joined="${argv[*]}"
      if [[ ${#joined} -gt $FAKE_SW_MAX_ARG_BYTES ]]; then
        echo "SW_FS_RUN_FAILED: command exited with status 1" >&2
        exit 1
      fi
    fi
    if [[ -n "${FAKE_SW_FAIL_RUN_CONTAINING:-}" && "${argv[*]}" == *"$FAKE_SW_FAIL_RUN_CONTAINING"* ]]; then
      echo "SW_PROVIDER_FAILED: the call did not reach the machine" >&2
      exit 1
    fi
    cd "$dir"
    PATH=${FAKE_GUEST_PATH:-$PATH} "${argv[@]}"
    ;;
  write)
    mkdir -p "$(dirname "$dir/$path")"
    cp "$from" "$dir/$path"
    ;;
  read)
    if [[ "${FAKE_SW_CORRUPT_READ:-0}" == 1 ]]; then
      echo "not an archive"
    else
      cat "$dir/$path"
    fi
    ;;
  eval)
    if [[ -n "${FAKE_SW_EVAL_LISTING:-}" ]]; then
      echo "$FAKE_SW_EVAL_LISTING"
      exit 0
    fi
    cd "$dir"
    find . -type f -not -path '*/node_modules/*' -not -path '*/.git/*' -not -path './.sw-bulk-*' | sed 's|^\./||' | sort | jq -R . | jq -sc .
    ;;
  *) echo "fake sw: unexpected fs verb: $verb" >&2; exit 1 ;;
esac
