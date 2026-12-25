#!/bin/sh
# Runs the setup command or one job of `sw fanout` on a machine, and prints one line of facts,
# then the collected files as base64 when they are small enough to come with the answer.
#
#   run.sh setup|job KEY TREE LIMIT INLINE PATTERNS -- COMMAND...
#
# KEY is the setup hash or the job, TREE the hash of the folder the caller expects here, LIMIT
# the seconds the command may take, INLINE the most bytes to answer with, and PATTERNS shell
# words quoted by the caller, with only their wildcards bare. It is sent with the folder, so a
# job costs one call.
set -u
cd "$(dirname "$0")/.." || exit 70
c=.sw-fanout
mode=$1 key=$2 tree=$3 limit=$4 inline=$5 patterns=$6
shift 7

fail() {
  echo "SWF error $1"
  exit 0
}

# Milliseconds from any fixed point. Not every date command can print them.
now() {
  if read -r up _ 2>/dev/null </proc/uptime; then echo "${up%.*}${up#*.}0"; else echo "$(date +%s)000"; fi
}

# The files the patterns match, one a line. Their quoting is the caller's, so eval is safe.
matches() {
  eval "set -- $patterns"
  for f; do
    if [ -e "$f" ]; then printf './%s\n' "$f"; fi
  done
}

# A copy that lost the race, or a caller that went away, can leave its command running. The
# process numbers mean nothing after a restart, so the boot is part of the note.
boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)
if [ -s "$c/pid" ]; then
  read -r runner child noted <"$c/pid"
  if [ "$noted" = "$boot" ]; then
    kill -9 "$runner" 2>/dev/null
    kill -9 "-$child" 2>/dev/null || kill -9 "$child" 2>/dev/null
  fi
  rm -f "$c/pid"
fi

# The folder just sent is complete once this runs, which is when its description takes effect.
if [ "$(cat "$c/tree.new" 2>/dev/null)" = "$tree" ]; then
  while IFS= read -r f; do rm -f "./$f" 2>/dev/null; done <"$c/gone"
  { mv -f "$c/manifest.new" "$c/manifest" && mv -f "$c/tree.new" "$c/tree"; } || fail "cannot write in $PWD"
fi
[ "$(cat "$c/tree" 2>/dev/null)" = "$tree" ] || fail "the folder on this machine is not the one that was sent"

if [ "$mode" = setup ]; then
  rm -f "$c/setup"
elif [ -n "$patterns" ]; then
  # A file an earlier run left would pass for this job's. Files that were sent stay.
  matches | while IFS= read -r f; do
    if [ -f "$f" ] && ! cut -d ' ' -f 3- "$c/manifest" | grep -qxF -- "${f#./}"; then rm -f "$f"; fi
  done
fi
# Archives of jobs long since collected.
find "$c" -name 'out-*' -mmin +60 -exec rm -f {} + 2>/dev/null

began=$(now)
if command -v timeout >/dev/null 2>&1; then set -- timeout -k 10 "$limit" "$@"; fi
# Its own process group, so that the whole of it can be stopped.
if command -v setsid >/dev/null 2>&1; then set -- setsid "$@"; fi
SW_JOB=$key "$@" </dev/null >"$c/log" 2>&1 &
child=$!
echo "$$ $child $boot" >"$c/pid"
wait "$child"
status=$?
rm -f "$c/pid"
took=$(($(now) - began))

if [ "$mode" = setup ]; then
  if [ "$status" = 0 ]; then echo "$key" >"$c/setup"; fi
  echo "SWF ok status=$status ms=$took"
  tail -c 4096 "$c/log"
  exit 0
fi

tail -c 65536 "$c/log" >"$c/output"
echo "./$c/output" >"$c/list"
if [ "$status" = 0 ] && [ -n "$patterns" ]; then matches >>"$c/list"; fi
archive="$c/out-$key-$$.tar.gz"
if ! { tar -c -h -f - -T "$c/list" 2>"$c/tar.err" && : >"$archive.ok"; } | gzip -1 >"$archive" || [ ! -f "$archive.ok" ]; then
  fail "cannot pack the files: $(head -n 1 "$c/tar.err")"
fi
rm -f "$archive.ok"
tmp=$archive
if command -v sha256sum >/dev/null 2>&1; then sum=$(sha256sum <"$tmp"); else sum=$(shasum -a 256 <"$tmp"); fi
bytes=$(wc -c <"$archive" | tr -d '[:space:]')
echo "SWF ok status=$status ms=$took bytes=$bytes sha256=${sum%% *} archive=$PWD/$archive"
if [ "$bytes" -le "$inline" ]; then
  base64 <"$archive"
  rm -f "$archive"
fi
