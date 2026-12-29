#!/bin/sh
# Runs the setup command or one job of `sw fanout` on a machine, and prints one line of facts,
# then the collected files as base64 when they are small enough to come with the answer.
#
#   run.sh setup|job ATTEMPT KEY TREE LIMIT INLINE WANTED PATTERNS -- COMMAND...
#
# ATTEMPT is a number that only goes up on one machine, KEY the setup hash or the job, TREE the
# hash of the folder the caller expects here, LIMIT the seconds the command may take, INLINE the
# most bytes to answer with, WANTED the attempts whose archives the caller is still to fetch,
# and PATTERNS shell words quoted by the caller, with only their wildcards bare. It is sent with
# the folder, so a job costs one call.
#
# A machine does one thing at a time, and the newest attempt is the one that counts. A caller
# that gave up on an attempt cannot know whether it still runs, or has yet to start. So every
# attempt has a folder of its own under run/, makes it first, and then looks at the others: it
# stops the older ones, and goes no further when there is a newer one. Whichever of two comes
# second sees the first, so an older attempt that comes late does nothing here.
set -u

# A process group for all of this, so that a newer attempt can stop the whole of it.
if [ "$1" = grouped ]; then
  shift
elif command -v setsid >/dev/null 2>&1; then
  setsid sh "$0" grouped "$@" </dev/null &
  wait "$!"
  exit
fi

cd "$(dirname "$0")/.." || exit 70
c=.sw-fanout
mode=$1 attempt=$2 key=$3 tree=$4 limit=$5 inline=$6 wanted=$7 patterns=$8
shift 9
a=$c/run/$attempt
nl='
'

fail() {
  rm -f "$a/runner"
  echo "SWF error $1"
  exit 0
}

# Milliseconds from any fixed point. Not every date command can print them.
now() {
  if read -r up _ 2>/dev/null </proc/uptime; then
    ms="${up%.*}${up#*.}0"
    while [ "${#ms}" -gt 1 ] && [ "${ms#0}" != "$ms" ]; do ms="${ms#0}"; done
    echo "$ms"
  else
    echo "$(date +%s)000"
  fi
}

# When process $1 started. With its number that names one process, as numbers are used again.
started() { sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | cut -d ' ' -f 20; }

# Whether anything in process group $1 still runs. A zombie does not.
alive() {
  if [ ! -r /proc/self/stat ]; then
    kill -0 "-$1" 2>/dev/null
    return
  fi
  cat /proc/[0-9]*/stat 2>/dev/null | sed 's/^.*) //' | while read -r state _ group _; do
    if [ "$group" = "$1" ] && [ "$state" != Z ]; then echo alive; fi
  done | grep -q alive
}

# Stops the group whose first process the file $1 names, and waits until it is gone.
stop() {
  read -r pid noted since <"$1" || return 0
  # The numbers mean nothing after a restart, or once another process has them.
  [ "$noted" = "$boot" ] || return 0
  is=$(started "$pid")
  if [ -n "$is" ] && [ "$is" != "$since" ]; then return 0; fi
  kill -9 "-$pid" 2>/dev/null || kill -9 "$pid" 2>/dev/null
  tries=0
  while alive "$pid"; do
    tries=$((tries + 1))
    if [ "$tries" -gt 50 ]; then return 1; fi
    sleep 0.1 2>/dev/null || sleep 1
  done
}

# The files the patterns match, one a line. Their quoting is the caller's, so eval is safe.
matches() {
  eval "set -- $patterns"
  for f; do
    if [ -e "$f" ] || [ -L "$f" ]; then printf './%s\n' "$f"; fi
  done
}

# Whether $1 is in this folder once every link on the way to it is followed.
inside() {
  p=$1 hops=0
  while [ -L "$p" ]; do
    hops=$((hops + 1))
    if [ "$hops" -gt 40 ]; then return 1; fi
    to=$(readlink "$p") || return 1
    case $to in /*) p=$to ;; *) p=$(dirname "$p")/$to ;; esac
  done
  if [ -d "$p" ]; then
    p=$(cd -P "$p" 2>/dev/null && pwd -P) || return 1
  else
    p=$(cd -P "$(dirname "$p")" 2>/dev/null && pwd -P)/$(basename "$p")
  fi
  case $p in "$here"/*) ;; *) return 1 ;; esac
}

canon_dir() { (cd -P "$1" 2>/dev/null && pwd -P); }

# Walks one directory without -L, checking every symlink with inside before descending into it.
# Tracks canonical directories already visited in $visited to prevent symlink loops.
walk() {
  target=$1
  real=$(canon_dir "$target") || return 0
  case "$nl$visited$nl" in *"$nl$real$nl"*) return 0 ;; esac
  visited="$visited$nl$real"
  find -H "$target" \( -type f -o -type l \) -print 2>/dev/null | while IFS= read -r entry; do
    if [ -L "$entry" ]; then
      if ! inside "$entry"; then
        echo "$entry" >>"$a/outside"
      elif [ -f "$entry" ]; then
        printf '%s\n' "$entry"
      elif [ -d "$entry" ]; then
        walk "$entry"
      fi
    else
      printf '%s\n' "$entry"
    fi
  done
}

# The files a job leaves, one a line: what its patterns match and all that is below. Links are
# followed as long as they stay in this folder. One that leads out is noted instead.
collect() {
  visited=''
  matches | while IFS= read -r f; do
    if ! inside "$f"; then
      echo "$f" >>"$a/outside"
    elif [ -d "$f" ]; then
      walk "$f"
    elif [ -f "$f" ]; then
      printf '%s\n' "$f"
    fi
  done | LC_ALL=C sort -u
}

here=$(pwd -P)
boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)
mkdir -p "$c/run"
if ! mkdir "$a" 2>/dev/null; then
  echo "SWF error attempt $attempt has run here already"
  exit 0
fi
echo "$$ $boot $(started $$)" >"$a/runner" || exit 70
for d in "$c"/run/*; do
  n=${d##*/}
  if [ "$n" -gt "$attempt" ] 2>/dev/null; then
    rm -rf "$a"
    fail "attempt $attempt came after attempt $n"
  fi
done
for d in "$c"/run/*; do
  n=${d##*/}
  [ "$n" -lt "$attempt" ] 2>/dev/null || continue
  if [ -f "$d/runner" ]; then
    # It never got to its end: the caller gave up on it, or this machine did.
    stop "$d/runner" || fail "attempt $n does not stop"
    if [ -f "$d/command" ]; then stop "$d/command" || fail "attempt $n does not stop"; fi
  else
    case " $wanted " in *" $n "*) continue ;; esac
  fi
  rm -rf "$d"
done

# The folder just sent is complete once this runs, which is when its description takes effect.
if [ "$(cat "$c/tree.new" 2>/dev/null)" = "$tree" ]; then
  while IFS= read -r f; do rm -f "./$f" 2>/dev/null; done <"$c/gone"
  { mv -f "$c/manifest.new" "$c/manifest" && mv -f "$c/tree.new" "$c/tree"; } || fail "cannot write in $PWD"
  rm -f "$c/sending"
fi
[ "$(cat "$c/tree" 2>/dev/null)" = "$tree" ] || fail "the folder on this machine is not the one that was sent"

if [ "$mode" = setup ]; then
  rm -f "$c/setup"
elif [ -n "$patterns" ]; then
  # A file an earlier job left would pass for this one's, also one in a folder that matches.
  # Files that were sent stay. A link is removed, not followed.
  matches >"$a/want"
  if [ -s "$a/want" ]; then
    { echo ./ && cut -d ' ' -f 3- "$c/manifest" | sed 's|^|./|'; } >"$a/sent"
    while IFS= read -r f; do
      up=${f%/*}
      if [ "$(cd -P "$up" 2>/dev/null && pwd -P)" = "$here" ] || inside "$up"; then find "$f" ! -type d ! -path "*$nl*"; fi
    done <"$a/want" | LC_ALL=C grep -vxF -f "$a/sent" | while IFS= read -r p; do rm -f -- "$p"; done
  fi
fi

began=$(now)
if command -v timeout >/dev/null 2>&1; then set -- timeout -k 10 "$limit" "$@"; fi
# The command gets a group of its own too, as timeout would leave this one. It notes itself
# before it starts, and then looks for a newer attempt, which may have missed the note.
# shellcheck disable=SC2016 # it expands in the shell it is for
set -- sh -c 'a=$1
echo "$$ $2 $(sed "s/^.*) //" "/proc/$$/stat" 2>/dev/null | cut -d " " -f 20)" >"$a/command" || exit 70
for d in "${a%/*}"/*; do
  if [ "${d##*/}" -gt "${a##*/}" ] 2>/dev/null; then exit 70; fi
done
shift 2
exec "$@"' sw-fanout "$a" "$boot" "$@"
if command -v setsid >/dev/null 2>&1; then set -- setsid "$@"; fi
SW_JOB=$key "$@" </dev/null >"$a/log" 2>&1 &
wait "$!"
status=$?
rm -f "$a/command"
took=$(($(now) - began))

if [ "$mode" = setup ]; then
  if [ "$status" = 0 ]; then echo "$key" >"$c/setup"; fi
  echo "SWF ok status=$status ms=$took"
  tail -c 4096 "$a/log"
  rm -f "$a"/*
  exit 0
fi

tail -c 65536 "$a/log" >"$a/output"
echo "./$a/output" >"$a/list"
if [ "$status" = 0 ] && [ -n "$patterns" ]; then collect >>"$a/list"; fi
archive=$a/files.tar.gz
if ! { tar -c -h -f - -T "$a/list" 2>"$a/tar.err" && : >"$a/packed"; } | gzip -1 >"$archive" || [ ! -f "$a/packed" ]; then
  why=$(head -n 1 "$a/tar.err")
  rm -f "$a"/*
  fail "cannot pack the files: $why"
fi
outside=0
if [ -f "$a/outside" ]; then outside=$(sort -u "$a/outside" | wc -l | tr -d '[:space:]'); fi
if command -v sha256sum >/dev/null 2>&1; then sum=$(sha256sum <"$archive"); else sum=$(shasum -a 256 <"$archive"); fi
bytes=$(wc -c <"$archive" | tr -d '[:space:]')
echo "SWF ok status=$status ms=$took bytes=$bytes outside=$outside sha256=${sum%% *} archive=$PWD/$archive"
if [ "$bytes" -le "$inline" ]; then
  base64 <"$archive"
  rm -f "$archive"
fi
# The folder stays, empty, so that an attempt older than this one is still refused.
rm -f "$a/log" "$a/output" "$a/list" "$a/tar.err" "$a/packed" "$a/sent" "$a/want" "$a/outside" "$a/runner"
