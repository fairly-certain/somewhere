#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034 # bulk_strategy and bulk_calls are read by the sourcing script
# shellcheck disable=SC2016 # the guest scripts below expand on the machine, not here
# Bulk tree transfer for the eval scripts (run-task.sh, tier0-workspace-bench.sh): one gzipped
# tar per direction instead of one `sw fs write` or `sw fs read` call per file. Each call is a
# round trip to the machine's provider, about 350 ms on a remote sandbox, so a 16-file tree
# costs 6 s per direction file by file. Source this file; do not run it.
#
#   bulk_seed <machine> <root> <local-dir> [exclude...]
#       Sends local-dir to ~/<root> on the machine. A tree whose base64 gzipped tar is at most
#       EVAL_BULK_ARGV_MAX_BYTES travels as the argv of one `sw fs run` call (strategy
#       bulk-argv, 1 call). A larger tree, or one whose one-call seed the provider refused,
#       goes up through `sw fs write` and is unpacked in place (strategy bulk-archive, 3
#       calls plus the uploader's chunks).
#   bulk_readback <machine> <root> <local-dest> <remove-remote-archive: 0|1> [exclude...]
#       Packs ~/<root> on the machine (1 call), reads the archive back (1 call) and unpacks it
#       into local-dest. Only regular files and directories are accepted: an archive with a
#       link, a device, an absolute path or a `..` component is refused, since the tree is
#       whatever an agent left behind.
#
# Each exclude is a tar --exclude pattern (`node_modules`, `.git`). Both functions return 0
# on success, BULK_UNSUPPORTED (67) when the host or the machine lacks a tool the transfer
# needs (tar, gzip, base64, mktemp, or a tar that takes --exclude: BusyBox tar does not, so a
# BusyBox machine seeds in bulk and reads back file by file), and another non-zero status
# on any other failure. They never leave a half-written tree that a per-file fallback would
# not overwrite, nor a transfer file in the tree, so the caller falls back to its per-file
# loop on any non-zero status. They set bulk_strategy and bulk_calls (the calls really made)
# for the caller's scorecard row. BULK_DRY_RUN=1 prints what would be sent and sends nothing.
#
# The bulk paths carry more than the per-file loops do: file modes, empty directories and
# files at any depth. The per-file read-back in run-task.sh writes every file 0644, drops
# empty directories and lists 12 levels. The other way round, `.git` as an exclude drops a
# file named .git as well as the directory, which the per-file listing keeps. Neither
# difference changes a public task's grade; a task that depends on one should say which
# --transfer-mode it needs.
#
# SOMEWHERE_BIN names the CLI (default sw).

BULK_UNSUPPORTED=67
# One argv string: Linux refuses a single argument of 128 KiB or more (MAX_ARG_STRLEN).
: "${EVAL_BULK_ARG_BYTES:=98304}"
# The whole base64 payload sent as argv. Beyond it the tree goes up as a file. Measured on
# 5 December 2026 with trees of random bytes: Boat ran payloads up to about 60,400 bytes
# (44 KiB of data) and failed one of about 65,900 bytes (48 KiB) with status 1, however it
# was chunked; Daytona and Firecracker ran about 699,000 bytes (512 KiB). The default stays
# well under the smallest of those. The public task trees are about 9,000 bytes.
: "${EVAL_BULK_ARGV_MAX_BYTES:=40960}"

bulk_strategy=""
bulk_calls=0

_bulk_sw() {
  "${SOMEWHERE_BIN:-sw}" "$@"
}

# _bulk_host_ready: the host has the tools both directions need.
_bulk_host_ready() {
  local tool
  for tool in tar gzip base64; do
    command -v "$tool" >/dev/null 2>&1 || return 1
  done
}

# _bulk_b64_decode <in> <out>: GNU and current macOS take -d; older macOS takes -D.
_bulk_b64_decode() {
  base64 -d <"$1" >"$2" 2>/dev/null || base64 -D <"$1" >"$2" 2>/dev/null
}

# _bulk_exclude_args <exclude...>: prints one --exclude=<pattern> per line.
_bulk_exclude_args() {
  local pattern
  for pattern in "$@"; do
    printf -- '--exclude=%s\n' "$pattern"
  done
}

# The script the machine runs for bulk-argv: $1 is the root, the rest is the base64 payload
# split across arguments. gzip's CRC makes tar fail on a truncated or corrupted payload.
# -o keeps a root guest from restoring the host's owner.
_bulk_seed_argv_script='command -v tar >/dev/null 2>&1 && command -v gzip >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1 || exit 67
set -e
root=$1
shift
mkdir -p -- "$root"
printf %s "$@" | base64 -d | tar -xzof - -C "$root"'

# The script the machine runs inside the root for bulk-archive.
_bulk_seed_archive_script='trap "rm -f .sw-bulk-seed.tgz" EXIT
command -v tar >/dev/null 2>&1 && command -v gzip >/dev/null 2>&1 || exit 67
set -e
tar -xzof .sw-bulk-seed.tgz'

# The script the machine runs inside the root to pack it. The archive is built in a temporary
# directory outside the root: an archive written into the directory tar is reading changes
# that directory, and tar then fails with "file changed as we read it". It is a file and not
# a pipeline into base64 so that a failing tar fails the call. Only the base64 text lands in
# the root, after tar has finished, for `sw fs read` to fetch. base64 reads stdin because
# macOS base64 takes no file argument. A tar without --exclude (BusyBox) is unsupported.
_bulk_readback_script='for tool in tar gzip base64 mktemp; do
  command -v "$tool" >/dev/null 2>&1 || exit 67
done
set -e
rm -f .sw-bulk-readback.b64
tmp=$(mktemp -d "${TMPDIR:-/tmp}/sw-bulk-readback.XXXXXX")
trap "rm -rf \"\$tmp\"" EXIT
mkdir "$tmp/empty"
tar -cf /dev/null --exclude=probe -C "$tmp/empty" . >/dev/null 2>&1 || exit 67
tar -czf "$tmp/readback.tgz" "$@" .
base64 <"$tmp/readback.tgz" >"$tmp/readback.b64"
mv "$tmp/readback.b64" .sw-bulk-readback.b64'

bulk_seed() {
  local machine=$1 root=$2 src=$3
  shift 3
  bulk_strategy="" bulk_calls=0
  _bulk_host_ready || return "$BULK_UNSUPPORTED"
  [[ -d "$src" ]] || { echo "bulk_seed: no directory $src" >&2; return 2; }

  local -a excludes=()
  local _exclude
  while IFS= read -r _exclude; do
    [[ -n "$_exclude" ]] && excludes+=("$_exclude")
  done < <(_bulk_exclude_args "$@")
  local tmp status=0
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/sw-bulk-seed.XXXXXX") || return 1
  # COPYFILE_DISABLE keeps macOS tar from adding ._ resource-fork members.
  if ! COPYFILE_DISABLE=1 tar -czf "$tmp/seed.tgz" -C "$src" ${excludes[@]+"${excludes[@]}"} .; then
    rm -rf "$tmp"
    return 1
  fi
  local payload
  if ! base64 <"$tmp/seed.tgz" >"$tmp/seed.b64"; then
    rm -rf "$tmp"
    return 1
  fi
  payload=$(tr -d '\n' <"$tmp/seed.b64")

  local use_archive=1
  if [[ ${#payload} -le $EVAL_BULK_ARGV_MAX_BYTES ]]; then
    use_archive=0
    bulk_strategy="bulk-argv"
    local -a chunks=()
    local offset
    for (( offset = 0; offset < ${#payload}; offset += EVAL_BULK_ARG_BYTES )); do
      chunks+=("${payload:offset:EVAL_BULK_ARG_BYTES}")
    done
    if [[ ${BULK_DRY_RUN:-0} -eq 1 ]]; then
      printf '[dry-run] bulk seed %s -> %s:~/%s: %d base64 bytes of gzipped tar as %d argv chunk(s) of one %s fs run call\n' \
        "$src" "$machine" "$root" "${#payload}" "${#chunks[@]}" "${SOMEWHERE_BIN:-sw}"
    else
      bulk_calls=1
      _bulk_sw fs run "$machine" -- sh -c "$_bulk_seed_argv_script" sw-bulk-seed "$root" ${chunks[@]+"${chunks[@]}"} >/dev/null || status=$?
      if [[ $status -ne 0 && $status -ne $BULK_UNSUPPORTED ]]; then
        # A provider with a smaller command limit than EVAL_BULK_ARGV_MAX_BYTES fails here.
        echo "bulk_seed: the one-call seed of ${#payload} base64 bytes failed (status $status); sending the archive as a file" >&2
        use_archive=1 status=0
      fi
    fi
  fi
  if [[ $use_archive -eq 1 ]]; then
    bulk_strategy="bulk-archive"
    if [[ ${BULK_DRY_RUN:-0} -eq 1 ]]; then
      printf '[dry-run] bulk seed %s -> %s:~/%s: %d base64 bytes exceed EVAL_BULK_ARGV_MAX_BYTES=%d; mkdir, %s fs write of the archive, one fs run to unpack\n' \
        "$src" "$machine" "$root" "${#payload}" "$EVAL_BULK_ARGV_MAX_BYTES" "${SOMEWHERE_BIN:-sw}"
    else
      bulk_calls=$((bulk_calls + 1))
      _bulk_sw fs run "$machine" -- mkdir -p -- "$root" >/dev/null || status=$?
      if [[ $status -eq 0 ]]; then
        bulk_calls=$((bulk_calls + 1))
        _bulk_sw fs write "$machine" .sw-bulk-seed.tgz --root "$root" --from "$tmp/seed.tgz" >/dev/null || status=$?
        if [[ $status -eq 0 ]]; then
          bulk_calls=$((bulk_calls + 1))
          _bulk_sw fs run "$machine" --root "$root" -- sh -c "$_bulk_seed_archive_script" >/dev/null || status=$?
        fi
        if [[ $status -ne 0 ]]; then
          # The unpack script removes the archive itself, but only when it starts: a call
          # that fails before the machine runs it, or a half-finished upload, leaves the
          # archive in the tree the per-file fallback seeds next.
          bulk_calls=$((bulk_calls + 1))
          _bulk_sw fs run "$machine" --root "$root" -- rm -f .sw-bulk-seed.tgz >/dev/null 2>&1 || true
        fi
      fi
    fi
  fi
  rm -rf "$tmp"
  return "$status"
}

# _bulk_listing_is_safe <verbose-listing> <names>: every member is a regular file or a
# directory, with a relative path and no `..` component. GNU tar lists a hard link as
# `h...`, but bsdtar lists it as `-... name link to target`, so any `link to` line is
# refused as well, and so is ` -> `. A file whose own name holds one of those is refused
# too; the caller then reads file by file.
_bulk_listing_is_safe() {
  local listing=$1 names=$2
  [[ -n "$listing" && -n "$names" ]] || return 1
  if grep -qv '^[-d]' <<<"$listing"; then
    return 1
  fi
  if grep -Eq ' link to | -> ' <<<"$listing"; then
    return 1
  fi
  if grep -Eq '^/|(^|/)\.\.(/|$)' <<<"$names"; then
    return 1
  fi
}

# _bulk_archive_is_safe <tgz>: the archive lists, and its listing is safe.
_bulk_archive_is_safe() {
  local listing names
  listing=$(tar -tzvf "$1" 2>/dev/null) || return 1
  names=$(tar -tzf "$1" 2>/dev/null) || return 1
  _bulk_listing_is_safe "$listing" "$names"
}

bulk_readback() {
  local machine=$1 root=$2 dest=$3 remove_remote=$4
  shift 4
  bulk_strategy="" bulk_calls=0
  _bulk_host_ready || return "$BULK_UNSUPPORTED"

  local -a excludes=()
  local _exclude
  # ./.sw-bulk-* names this library's own transfer files at the top of the root only, as
  # the per-file listing in run-task.sh does.
  while IFS= read -r _exclude; do
    [[ -n "$_exclude" ]] && excludes+=("$_exclude")
  done < <(_bulk_exclude_args './.sw-bulk-*' "$@")
  if [[ ${BULK_DRY_RUN:-0} -eq 1 ]]; then
    bulk_strategy="bulk"
    printf '[dry-run] bulk read-back %s:~/%s -> %s: one %s fs run to pack, one fs read of the archive\n' \
      "$machine" "$root" "$dest" "${SOMEWHERE_BIN:-sw}"
    return 0
  fi

  local tmp status=0
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/sw-bulk-readback.XXXXXX") || return 1
  bulk_strategy="bulk"
  bulk_calls=1
  _bulk_sw fs run "$machine" --root "$root" -- sh -c "$_bulk_readback_script" sw-bulk-readback ${excludes[@]+"${excludes[@]}"} >/dev/null || status=$?
  if [[ $status -eq 0 ]]; then
    bulk_calls=2
    _bulk_sw fs read "$machine" .sw-bulk-readback.b64 --root "$root" >"$tmp/readback.b64" || status=$?
  fi
  if [[ $status -eq 0 ]]; then
    if _bulk_b64_decode "$tmp/readback.b64" "$tmp/readback.tgz" && gzip -t "$tmp/readback.tgz" 2>/dev/null; then
      if _bulk_archive_is_safe "$tmp/readback.tgz"; then
        # The modes are the agent's: without u+rwX a directory it left 0555 or 0000 could
        # be neither graded nor removed on the host.
        mkdir -p "$dest" && tar -xzof "$tmp/readback.tgz" -C "$dest" && chmod -R u+rwX "$dest" || status=$?
      else
        echo "bulk_readback: the archive from $machine:~/$root holds a link, a special file or an unsafe path; refusing it" >&2
        status=3
      fi
    else
      echo "bulk_readback: the archive from $machine:~/$root did not decode as a gzipped tar" >&2
      status=4
    fi
  fi
  # The archive text goes with the root when the caller removes the root. Otherwise, and
  # after any failure, remove it now: a kept tree, or the tree a per-file fallback reads next,
  # must be the agent's tree and nothing else.
  if [[ ( $remove_remote -eq 1 || $status -ne 0 ) && $bulk_calls -ge 1 && $status -ne $BULK_UNSUPPORTED ]]; then
    bulk_calls=$((bulk_calls + 1))
    _bulk_sw fs run "$machine" --root "$root" -- rm -f .sw-bulk-readback.b64 >/dev/null 2>&1 || true
  fi
  rm -rf "$tmp"
  return "$status"
}
