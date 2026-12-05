#!/usr/bin/env bash
# Hermetic tests for evals/scripts/lib/bulk-transfer.sh. A fake `sw` (fake-machine-sw.sh)
# plays the machine and really runs the guest scripts, so each case compares whole trees.
set -euo pipefail

lib_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/bulk-transfer.sh
source "$lib_dir/bulk-transfer.sh"

tmp_root=$(mktemp -d "${TMPDIR:-/tmp}/bulk-transfer-test.XXXXXX")
trap 'rm -rf "$tmp_root"' EXIT

passed=0
failed=0
pass() { passed=$((passed + 1)); echo "PASS: $1"; }
fail() { failed=$((failed + 1)); echo "FAIL: $1" >&2; }

export SOMEWHERE_BIN="$lib_dir/fake-machine-sw.sh"

# A PATH with everything the guest scripts use except tar: a machine without tar.
no_tar_bin="$tmp_root/no-tar-bin"
mkdir -p "$no_tar_bin"
for tool in sh mkdir rm base64 gzip cat find; do
  ln -s "$(command -v "$tool")" "$no_tar_bin/$tool"
done

# The tree every case sends: nested directories, an executable, a name with a space, an
# empty file, bytes that are not text, and a node_modules directory the callers exclude.
src="$tmp_root/src"
mkdir -p "$src/src/deep/er" "$src/node_modules/pkg" "$src/.config"
printf 'export const a = 1;\n' >"$src/src/a.ts"
printf '#!/bin/sh\necho hi\n' >"$src/run me.sh"
chmod 755 "$src/run me.sh"
: >"$src/src/deep/empty.txt"
head -c 4096 /dev/urandom >"$src/src/deep/er/blob.bin"
printf 'hidden\n' >"$src/.config/settings"
printf 'not sent\n' >"$src/node_modules/pkg/index.js"
expected="$tmp_root/expected"
cp -R "$src" "$expected"
rm -rf "$expected/node_modules"

# new_case <name>: a fresh guest home and call log.
new_case() {
  case_dir="$tmp_root/$1"
  mkdir -p "$case_dir/home"
  export FAKE_GUEST_HOME="$case_dir/home" FAKE_SW_LOG="$case_dir/calls.log"
  : >"$FAKE_SW_LOG"
  unset FAKE_GUEST_PATH FAKE_SW_CORRUPT_READ FAKE_SW_MAX_ARG_BYTES
}
calls() { wc -l <"$FAKE_SW_LOG" | tr -d ' '; }
same_tree() { diff -r "$1" "$2" >/dev/null; }

# Case 1: a small tree travels as the argv of one call and arrives byte for byte.
new_case argv
status=0
bulk_seed fake/m work/root "$src" node_modules || status=$?
if [[ $status -eq 0 && $bulk_strategy == bulk-argv && $bulk_calls -eq 1 && $(calls) -eq 1 ]] \
  && same_tree "$expected" "$FAKE_GUEST_HOME/work/root" && [[ -x "$FAKE_GUEST_HOME/work/root/run me.sh" ]]; then
  pass "bulk-argv seeds the tree in one call, byte for byte, modes kept, excludes honoured"
else
  fail "bulk-argv seed (status=$status strategy=$bulk_strategy calls=$(calls))"
fi

# Case 2: a payload longer than one argument is split across arguments of the same call.
new_case chunks
status=0
EVAL_BULK_ARG_BYTES=512 EVAL_BULK_ARGV_MAX_BYTES=786432 bulk_seed fake/m work/root "$src" node_modules || status=$?
if [[ $status -eq 0 && $bulk_strategy == bulk-argv && $(calls) -eq 1 ]] && same_tree "$expected" "$FAKE_GUEST_HOME/work/root" \
  && [[ $(sed -n 's/.*argc=//p' "$FAKE_SW_LOG") -gt 12 ]]; then
  pass "a payload over EVAL_BULK_ARG_BYTES is chunked across the argv of one call"
else
  fail "chunked bulk-argv seed (status=$status calls=$(calls))"
fi

# Case 3: a payload over EVAL_BULK_ARGV_MAX_BYTES goes up as a file and leaves no archive.
new_case archive
status=0
EVAL_BULK_ARGV_MAX_BYTES=0 bulk_seed fake/m work/root "$src" node_modules || status=$?
if [[ $status -eq 0 && $bulk_strategy == bulk-archive && $bulk_calls -eq 3 && $(calls) -eq 3 ]] \
  && same_tree "$expected" "$FAKE_GUEST_HOME/work/root"; then
  pass "bulk-archive seeds through fs write in three calls and removes its archive"
else
  fail "bulk-archive seed (status=$status strategy=$bulk_strategy calls=$(calls))"
fi

# Case 4: a machine without tar answers BULK_UNSUPPORTED and nothing is written.
new_case seed-no-tar
status=0
FAKE_GUEST_PATH="$no_tar_bin" bulk_seed fake/m work/root "$src" node_modules 2>/dev/null || status=$?
if [[ $status -eq $BULK_UNSUPPORTED && ! -e "$FAKE_GUEST_HOME/work" ]]; then
  pass "seed on a machine without tar returns BULK_UNSUPPORTED and writes nothing"
else
  fail "seed without tar (status=$status)"
fi

# Case 5: the same on the archive path, and the uploaded archive is removed.
new_case archive-no-tar
status=0
FAKE_GUEST_PATH="$no_tar_bin" EVAL_BULK_ARGV_MAX_BYTES=0 bulk_seed fake/m work/root "$src" node_modules 2>/dev/null || status=$?
if [[ $status -eq $BULK_UNSUPPORTED && -z "$(ls -A "$FAKE_GUEST_HOME/work/root")" ]]; then
  pass "bulk-archive on a machine without tar returns BULK_UNSUPPORTED and removes its archive"
else
  fail "bulk-archive without tar (status=$status)"
fi

# Case 6: read-back in two calls, excludes honoured, the archive left for the caller's rm -rf.
new_case readback
mkdir -p "$FAKE_GUEST_HOME/work"
cp -R "$src" "$FAKE_GUEST_HOME/work/root"
mkdir -p "$FAKE_GUEST_HOME/work/root/.git"
printf 'ref\n' >"$FAKE_GUEST_HOME/work/root/.git/HEAD"
printf 'kept\n' >"$FAKE_GUEST_HOME/work/root/.gitignore"
status=0
bulk_readback fake/m work/root "$case_dir/dest" 0 node_modules .git || status=$?
cp -R "$expected" "$case_dir/expected"
printf 'kept\n' >"$case_dir/expected/.gitignore"
if [[ $status -eq 0 && $bulk_strategy == bulk && $bulk_calls -eq 2 && $(calls) -eq 2 ]] \
  && same_tree "$case_dir/expected" "$case_dir/dest" && [[ -x "$case_dir/dest/run me.sh" ]]; then
  pass "read-back takes two calls and returns the tree without node_modules and .git"
else
  fail "bulk read-back (status=$status calls=$(calls))"
fi

# Case 7: with remove-remote-archive the kept tree holds no transfer file.
new_case readback-keep
mkdir -p "$FAKE_GUEST_HOME/work"
cp -R "$expected" "$FAKE_GUEST_HOME/work/root"
status=0
bulk_readback fake/m work/root "$case_dir/dest" 1 node_modules .git || status=$?
if [[ $status -eq 0 && $bulk_calls -eq 3 ]] && same_tree "$expected" "$case_dir/dest" \
  && same_tree "$expected" "$FAKE_GUEST_HOME/work/root"; then
  pass "read-back with remove-remote-archive leaves the machine's tree as it was"
else
  fail "bulk read-back with removal (status=$status calls=$(calls))"
fi

# Case 8: a tree with a symlink is refused, nothing is unpacked, and the archive is removed.
new_case readback-symlink
mkdir -p "$FAKE_GUEST_HOME/work"
cp -R "$expected" "$FAKE_GUEST_HOME/work/root"
ln -s /etc/passwd "$FAKE_GUEST_HOME/work/root/link"
status=0
bulk_readback fake/m work/root "$case_dir/dest" 1 node_modules .git 2>/dev/null || status=$?
if [[ $status -ne 0 && $status -ne $BULK_UNSUPPORTED && ! -e "$case_dir/dest" ]] \
  && [[ -z "$(find "$FAKE_GUEST_HOME/work/root" -name '.sw-bulk-*')" ]]; then
  pass "read-back refuses a tree with a symlink and unpacks nothing"
else
  fail "read-back of a symlink (status=$status)"
fi

# Case 9: an archive member that climbs out of the destination is refused.
new_case traversal
mkdir -p "$case_dir/evil/inner"
printf 'x\n' >"$case_dir/evil/outside.txt"
(cd "$case_dir/evil/inner" && tar -czPf "$case_dir/evil.tgz" ../outside.txt 2>/dev/null)
(cd "$expected" && tar -czf "$case_dir/good.tgz" .)
if ! _bulk_archive_is_safe "$case_dir/evil.tgz" && _bulk_archive_is_safe "$case_dir/good.tgz"; then
  pass "an archive member with a .. component is refused and a plain tree is accepted"
else
  fail "archive safety check"
fi

# Case 10: a machine without tar answers BULK_UNSUPPORTED on read-back.
new_case readback-no-tar
mkdir -p "$FAKE_GUEST_HOME/work"
cp -R "$expected" "$FAKE_GUEST_HOME/work/root"
status=0
FAKE_GUEST_PATH="$no_tar_bin" bulk_readback fake/m work/root "$case_dir/dest" 1 2>/dev/null || status=$?
if [[ $status -eq $BULK_UNSUPPORTED && ! -e "$case_dir/dest" && $(calls) -eq 1 ]]; then
  pass "read-back on a machine without tar returns BULK_UNSUPPORTED after one call"
else
  fail "read-back without tar (status=$status calls=$(calls))"
fi

# Case 11: bytes that are not a gzipped tar fail the read-back and unpack nothing.
new_case readback-corrupt
mkdir -p "$FAKE_GUEST_HOME/work"
cp -R "$expected" "$FAKE_GUEST_HOME/work/root"
status=0
FAKE_SW_CORRUPT_READ=1 bulk_readback fake/m work/root "$case_dir/dest" 0 2>/dev/null || status=$?
if [[ $status -ne 0 && $status -ne $BULK_UNSUPPORTED && ! -e "$case_dir/dest" ]]; then
  pass "a read-back that is not a gzipped tar fails and unpacks nothing"
else
  fail "corrupt read-back (status=$status)"
fi

# Case 12: BULK_DRY_RUN prints the plan and calls nothing.
new_case dry-run
status=0
out=$(BULK_DRY_RUN=1 bulk_seed fake/m work/root "$src" node_modules; BULK_DRY_RUN=1 bulk_readback fake/m work/root "$case_dir/dest" 0) || status=$?
if [[ $status -eq 0 && $(calls) -eq 0 && $out == *"[dry-run] bulk seed"* && $out == *"[dry-run] bulk read-back"* ]]; then
  pass "BULK_DRY_RUN prints both plans and makes no call"
else
  fail "dry run (status=$status calls=$(calls))"
fi

# Case 13: the pack never writes its archive into the tree it is reading. GNU tar fails with
# "file changed as we read it" when it does, but only when the timing is unlucky, so this
# tar refuses every archive path that is relative or inside the working directory.
new_case readback-outside-tree
strict_bin="$case_dir/strict-bin"
mkdir -p "$strict_bin"
real_tar=$(command -v tar)
cat >"$strict_bin/tar" <<STRICT_TAR
#!/bin/sh
if [ "\$1" = "-czf" ]; then
  case "\$2" in
    "\$PWD"/*) echo "tar: .: file changed as we read it" >&2; exit 1 ;;
    /*) ;;
    *) echo "tar: .: file changed as we read it" >&2; exit 1 ;;
  esac
fi
exec "$real_tar" "\$@"
STRICT_TAR
chmod +x "$strict_bin/tar"
mkdir -p "$FAKE_GUEST_HOME/work"
cp -R "$expected" "$FAKE_GUEST_HOME/work/root"
status=0
FAKE_GUEST_PATH="$strict_bin:$PATH" bulk_readback fake/m work/root "$case_dir/dest" 0 node_modules .git 2>/dev/null || status=$?
left=$(cd "$FAKE_GUEST_HOME/work/root" && find . -name '.sw-bulk-*' | sort | tr '\n' ' ')
if [[ $status -eq 0 && $left == "./.sw-bulk-readback.b64 " ]] && same_tree "$expected" "$case_dir/dest"; then
  pass "the pack builds its archive outside the tree and leaves only the base64 text in the root"
else
  fail "pack outside the tree (status=$status left=$left)"
fi

# Case 14: a pack that fails leaves no transfer file in the tree for a per-file fallback to read.
new_case readback-failed-pack
fail_bin="$case_dir/fail-bin"
mkdir -p "$fail_bin"
printf '#!/bin/sh\necho "tar: .: file changed as we read it" >&2\nexit 1\n' >"$fail_bin/tar"
chmod +x "$fail_bin/tar"
mkdir -p "$FAKE_GUEST_HOME/work"
cp -R "$expected" "$FAKE_GUEST_HOME/work/root"
status=0
FAKE_GUEST_PATH="$fail_bin:$PATH" bulk_readback fake/m work/root "$case_dir/dest" 0 node_modules .git 2>/dev/null || status=$?
if [[ $status -ne 0 && $status -ne $BULK_UNSUPPORTED && ! -e "$case_dir/dest" ]] && same_tree "$expected" "$FAKE_GUEST_HOME/work/root"; then
  pass "a failed pack leaves the machine's tree untouched"
else
  fail "failed pack (status=$status)"
fi

# Case 15: a provider that refuses the one-call seed for its size gets the archive as a file.
new_case argv-refused
status=0
FAKE_SW_MAX_ARG_BYTES=2048 bulk_seed fake/m work/root "$src" node_modules 2>"$case_dir/stderr.log" || status=$?
if [[ $status -eq 0 && $bulk_strategy == bulk-archive && $bulk_calls -eq 4 && $(calls) -eq 4 ]] \
  && same_tree "$expected" "$FAKE_GUEST_HOME/work/root" && grep -q 'sending the archive as a file' "$case_dir/stderr.log"; then
  pass "a refused one-call seed falls through to bulk-archive and the tree arrives intact"
else
  fail "refused one-call seed (status=$status strategy=$bulk_strategy calls=$(calls))"
fi

# Case 16: the default argv limit stays under the smallest provider limit measured (Boat).
if [[ $EVAL_BULK_ARGV_MAX_BYTES -le 43692 ]]; then
  pass "the default EVAL_BULK_ARGV_MAX_BYTES is within Boat's measured command limit"
else
  fail "EVAL_BULK_ARGV_MAX_BYTES=$EVAL_BULK_ARGV_MAX_BYTES is over the 43,692 bytes Boat ran"
fi

echo "bulk-transfer_test: $passed passed, $failed failed"
[[ "$failed" -eq 0 ]]
