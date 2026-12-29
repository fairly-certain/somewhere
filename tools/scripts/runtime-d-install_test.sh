#!/usr/bin/env bash
# Behaviour test for runtime-d-install.sh, run by make test-installer and by smoke when
# the script or this test changes. Fakes of git, make, curl, systemctl and sudo on PATH stand in
# for the checkout, the build, the runtime's socket, systemd and root. The fake sudo runs its
# command as the test's user with the host's paths moved under a temporary host folder, so the
# saved unit and the store copy are real files the test reads. The fake make writes a fake forge
# whose `install --apply` "restarts" the runtime by replacing what the fake socket answers with
# the case's after/ folder. Nothing reaches the host's runtime.
set -euo pipefail

# The script installs sw-machined, which runs on Linux only (systemd and Firecracker), and the
# test uses setsid(1), which the Mac lacks. Off Linux the test says so and passes.
if [[ "$(uname -s)" != Linux ]]; then
  echo "runtime-d-install_test: skipped: the runtime installs on Linux only"
  exit 0
fi

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir "$work/bin" "$work/checkout"
cat >"$work/bin/git" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  "rev-parse --show-toplevel") echo "$FAKE_DIR/checkout" ;;
  "rev-parse --short=8 HEAD") echo abcd1234 ;;
  "rev-parse HEAD") echo abcd1234abcd1234abcd1234abcd1234abcd1234 ;;
  "status --porcelain --untracked-files=all -- runtime clients/assets/host core guest/guest-protocol Cargo.toml Cargo.lock") printf '%s' "${FAKE_DIRTY:-}" ;;
  *) echo "fake git: $*" >&2; exit 2 ;;
esac
EOF
cat >"$work/bin/make" <<'EOF'
#!/usr/bin/env bash
for arg; do
  case "$arg" in
    MACHINED_BINARY=*) cp "$FAKE_DIR/forge" "${arg#MACHINED_BINARY=}" ;;
    BINARY=*) cp "$FAKE_DIR/forge" "${arg#BINARY=}" ;;
  esac
done
exit 0
EOF
cat >"$work/forge" <<'EOF'
#!/usr/bin/env bash
echo "forge $*" >>"$FAKE_DIR/log"
case "$*" in
  version) echo "forge dev" ;;
  "host runtime release-info --output json") echo "{\"runtime\": {\"protocol\": 1, \"registry_schema\": $FAKE_NEW_SCHEMA}}" ;;
  "host runtime install") echo "Dry run complete." ;;
  "host runtime install --apply")
    if [[ "${FAKE_BLOCK:-}" == install ]]; then echo blocked >"$FAKE_DIR/blocked"; read -r _ <"$FAKE_DIR/hold"; fi
    echo "new unit" >"$FAKE_DIR/host/etc/systemd/system/sw-machined.service"
    rm -rf "$FAKE_DIR/api"
    mv "$FAKE_DIR/after" "$FAKE_DIR/api"
    if [[ -n "${FAKE_INSTALL_FAILS:-}" ]]; then echo 'runtime did not become ready; inspect journalctl -u sw-machined.service' >&2; exit 1; fi ;;
  *) exit 2 ;;
esac
EOF
# The socket: api/<path>.json answers a GET; <path>.fail answers HTTP 500; a <path>.seq folder
# answers its files in turn, the last one for good. A list with no file answers [].
cat >"$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
url="${*: -1}"
key="${url#http://sw-machined/v1/}"
key="${key//\//-}"
api="$FAKE_DIR/api"
if [[ -e "$api/$key.fail" ]]; then echo "curl: (22) The requested URL returned error: 500" >&2; exit 22; fi
if [[ -d "$api/$key.seq" ]]; then
  files=("$api/$key.seq"/*)
  cat "${files[0]}"
  ((${#files[@]} == 1)) || rm "${files[0]}"
  exit 0
fi
if [[ -e "$api/$key.json" ]]; then cat "$api/$key.json"; exit 0; fi
case "$key" in
  status|observations|generation-clones) echo "curl: (7) Couldn't connect to server" >&2; exit 7 ;;
  *) echo '[]' ;;
esac
EOF
cat >"$work/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  show) echo "{ path=/usr/local/lib/somewhere/runtime/old/forge ; argv[]=/usr/local/lib/somewhere/runtime/old/forge internal machined ; }" ;;
  is-active) if [[ -e "$FAKE_DIR/inactive" ]]; then echo inactive; else echo active; fi ;;
  *) echo "systemctl $*" >>"$FAKE_DIR/log" ;;
esac
EOF
cat >"$work/bin/sudo" <<'EOF'
#!/usr/bin/env bash
echo "sudo $*" >>"$FAKE_DIR/log"
if [[ "$1" == -v ]]; then
  # The password prompt: the case's after-sudo/ folder is what the runtime shows once it returns.
  [[ ! -d "$FAKE_DIR/after-sudo" ]] || cp "$FAKE_DIR/after-sudo/"* "$FAKE_DIR/api/"
  exit 0
fi
args=()
while (($#)); do
  case "$1" in
    -n) shift; continue ;;
    -o|-g) shift 2; continue ;;
    /var/lib/sw-machined*|/etc/systemd/system*) args+=("$FAKE_DIR/host$1") ;;
    *) args+=("$1") ;;
  esac
  shift
done
# A blocked step: tell the test, then wait for a signal (nothing writes the hold pipe).
if [[ "${FAKE_BLOCK:-}" == copy && "${args[0]}" == python3 ]]; then
  echo blocked >"$FAKE_DIR/blocked"
  read -r _ <"$FAKE_DIR/hold"
fi
exec "${args[@]}"
EOF
cat >"$work/bin/sleep" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$work/bin/"* "$work/forge"

status() { printf '{"protocol": 1, "registry_schema": %s, "registry_id": "%s", "capabilities": ["machine-captures", "broker-channels"]}\n' "$1" "$2"; }
vm() { printf '{"machines": [{"machine": {"id": "m1", "spec": {"name": "ticket"}}, "state": "%s", "attempt_id": "a1"}]}\n' "$1"; }
state="$work/host/var/lib/sw-machined"
saved="$state/sw-machined.service.before-install-abcd1234"
copy="$state/runtime.db.before-install-abcd1234"
# What the script prints: the host's paths, which the fake sudo moves under $work/host.
host_saved="${saved#"$work/host"}"
host_copy="${copy#"$work/host"}"

# setup NEW_SCHEMA: a runtime at schema 72 with registry r1, its store, and one running VM;
# after the install it answers the same, unless the case changes after/.
setup() {
  rm -rf "$work/api" "$work/after" "$work/after-sudo" "$work/host" "$work/inactive" "$work/log"
  mkdir -p "$work/api" "$work/after" "$state" "$work/host/etc/systemd/system"
  : >"$work/log"
  export FAKE_NEW_SCHEMA="$1"
  unset FAKE_DIRTY FAKE_INSTALL_FAILS FAKE_BLOCK
  echo "old unit" >"$work/host/etc/systemd/system/sw-machined.service"
  python3 -I -c 'import sqlite3,sys; d=sqlite3.connect(sys.argv[1]); d.execute("PRAGMA journal_mode=WAL"); d.execute("CREATE TABLE t(x)"); d.execute("INSERT INTO t VALUES (1)"); d.execute("PRAGMA user_version=72"); d.commit(); d.close()' "$state/runtime.db"
  status 72 r1 >"$work/api/status.json"
  vm running >"$work/api/observations.json"
  echo '[]' >"$work/api/generation-clones.json"
  status 72 r1 >"$work/after/status.json"
  vm running >"$work/after/observations.json"
  echo '[]' >"$work/after/generation-clones.json"
}
# run ARGS...: the script's output in $out, its status in $code.
run() {
  code=0
  out="$(PATH="$work/bin:$PATH" FAKE_DIR="$work" "$here/runtime-d-install.sh" "$@" 2>&1)" || code=$?
}
expect() { # CODE TEXT CASE
  [[ $code -eq $1 ]] || fail "$3: status $code, want $1
$out"
  [[ "$out" == *"$2"* ]] || fail "$3: no \"$2\" in
$out"
}
changed_nothing() {
  if grep -q -e '^sudo [^-]' -e 'install --apply' "$work/log"; then fail "$1: it changed something: $(cat "$work/log")"; fi
  [[ ! -e "$saved" && ! -e "$copy" ]] || fail "$1: it saved a unit or a store copy"
}
# rollback CASE: the failure names the step, both rollbacks with their real paths, and the
# diagnostics, and holds no Python traceback.
rollback() {
  expect "$code" "Saved unit: $host_saved (runs the old binary /usr/local/lib/somewhere/runtime/old/forge)" "$1"
  expect "$code" "sudo install -o root -g root -m 0644 $host_saved /etc/systemd/system/sw-machined.service" "$1"
  expect "$code" "sudo install -o root -g root -m 0600 $host_copy /var/lib/sw-machined/runtime.db" "$1"
  expect "$code" "journalctl -u sw-machined.service -n 200" "$1"
  expect "$code" "systemctl list-units 'forge-vm-*'" "$1"
  [[ "$out" != *Traceback* ]] || fail "$1: a traceback: $out"
}

# The review changes nothing and says what --apply would do.
setup 72
run
expect 0 "Review complete." "the review"
expect 0 "== build sw-machined at commit abcd1234abcd1234abcd1234abcd1234abcd1234" "the review names the commit"
changed_nothing "the review"

# A tree with an untracked or modified file under sw-machined inputs is refused: the build would not be the commit.
setup 72
export FAKE_DIRTY="?? runtime/internal/new.go"
run --apply
expect 2 "refused: files under sw-machined build inputs differ from the commit" "an untracked file"
changed_nothing "an untracked file"

setup 72
export FAKE_DIRTY=" M clients/assets/host/install-runtime-linux.sh"
run --apply
expect 2 "refused: files under sw-machined build inputs differ from the commit" "a modified embedded host asset"
changed_nothing "a modified embedded host asset"

# A new build at another schema is refused in both modes, before sudo is asked.
for mode in "" --apply; do
  setup 73
  run $mode
  expect 3 "the running registry is at schema 72 and the new build opens only schema 73" "a schema mismatch ($mode)"
  changed_nothing "a schema mismatch ($mode)"
done

# A runtime whose status does not answer is refused before sudo is asked.
setup 72
rm "$work/api/status.json"
run --apply
expect 3 "refused: the runtime status at /run/sw-machined/api.sock does not answer" "a silent runtime"
changed_nothing "a silent runtime"

# Work in flight that the observations do not show, such as a root checkpoint, is refused.
setup 72
echo '[{"id": "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1", "machine_id": "m1", "stage": "planned"}]' >"$work/api/root-checkpoints.json"
run --apply
expect 3 "root-checkpoints c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1 of machine m1 is planned" "a checkpoint in flight"
changed_nothing "a checkpoint in flight"

# A new daemon without portable capabilities skips removed portable endpoints cleanly.
setup 72
for legacy in portable-exports portable-imports portable-restores portable-restore-cancellations; do
  touch "$work/api/$legacy.fail"
done
run
expect 0 "Review complete." "new daemon skips removed portable endpoints"
changed_nothing "new daemon skips removed portable endpoints"

# Rolling upgrade from an older daemon advertising portable capabilities still refuses in-flight portable work.
setup 72
printf '{"protocol": 1, "registry_schema": 72, "registry_id": "r1", "capabilities": ["machine-captures", "broker-channels", "portable-checkpoint-exports", "portable-backup-imports", "portable-backup-restores", "portable-restore-cancellation"]}\n' >"$work/api/status.json"
echo '[{"id": "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1", "machine_id": "m1", "stage": "copying"}]' >"$work/api/portable-exports.json"
run --apply
expect 3 "portable-exports e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1 of machine m1 is copying" "old daemon portable export in flight"
changed_nothing "old daemon portable export in flight"

# A record of a machine that is gone is closed, not in flight.
setup 72
echo '[{"id": "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2", "machine_id": "gone", "stage": "planned"}]' >"$work/api/root-checkpoints.json"
run
expect 0 "closed: root-checkpoints c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2 stopped at planned; its machine gone is gone or retired" "a checkpoint of a gone machine"

# Work that starts while sudo waits on its password is refused after it, before anything is saved.
setup 72
mkdir "$work/after-sudo"
echo '[{"id": "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1", "machine_id": "m1", "stage": "removing"}]' >"$work/after-sudo/machine-file-cleanups.json"
run --apply
expect 3 "machine-file-cleanups f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1 of machine m1 is removing" "work started during the password prompt"
changed_nothing "work started during the password prompt"

# --accept passes a record by its full id, and prints it; anything else it names is refused.
records() { # ID...: a root checkpoint in flight on the running VM for each id
  local id sep="" json="["
  for id; do json+="$sep{\"id\": \"$id\", \"machine_id\": \"m1\", \"stage\": \"planned\", \"updated_at\": \"2026-11-01T00:00:00Z\"}"; sep=", "; done
  echo "$json]"
}
setup 72
records aaaa1111aaaa1111aaaa1111aaaa1111 >"$work/api/root-checkpoints.json"
run --accept aaaa1111aaaa1111aaaa1111aaaa1111
expect 0 "Accepted by name with --accept, still unfinished in the runtime:
  root-checkpoints aaaa1111aaaa1111aaaa1111aaaa1111 of machine m1 is planned, last changed 2026-11-01T00:00:00Z" "an exact accept"
expect 0 "Review complete." "an exact accept"

for wrong in aaaa1111 bbbb2222bbbb2222bbbb2222bbbb2222; do
  setup 72
  records aaaa1111aaaa1111aaaa1111aaaa1111 >"$work/api/root-checkpoints.json"
  run --accept "$wrong"
  expect 3 "refused: --accept $wrong names no record in flight in this run" "an accept of $wrong"
done

# One of two accepted still refuses, and the refusal gives the command line that accepts both.
setup 72
records aaaa1111aaaa1111aaaa1111aaaa1111 dddd4444dddd4444dddd4444dddd4444 >"$work/api/root-checkpoints.json"
run --accept aaaa1111aaaa1111aaaa1111aaaa1111
expect 3 "root-checkpoints dddd4444dddd4444dddd4444dddd4444 of machine m1 is planned" "one of two accepted"
expect 3 "Accept a record only if it has not changed for days and you know why it is stuck.
This command line accepts exactly the records listed:
  tools/scripts/runtime-d-install.sh --accept aaaa1111aaaa1111aaaa1111aaaa1111 --accept dddd4444dddd4444dddd4444dddd4444" "one of two accepted"
[[ "$out" != *"Review complete"* ]] || fail "one of two accepted: the review completed"

# A record that appears while sudo waits is refused, though the accepted one is among them.
setup 72
records aaaa1111aaaa1111aaaa1111aaaa1111 >"$work/api/root-checkpoints.json"
mkdir "$work/after-sudo"
records aaaa1111aaaa1111aaaa1111aaaa1111 cccc3333cccc3333cccc3333cccc3333 >"$work/after-sudo/root-checkpoints.json"
run --apply --accept aaaa1111aaaa1111aaaa1111aaaa1111
expect 3 "refused: work appeared since the first read, while sudo waited; an --accept does not pass it:
  root-checkpoints cccc3333cccc3333cccc3333cccc3333 of machine m1 is planned" "a record between the reads"
changed_nothing "a record between the reads"

# An accepted record that moves between the two reads is in flight, and refused.
setup 72
records aaaa1111aaaa1111aaaa1111aaaa1111 >"$work/api/root-checkpoints.json"
mkdir "$work/after-sudo"
echo '[{"id": "aaaa1111aaaa1111aaaa1111aaaa1111", "machine_id": "m1", "stage": "writing", "updated_at": "2026-11-18T00:00:00Z"}]' >"$work/after-sudo/root-checkpoints.json"
run --apply --accept aaaa1111aaaa1111aaaa1111aaaa1111
expect 3 "refused: an accepted record moved since the first read, so it is in flight:
  aaaa1111aaaa1111aaaa1111aaaa1111 was planned, changed 2026-11-01T00:00:00Z; now writing, changed 2026-11-18T00:00:00Z" "an accepted record that moves"
changed_nothing "an accepted record that moves"

# A list endpoint that answers anything but a list or null is refused by name, without a traceback.
setup 72
echo '{}' >"$work/api/root-checkpoints.json"
run
expect 3 "refused: /v1/root-checkpoints answered {}, not a list of records" "an object for a list"
[[ "$out" != *Traceback* ]] || fail "an object for a list: a traceback"
setup 72
echo 'null' >"$work/api/root-checkpoints.json"
run
expect 0 "Review complete." "null for a list"

# A record id that is not 32 hex digits never reaches the printed command line.
setup 72
# shellcheck disable=SC2016 # the id is the daemon's text, never expanded
printf '[{"id": "x$(touch %s/pwn);y", "machine_id": "m1", "stage": "planned"}]\n' "$work" >"$work/api/root-checkpoints.json"
run
# The script prints 80 characters of the id at most, and the Mac's temporary folder is longer
# than that: the test names the id's start and the refusal's end, not the whole path.
expect 3 "refused: /v1/root-checkpoints lists a record whose id \"x\$(touch " "a hostile id"
expect 3 " is not 32 hex digits" "a hostile id's refusal"
[[ ! -e "$work/pwn" ]] || fail "a hostile id was run"
[[ "$out" != *"--accept x"* ]] || fail "a hostile id reached the command line"

# A store copy that fails after its file is made: the partial copy is removed, and the text says
# that nothing was installed and offers no rollback.
setup 72
echo "not a database" >"$state/runtime.db"
run --apply
expect 1 "the store copy failed: file is not a database" "a failed copy"
expect 1 "Nothing was installed, and nothing needs a rollback." "a failed copy"
expect 1 "The partial store copy at $host_copy was removed." "a failed copy"
[[ ! -e "$copy" ]] || fail "a failed copy: the partial copy stays"
[[ "$out" != *"Rollback, level"* && "$out" != *Traceback* ]] || fail "a failed copy: a rollback or a traceback: $out"
if grep -q 'install --apply' "$work/log"; then fail "a failed copy installed"; fi

# A signal while a step blocks reports the step it stopped in, not success. The script runs in
# a process group of its own, so the signal reaches the blocked child too, as Ctrl-C does. A
# background job ignores SIGINT, so the cases send SIGTERM and SIGHUP.
interrupt() { # STEP SIGNAL: the script's output in $out, its status in $code
  mkfifo "$work/blocked" "$work/hold"
  export FAKE_BLOCK="$1"
  PATH="$work/bin:$PATH" FAKE_DIR="$work" setsid "$here/runtime-d-install.sh" --apply >"$work/out" 2>&1 &
  local pid=$!
  # A bounded wait on an event: the blocked step writes the pipe; the bound is a failure deadline.
  read -r -t 60 _ <"$work/blocked" || fail "$1: the step never blocked"
  kill "-$2" -- "-$pid"
  code=0
  { wait "$pid"; } 2>/dev/null || code=$?
  out="$(cat "$work/out")"
  rm -f "$work/blocked" "$work/hold"
}
setup 72
interrupt install TERM
expect 143 "FAILED during: install (exit" "a signal during the install"
rollback "a signal during the install"
[[ "$out" != *Installed.* ]] || fail "a signal during the install: it reads as installed"

setup 72
interrupt copy HUP
expect 129 "FAILED during: copy (exit" "a signal during the copy"
expect 129 "Nothing was installed, and nothing needs a rollback." "a signal during the copy"
if grep -q 'install --apply' "$work/log"; then fail "a signal during the copy installed"; fi

# A rerun at the same commit keeps the saved unit and the store copy of the first run.
for kept in "$saved" "$copy"; do
  setup 72
  echo "first run" >"$kept"
  run --apply
  expect 3 "refused: ${kept#"$work/host"} already exists, from an earlier install at this commit" "a rerun"
  [[ "$(cat "$kept")" == "first run" ]] || fail "a rerun overwrote $kept"
  if grep -q 'install --apply' "$work/log"; then fail "a rerun installed"; fi
done

# A store too large for the free space is refused before the copy and before the install.
setup 72
truncate -s 10T "$state/runtime.db-wal"
run --apply
expect 1 "a copy needs twice that" "a full state directory"
expect 1 "FAILED during: copy" "a full state directory"
expect 1 "Nothing was installed, and nothing needs a rollback." "a full state directory"
[[ "$out" != *"Rollback, level"* && "$out" != *"partial store copy"* ]] || fail "a full state directory: it offers a rollback or a partial copy: $out"
if grep -q 'install --apply' "$work/log"; then fail "a full state directory installed"; fi
rm "$state/runtime.db-wal"

# The install saves the unit, copies the store, installs, and finds the same registry and the
# VM under its launch, though the first look after the restart reads it unknown.
setup 72
rm "$work/after/observations.json"
mkdir "$work/after/observations.seq"
vm unknown >"$work/after/observations.seq/1.json"
vm running >"$work/after/observations.seq/2.json"
run --apply
expect 0 "registry schema 72, registry r1, the same as before the restart" "the install"
expect 0 "1 VMs ran before the restart; 1 run now under the same launch" "the install"
expect 0 "store copy $copy:" "the install"
rollback "the install"
[[ "$(cat "$saved")" == "old unit" ]] || fail "the saved unit is not the old unit"
mode="$(python3 -I -c 'import os, sys; print(format(os.stat(sys.argv[1]).st_mode & 0o777, "o"))' "$copy")"
[[ "$mode" == 600 ]] || fail "the store copy's mode is $mode"
[[ "$(python3 -I -c 'import sqlite3,sys; d=sqlite3.connect(sys.argv[1]); print(d.execute("PRAGMA user_version").fetchone()[0], d.execute("SELECT x FROM t").fetchone()[0])' "$copy")" == "72 1" ]] \
  || fail "the store copy does not hold the store"
[[ "$out" != *schema-71* ]] || fail "the rollback names a schema-71 copy"

# Every failure after the unit is saved names its step and prints both rollbacks.
setup 72
export FAKE_INSTALL_FAILS=1
run --apply
expect 1 "FAILED during: install" "the installer fails"
rollback "the installer fails"

setup 72
rm "$work/after/status.json"
touch "$work/after/status.fail"
run --apply
expect 4 "the runtime status did not answer: curl: (22)" "a status that fails after the restart"
expect 4 "FAILED during: after" "a status that fails after the restart"
rollback "a status that fails after the restart"

setup 72
status 72 r2 >"$work/after/status.json"
run --apply
expect 4 "registry 'r2', but 'r1' before the restart: the runtime opened another store" "another registry"
rollback "another registry"

setup 72
touch "$work/inactive"
run --apply
expect 4 "after about 60 s the check still did not pass" "an inactive VM unit"
expect 4 "ticket's unit forge-vm-m1-a1.service is inactive" "an inactive VM unit"
rollback "an inactive VM unit"

setup 72
echo '{"protocol": 1, "registry_id": "r1"}' >"$work/after/status.json"
run --apply
expect 4 "the status after the restart holds no registry_schema or capabilities" "a status with no schema"
rollback "a status with no schema"

setup 72
rm "$work/after/observations.json"
touch "$work/after/observations.fail"
run --apply
expect 4 "the runtime observations did not answer" "observations that fail after the restart"
rollback "observations that fail after the restart"

echo "runtime-d-install_test: ok"
