#!/usr/bin/env bash
# Installs a new build of the Linux host runtime over the running one, at the same registry
# schema. It builds forge from this checkout's commit and installs it exactly as
# `forge host runtime install --apply` installs any runtime (cli/internal/assets/host/
# install-runtime-linux.sh): a pinned root-owned copy by digest, the unit, and a restart of
# sw-machined.service. A VM runs in its own transient unit and outlives the restart.
#
# Run it as the host's owner, not as root, from the repository root:
#
#   cli/scripts/runtime-d-install.sh            # review: build, check, print the plan
#   cli/scripts/runtime-d-install.sh --apply    # install; sudo asks once
#
# --accept ID, repeatable, passes one record of work in flight that the owner has judged stale,
# named by its full id as the refusal lists it. The script prints every accepted record, and
# refuses any other, and any record that appears between its two reads.
#
# The runtime upgrades no registry: a build opens a store only at its own schema and refuses
# any other (cli/internal/machined/registry.go). So the script refuses, in both modes, unless
# the running runtime's status answers and its registry schema equals the new build's, and
# while the runtime shows work in flight. With --apply it checks the work again after sudo asks
# for the password, saves the unit, takes an online copy of the store, installs, and checks the
# same registry schema and identity and that each VM that ran still runs under the same launch.
# It touches no machine.
#
# Rollback, in two levels, printed with the real paths whenever the install fails or ends:
# reinstall the saved unit, which runs the old pinned binary the install leaves in place, over
# the store as it is; and only as a last resort, with the runtime stopped, the store copy.
set -euo pipefail
umask 077

apply=false
accepts=()
while (($#)); do
  case "$1" in
    --apply) apply=true; shift ;;
    --accept) [[ -n "${2:-}" ]] || { echo '--accept needs a record id' >&2; exit 2; }; accepts+=("$2"); shift 2 ;;
    -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done
((EUID != 0)) || { echo 'run this as the host owner; it asks for sudo itself' >&2; exit 2; }

socket=/run/sw-machined/api.sock
state=/var/lib/sw-machined
unit=/etc/systemd/system/sw-machined.service
root="$(git rev-parse --show-toplevel)"
cd "$root"
# The build reads the working tree, so every input to sw-machined must match the commit
# exactly: no modified, staged or untracked file.
dirty="$(git status --porcelain --untracked-files=all -- runtime clients/assets/host core guest/guest-protocol Cargo.toml Cargo.lock)"
[[ -z "$dirty" ]] || { printf 'refused: files under sw-machined build inputs differ from the commit, so the runtime would not be the code it names:\n%s\n' "$dirty" >&2; exit 2; }
commit="$(git rev-parse --short=8 HEAD)"
saved="$state/sw-machined.service.before-install-$commit"
copy="$state/runtime.db.before-install-$commit"

api() {
  curl -sS --fail --max-time 30 --unix-socket "$socket" -H 'X-Sw-Runtime-Protocol: 1' "http://sw-machined$1"
}

work="$(mktemp -d)"
phase=review
current=unknown
copy_started=false
copied=false
running_names=""

# finish reports, once the unit is saved, what the host holds and how to roll back, on any exit.
finish() {
  local code=$?
  if [[ "$phase" == review || "$phase" == refused ]]; then rm -rf -- "$work"; return; fi
  # A signal leaves $? at 0 here, so the phase, not the status, says whether the install ended.
  if [[ "$phase" == copy ]]; then
    echo
    echo "FAILED during: copy (exit $code). Nothing was installed, and nothing needs a rollback."
    if $copy_started && sudo -n test -e "$copy"; then
      # This run made the copy's file (it refused one that existed), so the partial copy is its own.
      if sudo -n rm -f -- "$copy"; then
        echo "The partial store copy at $copy was removed."
      else
        echo "The partial store copy at $copy can be removed with: sudo rm -f $copy"
      fi
    fi
    echo "The saved unit stays at $saved. To run again at this commit, remove it with: sudo rm $saved"
    rm -rf -- "$work"
    return
  fi
  if [[ "$phase" != "done" ]]; then
    echo
    echo "FAILED during: $phase (exit $code)."
    case "$phase" in
      install) echo "The installer stopped part way: the new binary and unit may or may not be in place, and the runtime may or may not have restarted. Read the diagnostics, then roll back if the runtime is not right." ;;
      after) echo "The new runtime is installed and restarted, but the check after the restart failed (see above)." ;;
    esac
  fi
  cat <<EOF

Saved unit: $saved (runs the old binary $current)
Store copy: $($copied && echo "$copy" || echo 'none: it was not taken')
VMs running before the install: ${running_names:-none}

Rollback, level 1: the unit. The install leaves the old binary in place, and the store keeps its
schema, so the old binary opens it as it is, with every record written since:
  sudo install -o root -g root -m 0644 $saved $unit
  sudo systemctl daemon-reload && sudo systemctl restart sw-machined.service
EOF
  if $copied; then
    cat <<EOF

Rollback, level 2, a last resort after level 1 and only if the runtime wrote something wrong into
the store: restore the copy taken before the install. Every record written since the copy is lost,
launch records included, so first stop every VM started since then (those in
systemctl list-units 'forge-vm-*' that are not among the VMs listed above). With the runtime stopped:
  sudo systemctl stop sw-machined.service
  sudo sh -c 'cd $state && mkdir runtime.db.aside-$commit && for f in runtime.db runtime.db-wal runtime.db-shm; do [ ! -e "\$f" ] || mv "\$f" runtime.db.aside-$commit/; done'
  sudo install -o root -g root -m 0600 $copy $state/runtime.db
  sudo systemctl start sw-machined.service
EOF
  fi
  cat <<EOF

Diagnostics:
  journalctl -u sw-machined.service -n 200
  systemctl list-units 'forge-vm-*'
EOF
  rm -rf -- "$work"
}
trap finish EXIT

cat >"$work/check.py" <<'PY'
import json, re, subprocess, sys

def load(path, what):
    try:
        return json.load(open(path))
    except (OSError, ValueError) as e:
        sys.exit(f"refused: {what} is not readable JSON: {e}")

def status_fields(status, what):
    try:
        return status["registry_schema"], status.get("registry_id"), status["capabilities"]
    except (KeyError, TypeError, AttributeError):
        sys.exit(f"refused: {what} holds no registry_schema or capabilities: {json.dumps(status)[:300]}")

# The list endpoints an unprivileged GET can read, and the stages at which each record is at
# rest; any other stage is work in flight that a restart would interrupt.
LISTS = {
    "root-checkpoints": {"ready"},
    "root-restores": {"ready", "abandoned"},
    "machine-suspensions": {"ready", "abandoned"},
    "machine-resumes": {"ready"},
    "machine-process-retirements": {"inactive"},
    "machine-file-cleanups": {"ready"},
    "machine-network-cleanups": {"ready"},
    "machine-storage-cleanups": {"ready"},
    "machine-account-cleanups": {"ready"},
    "machine-memory-cleanups": {"ready"},
    "generation-retirements": {"ready", "cancelled"},
    "artifacts/imports": {"complete", "failed"},
    "portable-exports": {"ready"},
    "portable-imports": {"ready"},
    "portable-restores": {"ready"},
    "portable-restore-cancellations": {"ready"},
    "captures": {"ready", "retired"},
    "capture-restores": {"ready"},
}

# Legacy endpoints retired from newer daemons: only queried and checked when the running
# daemon's /v1/status advertises the corresponding capability, so rolling upgrades from older
# daemons still drain in-flight portable work while upgrades between new daemons skip them.
CAPABILITY_LISTS = {
    "portable-exports": "portable-checkpoint-exports",
    "portable-imports": "portable-backup-imports",
    "portable-restores": "portable-backup-restores",
    "portable-restore-cancellations": "portable-restore-cancellation",
}

def optional_lists(status_path):
    _, _, caps = status_fields(load(status_path, "the runtime status"), "the runtime status")
    cap_set = set(caps)
    for name, cap in CAPABILITY_LISTS.items():
        if cap in cap_set:
            print(name)

def status_before(path, release):
    status = load(path, "the runtime status")
    running, ident, caps = status_fields(status, "the runtime status")
    try:
        new = load(release, "the new build's release-info")["runtime"]["registry_schema"]
    except (KeyError, TypeError):
        sys.exit("refused: the new build's release-info names no registry schema")
    print(f"protocol {status.get('protocol')}, registry schema {running}, registry {ident}, {len(caps)} capabilities")
    print(f"the new build opens registry schema {new} only")
    if running != new:
        sys.exit(f"refused: the running registry is at schema {running} and the new build opens only schema {new}.\n"
                 "The runtime upgrades no registry: the new build would refuse this store, and an older\n"
                 "build refuses a newer one. Install a build at the same schema.")
    if not ident:
        sys.exit("refused: the runtime reports no registry identity, so the store cannot be checked after the restart")

RECORD_ID = re.compile(r"[0-9a-f]{32}")

def records(path, endpoint):
    """A list endpoint's records: a JSON list or null, each with a 32-hex-digit id."""
    items = load(path, endpoint)
    if items is None:
        return []
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        sys.exit(f"refused: /v1/{endpoint} answered {json.dumps(items)[:200]}, not a list of records")
    for item in items:
        if not RECORD_ID.fullmatch(str(item.get("id", ""))):
            sys.exit(f"refused: /v1/{endpoint} lists a record whose id {json.dumps(item.get('id'))[:80]} is not 32 hex digits")
    return items

def in_flight(work, read, mode, *accepts):
    observed = load(f"{work}/observations.json", "the observations")["machines"]
    clones = records(f"{work}/generation-clones.json", "generation-clones")
    busy = []
    seen = {}
    for m in observed:
        spec = m["machine"]["spec"]
        purpose = spec.get("purpose", "")
        state = m.get("state", "")
        if m.get("retirement"):
            continue
        # A builder, a verification clone or a restore that runs is a base construction or a
        # verification in flight.
        if purpose not in ("", "generation-clone") and state not in ("stopped", "destroyed", "failed"):
            busy.append((None, f"{spec['name']} ({purpose}) is {state}"))
        if state in ("starting", "stopping", "suspending", "resuming"):
            busy.append((None, f"{spec['name']} is {state}"))
        if m.get("stage") in ("planned", "preparing", "prepared", "starting"):
            busy.append((None, f"{spec['name']}'s launch {m.get('attempt_id')} is {m['stage']}"))
        for owner in ("suspension", "resume", "root_restore", "capture_restore"):
            progress = m.get(owner)
            if progress and progress.get("stage") not in (None, "ready", "abandoned", "resumed", "captured", "cancelled"):
                busy.append((None, f"{spec['name']} has a {owner} at {progress.get('stage')}"))
    # A clone record never leaves its last stage once its machine is destroyed: the runtime
    # keeps it as history and accepts no further step for it. A clone whose machine is retired
    # is closed.
    retired = {m["machine"]["id"] for m in observed if m.get("retirement")}
    for c in clones:
        if c.get("stage") == "ready":
            continue
        if c["machine"]["id"] in retired:
            print(f"closed: clone {c['id']} of {c['machine']['spec']['name']} stopped at {c.get('stage')}; its machine is retired")
            continue
        seen[c["id"]] = [c.get("stage"), c.get("updated_at")]
        busy.append((c["id"], f"clone {c['id']} of {c['machine']['spec']['name']} is {c.get('stage')}, last changed {c.get('updated_at', 'at an unknown time')}"))
    # A record of a machine that is retired, or that the observations no longer hold, is closed
    # like such a clone: no step can follow on a machine that is gone.
    live = {m["machine"]["id"] for m in observed if not m.get("retirement")}
    _, _, caps = status_fields(load(f"{work}/status-before.json", "the runtime status"), "the runtime status")
    cap_set = set(caps)
    for name, rest in LISTS.items():
        need = CAPABILITY_LISTS.get(name)
        if need and need not in cap_set:
            continue
        for item in records(f"{work}/{name.replace('/', '-')}.json", name):
            if item.get("stage") in rest:
                continue
            machine = item.get("machine_id") or (item.get("machine") or {}).get("id")
            if machine and machine not in live:
                print(f"closed: {name} {item.get('id')} stopped at {item.get('stage')}; its machine {machine} is gone or retired")
                continue
            seen[item["id"]] = [item.get("stage"), item.get("updated_at")]
            busy.append((item.get("id"), f"{name} {item.get('id')} of machine {machine or '-'} is {item.get('stage')}, last changed {item.get('updated_at', 'at an unknown time')}"))
    running = {m["machine"]["id"]: {"name": m["machine"]["spec"]["name"], "attempt": m.get("attempt_id", "")}
               for m in observed if m.get("state") == "running" and not m.get("retirement")}
    json.dump(running, open(f"{work}/running-before.json", "w"))
    print(f"{len(running)} running VMs: " + ", ".join(sorted(v["name"] for v in running.values())))
    listed = [i for i, _ in busy if i]
    if read == "first":
        json.dump(seen, open(f"{work}/listed-first.json", "w"))
        unknown = [a for a in accepts if a not in listed]
        if unknown:
            sys.exit("refused: --accept " + ", --accept ".join(unknown) + " names no record in flight in this run.\n"
                     "Give the full id of a record the refusal lists, exactly as it lists it.")
    else:
        first = json.load(open(f"{work}/listed-first.json"))
        new = [t for i, t in busy if i and i not in first]
        if new:
            sys.exit("refused: work appeared since the first read, while sudo waited; an --accept does not pass it:\n  " + "\n  ".join(new))
        moved = [f"{i} was {first[i][0]}, changed {first[i][1]}; now {seen[i][0]}, changed {seen[i][1]}"
                 for i in accepts if i in seen and seen[i] != first[i]]
        if moved:
            sys.exit("refused: an accepted record moved since the first read, so it is in flight:\n  " + "\n  ".join(moved))
        for gone in [a for a in accepts if a not in listed]:
            print(f"accepted {gone} is no longer in flight")
    accepted = [t for i, t in busy if i in accepts]
    rest = [(i, t) for i, t in busy if i not in accepts]
    if accepted:
        print("Accepted by name with --accept, still unfinished in the runtime:\n  " + "\n  ".join(accepted))
    if rest:
        message = "refused: work is in flight:\n  " + "\n  ".join(t for _, t in rest)
        blind = [t for i, t in rest if not i]
        if blind:
            message += "\nThese have no record id and cannot be accepted by name: wait for them to finish."
        else:
            command = "tools/scripts/runtime-d-install.sh" + (" --apply" if mode == "apply" else "")
            command += "".join(f" --accept {i}" for i in list(accepts) + [i for i, _ in rest])
            message += ("\nAccept a record only if it has not changed for days and you know why it is stuck.\n"
                        "This command line accepts exactly the records listed:\n  " + command)
        sys.exit(message)
    print("nothing in flight" if not accepted else "nothing else in flight")

def after(work):
    """Exit 0 when all holds, 4 when the registry differs, 5 when a VM is not yet seen running."""
    was = load(f"{work}/status-before.json", "the status before")
    status = load(f"{work}/status-after.json", "the status after the restart")
    try:
        schema, ident, caps = status["registry_schema"], status.get("registry_id"), status["capabilities"]
    except (KeyError, TypeError, AttributeError):
        print(f"the status after the restart holds no registry_schema or capabilities: {json.dumps(status)[:300]}")
        sys.exit(4)
    before = load(f"{work}/running-before.json", "the VMs running before")
    after = {m["machine"]["id"]: m for m in load(f"{work}/observations-after.json", "the observations after the restart")["machines"]}
    problems = [f"the runtime lists no {need}" for need in ("machine-captures", "broker-channels") if need not in caps]
    if schema != was["registry_schema"]:
        problems.append(f"registry schema {schema}, but {was['registry_schema']} before the restart")
    if ident != was["registry_id"]:
        problems.append(f"registry {ident!r}, but {was['registry_id']!r} before the restart: the runtime opened another store")
    if problems:
        print("PROBLEMS:\n  " + "\n  ".join(problems))
        sys.exit(4)
    lost = []
    for machine, then in before.items():
        now = after.get(machine)
        if now is None or now.get("state") != "running" or now.get("attempt_id") != then["attempt"]:
            lost.append(f"{then['name']} ran under launch {then['attempt']} and is now {now and now.get('state')} under {now and now.get('attempt_id')}")
            continue
        unit = f"forge-vm-{machine}-{then['attempt']}.service"
        active = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True).stdout.strip()
        if active != "active":
            lost.append(f"{then['name']}'s unit {unit} is {active}")
    print(f"registry schema {schema}, registry {ident}, the same as before the restart")
    print(f"{len(before)} VMs ran before the restart; {len(before) - len(lost)} run now under the same launch")
    if lost:
        print("not yet:\n  " + "\n  ".join(lost))
        sys.exit(5)

{"status-before": status_before, "optional-lists": optional_lists, "in-flight": in_flight, "after": after}[sys.argv[1]](*sys.argv[2:])
PY

# check_in_flight reads every record an unprivileged GET can see and refuses work in flight.
check_in_flight() { # READ: first or second
  local name
  local -a lists=(
    root-checkpoints root-restores machine-suspensions machine-resumes machine-process-retirements
    machine-file-cleanups machine-network-cleanups machine-storage-cleanups machine-account-cleanups
    machine-memory-cleanups generation-retirements artifacts/imports
    captures capture-restores
  )
  api /v1/observations >"$work/observations.json" || { echo 'refused: the runtime observations do not answer' >&2; return 3; }
  api /v1/generation-clones >"$work/generation-clones.json" || { echo 'refused: the generation clones do not answer' >&2; return 3; }
  while IFS= read -r name; do
    [[ -n "$name" ]] && lists+=("$name")
  done < <(python3 -I "$work/check.py" optional-lists "$work/status-before.json")
  for name in "${lists[@]}"; do
    api "/v1/$name" >"$work/${name//\//-}.json" || { echo "refused: /v1/$name does not answer" >&2; return 3; }
  done
  python3 -I "$work/check.py" in-flight "$work" "$1" "$($apply && echo apply || echo review)" "${accepts[@]}" || return 3
}

# 1. Build sw-machined as the release build does: static, trimmed, with its version stamped.
echo "== build sw-machined at commit $(git rev-parse HEAD)"
CGO_ENABLED=0 make build-machined VERSION="dev-runtime-$commit" MACHINED_BINARY="$work/sw-machined" >/dev/null
"$work/sw-machined" version
SOMEWHERE_ROLE=host "$work/sw-machined" host runtime release-info --output json >"$work/release.json"

# 2. The runtime now: it answers, at the new build's schema, and nothing is in flight.
echo "== the installed runtime"
api /v1/status >"$work/status-before.json" || {
  printf 'refused: the runtime status at %s does not answer. This script replaces a running runtime;\n' "$socket" >&2
  echo 'it cannot check the store schema of one that is down. Read journalctl -u sw-machined.service.' >&2
  exit 3
}
python3 -I "$work/check.py" status-before "$work/status-before.json" "$work/release.json" || exit 3
check_in_flight first || exit 3
echo "Not seen by an unprivileged GET: captures, capture restores, portable imports, restores and their"
echo "cancellations made under another user, and work forged holds that has not yet reached the runtime."
running_names="$(python3 -I -c 'import json,sys; print(", ".join(sorted(v["name"] for v in json.load(open(sys.argv[1])).values())))' "$work/running-before.json")"

# 3. The plan, as the installer prints it.
echo "== the installer's review"
"$work/sw-machined" host runtime install
current="$(systemctl show -p ExecStart --value sw-machined.service | sed -n 's/.*path=\([^ ;]*\).*/\1/p')"
current="${current:-unknown}"
echo "the running runtime binary: $current"
if ! $apply; then
  echo "With --apply: check again after sudo, save the unit to $saved, copy the store to $copy,"
  echo "install, restart, and check the same registry schema and identity and every running VM."
  echo "Do not interrupt the script once the \"copy the store\" step begins: let it finish or fail."
  echo 'Review complete. Run again with --apply to install.'
  exit 0
fi

# 4. sudo may wait on its password without limit, so the work in flight is read again after it.
sudo -v
echo "== the installed runtime again, after sudo"
check_in_flight second || exit 3
for path in "$saved" "$copy"; do
  if sudo test -e "$path"; then
    phase=refused
    printf 'refused: %s already exists, from an earlier install at this commit. It may be what a rollback\nneeds. Move it aside only if you mean to, for example: sudo mv %s %s.old\n' "$path" "$path" "$path" >&2
    exit 3
  fi
done
sudo install -o root -g root -m 0600 "$unit" "$saved"
phase=copy
echo "== copy the store online. Do not interrupt the script from here on: let it finish or fail."
copy_started=true
sudo python3 -I - "$state/runtime.db" "$copy" "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["registry_schema"])' "$work/status-before.json")" <<'PY'
import os, sqlite3, sys
store, copy, schema = sys.argv[1], sys.argv[2], int(sys.argv[3])
size = sum(os.path.getsize(p) for p in (store, store + "-wal") if os.path.exists(p))
vfs = os.statvfs(os.path.dirname(copy))
free = vfs.f_bavail * vfs.f_frsize
if free < 2 * size:
    sys.exit(f"refused: the store and its log take {size} bytes and the state directory has {free} free; a copy needs twice that")
fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.close(fd)
try:
    source = sqlite3.connect(f"file:{store}?mode=ro", uri=True)
    target = sqlite3.connect(copy)
    source.backup(target)
    source.close()
    # A standalone file: the copy carries no write-ahead log of its own.
    target.execute("PRAGMA journal_mode=DELETE")
    target.close()
    st = os.stat(store)
    os.chown(copy, st.st_uid, st.st_gid)
    os.chmod(copy, 0o600)
    check = sqlite3.connect(f"file:{copy}?mode=ro", uri=True)
    integrity = check.execute("PRAGMA integrity_check").fetchone()[0]
    version = check.execute("PRAGMA user_version").fetchone()[0]
    check.close()
except (sqlite3.Error, OSError) as e:
    sys.exit(f"the store copy failed: {e}")
if integrity != "ok" or version != schema:
    sys.exit(f"the store copy {copy} is not sound: integrity {integrity!r}, schema {version}, want ok and {schema}")
print(f"store copy {copy}: {os.path.getsize(copy)} bytes, integrity ok, schema {version}")
PY
copied=true

# 5. Install and restart exactly as sw-machined does.
phase=install
echo "== install"
"$work/sw-machined" host runtime install --apply

# 6. The same registry, and every VM that ran before runs still, under the same launch, its unit
#    active. A VM reads running only once its control socket answers, so a slow probe just after
#    the restart is read again, for about 60 s.
phase=after
echo "== after the restart"
last=""
for ((attempt = 1; attempt <= 30; attempt++)); do
  code=0
  if ! api /v1/status >"$work/status-after.json" 2>"$work/curl.err"; then
    last="the runtime status did not answer: $(cat "$work/curl.err")"
  elif ! api /v1/observations >"$work/observations-after.json" 2>"$work/curl.err"; then
    last="the runtime observations did not answer: $(cat "$work/curl.err")"
  else
    python3 -I "$work/check.py" after "$work" >"$work/after.out" 2>&1 || code=$?
    last="$(cat "$work/after.out")"
    ((code != 0)) || break
    ((code == 5)) || { printf '%s\n' "$last" >&2; exit 4; }
  fi
  sleep 2
done
if ((attempt > 30)); then
  printf 'FAILED: after about 60 s the check still did not pass. It last saw:\n%s\n' "$last" >&2
  exit 4
fi
printf '%s\n' "$last"
phase="done"
echo "Installed. The registry is the same, and every running VM survived the restart."
echo
echo 'Then run, as the host owner:'
echo '  SOMEWHERE_FIRECRACKER_LIVE=1 make live-firecracker-trackd'
echo '  SOMEWHERE_FIRECRACKER_LIVE=1 make live-firecracker-broker'
echo '  SOMEWHERE_FIRECRACKER_LIVE=1 make live-firecracker-kill'
