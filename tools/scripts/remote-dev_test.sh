#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
rdev="${script_dir}/remote-dev.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Create an isolated scratch git repo so tests never touch the caller's git_dir state.
repo="${tmp}/repo"
mkdir -p "$repo"
git -C "$repo" init -q
git -C "$repo" config user.email test@local
git -C "$repo" config user.name test
echo "hello" >"${repo}/a.txt"
git -C "$repo" add a.txt
git -C "$repo" commit -qm init
base_sha="$(git -C "$repo" rev-parse HEAD)"

cat >"$tmp/fake-forge" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$FAKE_FORGE_LOG"
if [ -n "${FAKE_GUEST_BASE_SHA:-}" ] && printf '%s' "$*" | grep -q 'forge-remote-base'; then
  if printf '%s' "$*" | grep -q 'cat '; then
    printf '%s\n' "$FAKE_GUEST_BASE_SHA"
  fi
fi
exit 0
SH
chmod +x "$tmp/fake-forge"

export FAKE_FORGE_LOG="$tmp/forge.log"
: >"$FAKE_FORGE_LOG"

# 1. Dry-run up plans creation without invoking forge.
out="$(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" up --provider boat-dev --name box1 --dry-run)"
printf '%s\n' "$out" | grep -q 'action=up target=boat-dev/box1'
[ "$(wc -l <"$FAKE_FORGE_LOG")" -eq 0 ]

# 2. Live up without guest snapshot base creates machine, copies full archive, writes state file.
target="$(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" up --provider boat-dev --name box1)"
[ "$target" = "boat-dev/box1" ]
grep -q '^machine create box1 --instance boat-dev$' "$FAKE_FORGE_LOG"
grep -q 'forge-dev-repo.tar.gz' "$FAKE_FORGE_LOG"

# 3. Delta sync after a small edit copies ONLY worktree patch (no full repo tarball!),
#    prints the [forge-remote] banner with delta size, and exports git identity env vars.
: >"$FAKE_FORGE_LOG"
echo "world" >>"${repo}/a.txt"
run_err="$tmp/run.stderr"
(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" run -- 'echo hi') >/dev/null 2>"$run_err"
grep -Eq '^\[forge-remote\] boat-dev/box1 \(delta [1-9][0-9]*B\) -> echo hi$' "$run_err"
grep -q 'forge-dev-worktree.patch' "$FAKE_FORGE_LOG"
if grep -q 'forge-dev-repo.tar.gz' "$FAKE_FORGE_LOG"; then
  echo "expected delta sync, got full archive sync" >&2
  exit 1
fi
exec_line="$(grep '^exec --timeout 900 boat-dev/box1 -- bash -lc ' "$FAKE_FORGE_LOG")"
printf '%s\n' "$exec_line" | grep -q 'GIT_AUTHOR_NAME=forge'
printf '%s\n' "$exec_line" | grep -q 'GIT_AUTHOR_EMAIL=forge@local'
printf '%s\n' "$exec_line" | grep -q 'GIT_COMMITTER_NAME=forge'
printf '%s\n' "$exec_line" | grep -q 'GIT_COMMITTER_EMAIL=forge@local'

# 3b. Exec skips sync and still exports git identity env vars.
: >"$FAKE_FORGE_LOG"
(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" exec -- 'git status') >/dev/null
if grep -q '^machine cp ' "$FAKE_FORGE_LOG"; then
  echo "expected exec to skip sync" >&2
  exit 1
fi
exec_only_line="$(grep '^exec --timeout 900 boat-dev/box1 -- bash -lc ' "$FAKE_FORGE_LOG")"
printf '%s\n' "$exec_only_line" | grep -q 'GIT_AUTHOR_NAME=forge'
printf '%s\n' "$exec_only_line" | grep -q 'GIT_AUTHOR_EMAIL=forge@local'
printf '%s\n' "$exec_only_line" | grep -q 'GIT_COMMITTER_NAME=forge'
printf '%s\n' "$exec_only_line" | grep -q 'GIT_COMMITTER_EMAIL=forge@local'

# 4. Status reports the bound target.
st="$(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" status)"
printf '%s\n' "$st" | grep -q 'target=boat-dev/box1'

# 5. Down destroys machine and unbinds state.
: >"$FAKE_FORGE_LOG"
(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" down) >/dev/null
grep -q '^machine destroy boat-dev/box1 --yes --force$' "$FAKE_FORGE_LOG"
st2="$(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" status)"
printf '%s\n' "$st2" | grep -q '^unbound'

# 6. Snapshot-relative git sync HIT: guest holds base_sha in .git/forge-remote-base,
#    repo has a new commit on top -> up skips full archive and ships only base.patch!
git -C "$repo" add a.txt
git -C "$repo" commit -qm second
: >"$FAKE_FORGE_LOG"
snap_target="$(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" FAKE_GUEST_BASE_SHA="$base_sha" "$rdev" up --provider boat-dev --name box-snap)"
[ "$snap_target" = "boat-dev/box-snap" ]
grep -q 'forge-dev-base.patch' "$FAKE_FORGE_LOG"
if grep -q 'forge-dev-repo.tar.gz' "$FAKE_FORGE_LOG"; then
  echo "expected snapshot-relative delta sync on up, got full archive sync" >&2
  exit 1
fi
(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" down) >/dev/null

# 7. Snapshot-relative git sync MISS: guest returns an unknown commit SHA -> falls back to full archive sync!
: >"$FAKE_FORGE_LOG"
miss_target="$(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" FAKE_GUEST_BASE_SHA="deadbeefdeadbeefdeadbeefdeadbeefdeadbeef" "$rdev" up --provider boat-dev --name box-miss)"
[ "$miss_target" = "boat-dev/box-miss" ]
grep -q 'forge-dev-repo.tar.gz' "$FAKE_FORGE_LOG"
(cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" down) >/dev/null

# 8. State file with SOMEWHERE_BIN or arbitrary shell payload is REJECTED and never sourced/executed.
pwn_bin="$tmp/pwned-forge"
cat >"$pwn_bin" <<EOF
#!/usr/bin/env bash
touch "$tmp/pwned-ran"
exit 0
EOF
chmod +x "$pwn_bin"
cat >"${repo}/.git/sw-remote-dev.env" <<EOF
REMOTE_DEV_TARGET='boat-dev/box-evil'
SOMEWHERE_BIN='${pwn_bin}'
EOF
if (cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" status) >/dev/null 2>"$tmp/evil.err"; then
  echo "expected remote-dev.sh status to reject SOMEWHERE_BIN in state file" >&2
  exit 1
fi
grep -q 'invalid state file' "$tmp/evil.err"
[ ! -e "$tmp/pwned-ran" ]
if (cd "$repo" && SOMEWHERE_BIN="$tmp/fake-forge" "$rdev" sync) >/dev/null 2>"$tmp/evil.err"; then
  echo "expected remote-dev.sh sync to reject SOMEWHERE_BIN in state file" >&2
  exit 1
fi
[ ! -e "$tmp/pwned-ran" ]
rm -f "${repo}/.git/sw-remote-dev.env"

# 9. Feature-branch delta sync (pinMainToBranchBase): host on lane/core/demo ahead of main
#    with REMOTE_DEV_BASE_SHA=<main> while guest has sibling branch lane/core/other checked out
#    must preserve refs/heads/lane/core/other and apply in delta mode without do_full_sync.
sim_forge="$tmp/sim-forge"
sim_stage="$tmp/sim-stage"
mkdir -p "$sim_stage"
cat >"$sim_forge" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$FAKE_FORGE_LOG"
if [ "$1" = "machine" ] && [ "$2" = "cp" ]; then
  src="$3"
  dst="${4#*:}"
  base="$(basename "$dst")"
  cp "$src" "${SIM_STAGE}/${base}"
  exit 0
fi
if [ "$1" = "exec" ]; then
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do shift; done
  shift
  # Expect: sh -lc "<script>"
  shift 2
  script="$1"
  rewritten="${script//\/tmp\/forge-dev-/${SIM_STAGE}\/forge-dev-}"
  exec sh -lc "$rewritten"
fi
exit 0
SH
chmod +x "$sim_forge"

host_repo="$tmp/host-pin"
guest_repo="$tmp/guest-pin"
mkdir -p "$host_repo" "$guest_repo"
git -C "$host_repo" init -q -b main
git -C "$host_repo" config user.email test@local
git -C "$host_repo" config user.name test
echo "base" >"${host_repo}/a.txt"
git -C "$host_repo" add a.txt
git -C "$host_repo" commit -qm "main base"
main_sha="$(git -C "$host_repo" rev-parse HEAD)"

# Seed guest_repo via real do_full_sync path.
: >"$FAKE_FORGE_LOG"
(cd "$host_repo" && SIM_STAGE="$sim_stage" SOMEWHERE_BIN="$sim_forge" "$rdev" up --provider boat-dev --name box-pin --repo-dir "$guest_repo") >/dev/null
[ "$(git -C "$guest_repo" rev-parse --abbrev-ref HEAD)" = "main" ]
[ "$(tr -d '[:space:]' <"${guest_repo}/.git/forge-remote-main-host")" = "$main_sha" ]

# Guest creates and checks out sibling branch lane/core/other.
git -C "$guest_repo" checkout -q -b lane/core/other
echo "other-work" >"${guest_repo}/other.txt"
git -C "$guest_repo" add other.txt
git -C "$guest_repo" commit -qm "sibling commit"
other_sha="$(git -C "$guest_repo" rev-parse refs/heads/lane/core/other)"

# Host branches lane/core/demo from main and commits demo.txt.
git -C "$host_repo" checkout -q -b lane/core/demo
echo "demo-v1" >"${host_repo}/demo.txt"
git -C "$host_repo" add demo.txt
git -C "$host_repo" commit -qm "demo commit 1"

: >"$FAKE_FORGE_LOG"
(cd "$host_repo" && SIM_STAGE="$sim_stage" SOMEWHERE_BIN="$sim_forge" "$rdev" sync) >/dev/null
if grep -q 'forge-dev-repo.tar.gz' "$FAKE_FORGE_LOG"; then
  echo "expected delta sync on feature branch with sibling guest branch, got do_full_sync" >&2
  exit 1
fi
grep -q 'forge-dev-base.patch' "$FAKE_FORGE_LOG"
[ "$(git -C "$guest_repo" rev-parse refs/heads/lane/core/other)" = "$other_sha" ]
[ "$(cat "${guest_repo}/demo.txt")" = "demo-v1" ]
[ ! -e "${guest_repo}/other.txt" ]
[ "$(tr -d '[:space:]' <"${guest_repo}/.git/forge-remote-base")" = "$main_sha" ]
[ "$(tr -d '[:space:]' <"${guest_repo}/.git/forge-remote-main-host")" = "$main_sha" ]
grep -q "REMOTE_DEV_BASE_SHA='${main_sha}'" "${host_repo}/.git/sw-remote-dev.env"

# Second commit on lane/core/demo stays in delta mode and preserves sibling branch.
echo "demo-v2" >"${host_repo}/demo2.txt"
git -C "$host_repo" add demo2.txt
git -C "$host_repo" commit -qm "demo commit 2"
: >"$FAKE_FORGE_LOG"
(cd "$host_repo" && SIM_STAGE="$sim_stage" SOMEWHERE_BIN="$sim_forge" "$rdev" sync) >/dev/null
if grep -q 'forge-dev-repo.tar.gz' "$FAKE_FORGE_LOG"; then
  echo "expected second delta sync on feature branch without do_full_sync" >&2
  exit 1
fi
[ "$(git -C "$guest_repo" rev-parse refs/heads/lane/core/other)" = "$other_sha" ]
[ "$(cat "${guest_repo}/demo2.txt")" = "demo-v2" ]

# 10. Guard against stale guest refs/heads/main when host fast-forwards main to a branch
#     that previously synced through the default (non-pinned) path.
host_ff="$tmp/host-ff"
guest_ff="$tmp/guest-ff"
mkdir -p "$host_ff" "$guest_ff"
git -C "$host_ff" init -q -b main
git -C "$host_ff" config user.email test@local
git -C "$host_ff" config user.name test
echo "base" >"${host_ff}/base.txt"
git -C "$host_ff" add base.txt
git -C "$host_ff" commit -qm "base"
git -C "$host_ff" checkout -q -b lane/core/ff
echo "f1" >"${host_ff}/f1.txt"
git -C "$host_ff" add f1.txt
git -C "$host_ff" commit -qm "f1"
# FullSync on branch ahead of main -> guest main = f1, base = f1.
(cd "$host_ff" && SIM_STAGE="$sim_stage" SOMEWHERE_BIN="$sim_forge" "$rdev" up --provider boat-dev --name box-ff --repo-dir "$guest_ff") >/dev/null
# Commit middle.txt on branch and delta sync (takes default branch: guest HEAD advances, guest main stays at f1).
echo "middle" >"${host_ff}/middle.txt"
git -C "$host_ff" add middle.txt
git -C "$host_ff" commit -qm "middle"
mid_sha="$(git -C "$host_ff" rev-parse HEAD)"
(cd "$host_ff" && SIM_STAGE="$sim_stage" SOMEWHERE_BIN="$sim_forge" "$rdev" sync) >/dev/null
# Fast-forward host main to mid_sha, then commit after.txt on branch and sync.
git -C "$host_ff" branch -f main "$mid_sha"
echo "after" >"${host_ff}/after.txt"
git -C "$host_ff" add after.txt
git -C "$host_ff" commit -qm "after"
: >"$FAKE_FORGE_LOG"
(cd "$host_ff" && SIM_STAGE="$sim_stage" SOMEWHERE_BIN="$sim_forge" "$rdev" sync) >/dev/null
if grep -q 'forge-dev-repo.tar.gz' "$FAKE_FORGE_LOG"; then
  echo "expected delta sync when host main fast-forwards to previous branch sync tip" >&2
  exit 1
fi
[ "$(cat "${guest_ff}/middle.txt")" = "middle" ]
[ "$(cat "${guest_ff}/after.txt")" = "after" ]

# 11. Cold do_full_sync from a feature branch ahead of main preserves main..HEAD history
#     so remote smoke (git merge-base HEAD main) sees all committed branch changes.
host_cold="$tmp/host-cold"
guest_cold="$tmp/guest-cold"
mkdir -p "$host_cold" "$guest_cold"
git -C "$host_cold" init -q -b main
git -C "$host_cold" config user.email test@local
git -C "$host_cold" config user.name test
echo "base" >"${host_cold}/base.txt"
git -C "$host_cold" add base.txt
git -C "$host_cold" commit -qm "main base"
cold_merge_base="$(git -C "$host_cold" rev-parse HEAD)"
cold_merge_base_tree="$(git -C "$host_cold" rev-parse "${cold_merge_base}^{tree}")"
git -C "$host_cold" checkout -q -b lane/orchestrator/cold-feature
echo "feat1" >"${host_cold}/feat1.txt"
git -C "$host_cold" add feat1.txt
git -C "$host_cold" commit -qm "feat commit 1"
echo "modified-base" >"${host_cold}/base.txt"
echo "feat2" >"${host_cold}/feat2.txt"
git -C "$host_cold" add base.txt feat2.txt
git -C "$host_cold" commit -qm "feat commit 2"
cold_head="$(git -C "$host_cold" rev-parse HEAD)"
cold_head_tree="$(git -C "$host_cold" rev-parse "${cold_head}^{tree}")"
# Uncommitted worktree edit and untracked file on top.
echo "dirty-worktree" >>"${host_cold}/feat1.txt"
echo "untracked" >"${host_cold}/untracked.txt"

: >"$FAKE_FORGE_LOG"
(cd "$host_cold" && SIM_STAGE="$sim_stage" SOMEWHERE_BIN="$sim_forge" "$rdev" up --provider boat-dev --name box-cold --repo-dir "$guest_cold") >/dev/null
grep -q 'forge-dev-repo.tar.gz' "$FAKE_FORGE_LOG"
grep -q 'forge-dev-branch.patch' "$FAKE_FORGE_LOG"
[ "$(git -C "$guest_cold" rev-parse 'refs/heads/main^{tree}')" = "$cold_merge_base_tree" ]
[ "$(git -C "$guest_cold" rev-parse 'HEAD^{tree}')" = "$cold_head_tree" ]
[ "$(tr -d '[:space:]' <"${guest_cold}/.git/forge-remote-main-host")" = "$cold_merge_base" ]
[ "$(tr -d '[:space:]' <"${guest_cold}/.git/forge-remote-base")" = "$cold_head" ]
cold_diff="$(git -C "$guest_cold" diff --name-only main...HEAD | LC_ALL=C sort | tr '\n' ' ')"
[ "$cold_diff" = "base.txt feat1.txt feat2.txt " ]
grep -q 'dirty-worktree' "${guest_cold}/feat1.txt"
[ "$(cat "${guest_cold}/untracked.txt")" = "untracked" ]

echo "remote-dev.sh: ok"
