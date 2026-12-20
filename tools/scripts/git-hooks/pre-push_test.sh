#!/usr/bin/env bash
# Behaviour test for the pre-push hook in a throwaway repository. A stub root Makefile stands
# in for smoke and the whole-tree checks, and a stub gh on PATH answers for GitHub, so it runs
# offline and in seconds.
set -euo pipefail

hook="$(cd "$(dirname "$0")" && pwd)/pre-push.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export XDG_CACHE_HOME="$work/cache" SOMEWHERE_DEV_LOOP_STATE="$work/state" SOMEWHERE_HOOK_SKIP=""
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
unset SOMEWHERE_PUSH_ONTO_RED
zero=0000000000000000000000000000000000000000
github=git@github.com:example/forge.git

fail() { echo "FAIL: $*" >&2; exit 1; }

# A stub gh: it answers with $GH_ANSWER after $GH_DELAY seconds and notes that it ran.
bin="$work/bin"
mkdir -p "$bin"
cat >"$bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$GH_CALLS"
sleep "${GH_DELAY:-0}"
[[ -n "${GH_ANSWER:-}" ]] || exit 1
printf '%s\n' "$GH_ANSWER"
EOF
chmod +x "$bin/gh"
export PATH="$bin:$PATH" GH_CALLS="$work/gh-calls"

repo="$work/repo"
mkdir -p "$repo"
cd "$repo"
git init -q -b main
# Each stub target fails when the file of its name holds "bad", in the folder it runs in.
{
  # shellcheck disable=SC2016 # $(BASE) is make's, not the shell's.
  printf 'smoke:\n\t@echo "BASE=$(BASE)" >>%s/smoke-bases; echo "FULL=$$SOMEWHERE_SMOKE_FULL_IMPORTERS" >>%s/smoke-full\n\t@if [ -e slow.txt ]; then sleep 37; fi\n\t@! grep -q bad smoke.txt\n' "$work" "$work"
  for target in tidy-check dead-code skills-check names-check doc-links workflow-lint secret-scan drift-static go-boundary rust-boundary config-reference registers-check ast-grep; do
    printf '%s:\n\t@! grep -qs bad %s.txt\n' "$target" "$target"
  done
} >Makefile
echo good >smoke.txt
git add -A && git commit -q -m init
first="$(git rev-parse HEAD)"
echo two >two.txt
git add -A && git commit -q -m two
head="$(git rev-parse HEAD)"

push() { # push REMOTE_REF REMOTE_SHA [URL]
  printf 'refs/heads/local %s %s %s\n' "$head" "$1" "$2" | "$hook" origin "${3:-$github}"
}
records() { wc -l <"$work/state/pre-push.jsonl" | tr -d ' '; }
git tag -a v1.0.0 -m release "$first"
# The stub's answer: <conclusion> <minutes ago> <head commit> <url> <head branch or tag>.

# 1. A push onto a red main is refused in under 5 seconds, with the run's URL and age, and
#    the refusal is recorded: the most recent completed run failed on the remote main's
#    commit.
export GH_ANSWER="failure 42 $first https://example.invalid/runs/7 main"
began=$SECONDS
if push refs/heads/main "$first" 2>"$work/err"; then fail "a push onto a red main must be refused"; fi
[[ $((SECONDS - began)) -lt 5 ]] || fail "the refusal took $((SECONDS - began)) s"
grep -q 'refused.*concluded failure 42 min ago on its head commit: https://example.invalid/runs/7' "$work/err" || fail "the refusal names no run or age: $(cat "$work/err")"
grep -q 'SOMEWHERE_PUSH_ONTO_RED=1' "$work/err" || fail "the refusal does not name the override"
[[ ! -e "$work/smoke-bases" ]] || fail "smoke ran after a refusal"
grep -q '"result":"fail","step":"red-main"' "$work/state/pre-push.jsonl" || fail "the refusal was not recorded"
grep -q -- '--repo example/forge --workflow somewhere-ci.yml --status completed' "$GH_CALLS" || fail "gh was asked: $(cat "$GH_CALLS")"
if grep -q -- '--branch' "$GH_CALLS"; then fail "gh must read runs of every trigger, not one branch's"; fi

# 2. timed_out is red too; a run on a tag counts by the commit the tag points at.
if GH_ANSWER="timed_out 3 $first https://example.invalid/runs/9 main" push refs/heads/main "$first" 2>"$work/err"; then fail "a timed-out run must be red"; fi
if GH_ANSWER="failure 3 $zero https://example.invalid/runs/10 v1.0.0" push refs/heads/main "$first" 2>"$work/err"; then fail "a failed tag run on main's commit must be red"; fi
grep -q 'the commit its tag v1.0.0 points at' "$work/err" || fail "the tag is not named: $(cat "$work/err")"

# 3. SOMEWHERE_PUSH_ONTO_RED=1 lets the fixing commit through and says so.
SOMEWHERE_PUSH_ONTO_RED=1 push refs/heads/main "$first" 2>"$work/err" || fail "the override should pass: $(cat "$work/err")"
grep -q 'SOMEWHERE_PUSH_ONTO_RED=1 lets this push through' "$work/err" || fail "the override is not named"
grep -q '"result":"pass"' "$work/state/pre-push.jsonl" || fail "the pass was not recorded"

# 4. Not red: the remote main has moved on from the failed commit, the run was cancelled or
#    passed, the remote has no main yet, the push is to a branch, or the remote is off GitHub.
#    gh is asked only for main on GitHub.
push refs/heads/main "$head" 2>"$work/err" || fail "a push after main moved on must pass: $(cat "$work/err")"
grep -q 'has moved on' "$work/err" || fail "the moved-on main is not reported"
GH_ANSWER="cancelled 5 $first https://example.invalid/runs/8 main" push refs/heads/main "$first" 2>"$work/err" || fail "a cancelled run is not red"
GH_ANSWER="success 5 $first https://example.invalid/runs/8 main" push refs/heads/main "$first" 2>"$work/err" || fail "a green main should pass"
grep -q 'success, 5 min ago' "$work/err" || fail "the green run is not reported"
push refs/heads/main "$zero" 2>/dev/null || fail "a new main is not red"
: >"$GH_CALLS"
push refs/heads/feature "$first" 2>/dev/null || fail "a branch push should pass"
push refs/heads/main "$first" /srv/forge.git 2>/dev/null || fail "a push off GitHub should pass"
[[ ! -s "$GH_CALLS" ]] || fail "gh was asked for a branch or a remote off GitHub"

# 5. gh slow or failing never blocks: one line, then the push goes on.
began=$SECONDS
GH_DELAY=30 push refs/heads/main "$first" 2>"$work/err" || fail "a slow gh must not block"
# The fake gh sleeps 30 s. A loaded host has taken 17 s for the rest of the hook (the Mac's CI
# runner, 19 November 2026), so the bound is under gh's sleep, not a guess at the hook's time.
[[ $((SECONDS - began)) -lt 28 ]] || fail "a slow gh held the push for $((SECONDS - began)) s"
grep -q 'did not answer in 5 seconds' "$work/err" || fail "a slow gh is not reported"
GH_ANSWER="" push refs/heads/main "$first" 2>"$work/err" || fail "a failing gh must not block"
grep -q 'could not read' "$work/err" || fail "a failing gh is not reported"
unset GH_ANSWER

# 6. A URL's user information never reaches the terminal or the record.
secret="https://x-access-token:SECRET-TOKEN@github.com/example/forge.git"
printf 'refs/heads/local %s refs/heads/feature %s\n' "$head" "$first" | "$hook" "$secret" "$secret" 2>"$work/err" || fail "a push to a URL should pass"
if grep -q 'SECRET-TOKEN' "$work/err" "$work/state/pre-push.jsonl"; then fail "the token was printed or recorded"; fi
tail -n 1 "$work/state/pre-push.jsonl" | grep -q '"remote":"https://github.com/example/forge.git"' || fail "the remote is not recorded without its token: $(tail -n 1 "$work/state/pre-push.jsonl")"
printf 'refs/heads/local %s refs/heads/feature %s\n' "$head" "$first" | "$hook" 'back\slash"quote' "$github" 2>/dev/null || fail "an odd remote name should pass"
tail -n 1 "$work/state/pre-push.jsonl" | python3 -c 'import json,sys; assert json.loads(sys.stdin.read())["remote"] == "back\\slash\"quote"' || fail "the record is not valid JSON"

# 7. A tag is checked as the commit it points at, and a commit pushed under two refs once.
: >"$work/smoke-bases"
printf 'refs/heads/main %s refs/heads/main %s\nrefs/tags/v1.0.1 %s refs/tags/v1.0.1 %s\n' "$head" "$first" \
  "$(git tag -a v1.0.1 -m r "$head" && git rev-parse v1.0.1)" "$zero" | "$hook" origin /srv/forge.git 2>"$work/err" || fail "a branch and tag push should pass"
[[ "$(wc -l <"$work/smoke-bases")" -eq 1 ]] || fail "the commit was checked $(wc -l <"$work/smoke-bases") times"
grep -qx "FULL=1" "$work/smoke-full" || fail "the smoke step should set SOMEWHERE_SMOKE_FULL_IMPORTERS=1: $(cat "$work/smoke-full")"
if grep -q 'worktree' "$work/err"; then fail "a tag of HEAD took the worktree path: $(cat "$work/err")"; fi

# 8. Smoke judges the pushed range: BASE is the remote's old commit, or for a new branch the
#    merge base with main.
: >"$work/smoke-bases"
push refs/heads/feature "$first" 2>/dev/null
grep -qx "BASE=$first" "$work/smoke-bases" || fail "BASE should be the remote's commit: $(cat "$work/smoke-bases")"
: >"$work/smoke-bases"
push refs/heads/new "$zero" 2>/dev/null
grep -qx "BASE=$head" "$work/smoke-bases" || fail "a new branch's BASE should be the merge base with main: $(cat "$work/smoke-bases")"

# 9. A failing smoke stops the hook before the whole-tree checks and is recorded.
echo bad >smoke.txt
git commit -q -am bad-smoke
head="$(git rev-parse HEAD)"
if push refs/heads/feature "$first" 2>"$work/err"; then fail "a failing smoke must fail"; fi
grep -q 'failed: smoke' "$work/err" || fail "the smoke failure is not named"
if grep -q 'whole-tree checks' "$work/err"; then fail "the whole-tree checks ran after smoke failed"; fi
tail -n 1 "$work/state/pre-push.jsonl" | grep -q '"step":"smoke"' || fail "the smoke failure was not recorded"

# 10. The pushed commit is judged, not the working tree: a fix left uncommitted does not pass
#    the bad commit, and an uncommitted break does not fail a good one.
echo good >smoke.txt
if push refs/heads/feature "$first" 2>"$work/err"; then fail "an uncommitted fix must not pass a bad commit"; fi
grep -q 'uncommitted changes' "$work/err" || fail "the uncommitted changes are not named"
git commit -q -am fixed
head="$(git rev-parse HEAD)"
echo bad >smoke.txt
push refs/heads/feature "$first" 2>"$work/err" || fail "an uncommitted break must not fail a good commit: $(cat "$work/err")"
git checkout -q smoke.txt
# The worktree is removed and deregistered when the hook ends, and said to build cold.
grep -q 'builds cold' "$work/err" || fail "the cold build is not announced"
[[ -z "$(ls -A "$XDG_CACHE_HOME/somewhere/pre-push")" ]] || fail "the worktree was left behind: $(ls "$XDG_CACHE_HOME/somewhere/pre-push")"
[[ "$(git worktree list | wc -l)" -eq 1 ]] || fail "the worktree is still registered: $(git worktree list)"

# 10b. A worktree that cannot be made fails the hook; it never checks or passes something else.
echo dirty >smoke.txt
mv "$XDG_CACHE_HOME" "$work/cache-away" && printf 'not a folder\n' >"$XDG_CACHE_HOME"
if push refs/heads/feature "$first" 2>"$work/err"; then fail "a push whose commit cannot be checked out must fail"; fi
grep -q 'could not be checked out' "$work/err" || fail "the checkout failure is not named: $(cat "$work/err")"
tail -n 1 "$work/state/pre-push.jsonl" | grep -q '"step":"worktree"' || fail "the checkout failure was not recorded"
rm "$XDG_CACHE_HOME" && mv "$work/cache-away" "$XDG_CACHE_HOME"
git checkout -q smoke.txt

# 10c. Stopped mid-check, the hook still removes its worktree and records the stop.
echo slow >slow.txt
git add slow.txt && git commit -q -m slow
head="$(git rev-parse HEAD)"
echo dirty >smoke.txt
printf 'refs/heads/local %s refs/heads/feature %s\n' "$head" "$first" | "$hook" origin "$github" 2>"$work/err" &
pid=$!
for _ in $(seq 50); do grep -q 'builds cold' "$work/err" && break; sleep 0.1; done
sleep 0.5
kill -TERM "$pid"
if wait "$pid"; then fail "a stopped hook must fail"; fi
[[ -z "$(ls -A "$XDG_CACHE_HOME/somewhere/pre-push")" ]] || fail "a stopped hook left its worktree"
sleep 0.2
! pgrep -f "^sleep 37$" >/dev/null || fail "a stopped hook left its checks running: $(pgrep -af "^sleep 37$")"
tail -n 1 "$work/state/pre-push.jsonl" | grep -q '"step":"interrupted"' || fail "the stop was not recorded"
git checkout -q smoke.txt
git rm -q slow.txt && git commit -q -m fast
head="$(git rev-parse HEAD)"

# 11. A failing whole-tree check is named with its time; the others still run and report.
echo bad >config-reference.txt
git add config-reference.txt && git commit -q -m bad-config
head="$(git rev-parse HEAD)"
if push refs/heads/feature "$first" 2>"$work/err"; then fail "a failing whole-tree check must fail"; fi
grep -q 'config-reference: FAILED in' "$work/err" || fail "the failing check is not named"
grep -q 'go-boundary: passed in' "$work/err" || fail "the other checks did not report"
grep -q 'registers-check: passed in' "$work/err" || fail "the registers' check did not run"
grep -q 'names-check: passed in' "$work/err" || fail "the capability names' check did not run"
grep -q 'failed: config-reference' "$work/err" || fail "the summary does not name the check"
tail -n 1 "$work/state/pre-push.jsonl" | grep -q '"step":"whole-tree","checks":\["config-reference"\]' || fail "the check failure was not recorded"
SOMEWHERE_HOOK_SKIP="config-reference" push refs/heads/feature "$first" 2>"$work/err" || fail "a skipped check must not fail"
grep -q 'config-reference: skipped by SOMEWHERE_HOOK_SKIP' "$work/err" || fail "the skip is not reported"

# 11b. The structural rules are a whole-tree check of their own, named when they fail.
git rm -q config-reference.txt
echo bad >ast-grep.txt
git add ast-grep.txt && git commit -q -m bad-rules
head="$(git rev-parse HEAD)"
if push refs/heads/feature "$first" 2>"$work/err"; then fail "a failing ast-grep must fail"; fi
grep -q 'ast-grep: FAILED in' "$work/err" || fail "the ast-grep failure is not named: $(cat "$work/err")"
tail -n 1 "$work/state/pre-push.jsonl" | grep -q '"step":"whole-tree","checks":\["ast-grep"\]' || fail "the ast-grep failure was not recorded"
git rm -q ast-grep.txt && git commit -q -m rules-fixed
head="$(git rev-parse HEAD)"
push refs/heads/feature "$first" 2>"$work/err" || fail "the fixed tree should pass: $(cat "$work/err")"
grep -q 'ast-grep: passed in' "$work/err" || fail "ast-grep did not run: $(cat "$work/err")"

# 12. A deletion has nothing to check.
before="$(records)"
printf '(delete) %s refs/heads/old %s\n' "$zero" "$first" | "$hook" origin "$github" 2>/dev/null || fail "a deletion should pass"
[[ "$(records)" -eq $((before + 1)) ]] || fail "the deletion was not recorded"

# 13. An initial push of main to an empty remote (remote_sha == $zero, no remote main) sets
#     BASE to Git's empty tree so smoke checks the entire root commit — even when a tag at the
#     same commit is listed before main or when refs/remotes/origin/main exists locally.
: >"$work/smoke-bases"
printf 'refs/heads/main %s refs/heads/main %s\n' "$head" "$zero" | "$hook" origin /srv/empty.git 2>/dev/null || fail "an initial push to an empty remote should pass"
grep -qx "BASE=4b825dc642cb6eb9a060e54bf8d69288fbee4904" "$work/smoke-bases" || fail "empty-remote main push BASE should be empty tree: $(cat "$work/smoke-bases")"

git tag -f v0.1.0-rehearsal "$head" >/dev/null
git update-ref refs/remotes/origin/main "$first"
: >"$work/smoke-bases"
printf 'refs/tags/v0.1.0-rehearsal %s refs/tags/v0.1.0-rehearsal %s\nrefs/heads/main %s refs/heads/main %s\n' "$head" "$zero" "$head" "$zero" | "$hook" public /srv/public-empty.git 2>/dev/null || fail "tag-first + empty-remote main push should pass"
grep -qx "BASE=4b825dc642cb6eb9a060e54bf8d69288fbee4904" "$work/smoke-bases" || fail "tag-first + empty-remote main push BASE should still be empty tree: $(cat "$work/smoke-bases")"
git tag -d v0.1.0-rehearsal >/dev/null
git update-ref -d refs/remotes/origin/main

# 14. When the Makefile defines skills-registry, whole_tree builds it once up front and passes
#     SKILLS_REGISTRY to both skills-check and names-check; if skills-registry fails, both
#     checks fail while the remaining whole-tree checks still run and report.
cat >>Makefile <<EOF
skills-registry:
	@echo call >>$work/registry-calls
	@if [ -e skills-registry.bad ]; then echo "boom" >&2; exit 2; fi
	@printf '{}\n' >"\$(OUT)"
EOF
# Record the SKILLS_REGISTRY value received by skills-check and names-check.
python3 - "$work" <<'PY'
import pathlib, sys
work = sys.argv[1]
p = pathlib.Path("Makefile")
text = p.read_text()
text = text.replace(
    "skills-check:\n\t@! grep -qs bad skills-check.txt\n",
    f"skills-check:\n\t@echo \"skills-check:$(SKILLS_REGISTRY)\" >>{work}/registry-seen\n\t@! grep -qs bad skills-check.txt\n",
)
text = text.replace(
    "names-check:\n\t@! grep -qs bad names-check.txt\n",
    f"names-check:\n\t@echo \"names-check:$(SKILLS_REGISTRY)\" >>{work}/registry-seen\n\t@! grep -qs bad names-check.txt\n",
)
p.write_text(text)
PY
git add Makefile && git commit -q -m skills-registry
head="$(git rev-parse HEAD)"
: >"$work/registry-calls" && : >"$work/registry-seen"
push refs/heads/feature "$first" 2>"$work/err" || fail "push with skills-registry should pass: $(cat "$work/err")"
[[ "$(wc -l <"$work/registry-calls" | tr -d ' ')" -eq 1 ]] || fail "skills-registry ran $(wc -l <"$work/registry-calls") times, want 1"
grep -q 'skills-registry: prepared in' "$work/err" || fail "skills-registry timing not reported: $(cat "$work/err")"
grep -q '^skills-check:/.*/registry.json$' "$work/registry-seen" || fail "skills-check did not receive SKILLS_REGISTRY: $(cat "$work/registry-seen")"
grep -q '^names-check:/.*/registry.json$' "$work/registry-seen" || fail "names-check did not receive SKILLS_REGISTRY: $(cat "$work/registry-seen")"
# Failure path: skills-registry fails -> skills-check & names-check both fail, others still pass.
echo bad >skills-registry.bad
git add skills-registry.bad && git commit -q -m bad-registry
head="$(git rev-parse HEAD)"
if push refs/heads/feature "$first" 2>"$work/err"; then fail "failed skills-registry must fail push"; fi
grep -q 'skills-check: FAILED in' "$work/err" || fail "skills-check should fail when skills-registry fails: $(cat "$work/err")"
grep -q 'names-check: FAILED in' "$work/err" || fail "names-check should fail when skills-registry fails: $(cat "$work/err")"
grep -q 'go-boundary: passed in' "$work/err" || fail "other checks should still run when skills-registry fails: $(cat "$work/err")"
grep -q 'failed: skills-check names-check' "$work/err" || fail "summary should list both checks: $(cat "$work/err")"

echo "pre-push hook: ok"
