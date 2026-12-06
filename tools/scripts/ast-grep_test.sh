#!/usr/bin/env bash
# Behaviour test for ast-grep.sh, run by make test-installer and by smoke when the
# script, this test, sgconfig.yml or a rule changes: a line in .gitignore, an assume-unchanged
# or a skip-worktree mark does not hide a file from the rules, with or without the cache; the
# cache leaves out only a file whose bytes and path passed under the same rules and script;
# and no environment variable turns the cache on.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
want="$(sed -n 's/^AST_GREP_VERSION ?= //p' "$root/Makefile")"
if ! command -v ast-grep >/dev/null 2>&1; then
  echo "ast-grep_test: skipped: no ast-grep on PATH"
  exit 0
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() {
  echo "FAIL: $*" >&2
  exit 1
}

repo="$work/repo"
cache="$work/cache"
mkdir -p "$repo/lint/ast-grep" "$repo/scripts"
cp "$root/lint/ast-grep/shell-sed-in-place.yml" "$repo/lint/ast-grep/"
printf 'ruleDirs:\n  - lint/ast-grep\n' >"$repo/sgconfig.yml"
printf '#!/usr/bin/env bash\necho clean\n' >"$repo/scripts/a.sh"
printf '#!/usr/bin/env bash\necho also clean\n' >"$repo/scripts/b.sh"
git_() { GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git -C "$repo" -c user.name=t -c user.email=t@example.com "$@"; }
git_ init -q -b main
git_ add .
git_ commit -q -m first

# scan [cache]: runs the script on the repository, with the cache when one is given; its
# output is in $work/out and its status is the script's.
scan() {
  if [[ $# -gt 0 ]]; then
    AST_GREP_VERSION="$want" "$here/ast-grep.sh" --cache "$1" "$repo" >"$work/out" 2>&1
  else
    AST_GREP_VERSION="$want" "$here/ast-grep.sh" "$repo" >"$work/out" 2>&1
  fi
}
violation='sed -i "s/a/b/" file'

# A clean tree passes, and the cache then lists both tracked files by blob and path.
scan "$cache" || fail "a clean tree failed: $(cat "$work/out")"
[[ "$(cat "$cache"/passed-* | wc -l)" -eq 2 ]] || fail "the cache does not list both files: $(cat "$cache"/passed-*)"
grep -q "$(git_ rev-parse HEAD:scripts/a.sh)	scripts/a.sh" "$cache"/passed-* || fail "scripts/a.sh is not listed by the hash of its bytes"
scan "$cache" || fail "a cached clean tree failed: $(cat "$work/out")"

# A violation in a tracked file that .gitignore names is found, changed in the working tree
# or staged, with the cache and without.
echo "$violation" >>"$repo/scripts/a.sh"
echo scripts/a.sh >"$repo/.gitignore"
git_ check-ignore -q --no-index scripts/a.sh || fail "the ignore rule does not match"
for stage in modified staged; do
  [[ $stage == staged ]] && git_ add -f scripts/a.sh
  for with in cache none; do
    status=0
    if [[ $with == cache ]]; then scan "$cache" || status=$?; else scan || status=$?; fi
    [[ $status -ne 0 ]] || fail "$stage, $with: the ignored file's violation passed"
    grep -q 'shell-sed-in-place' "$work/out" || fail "$stage, $with: the rule is not named: $(cat "$work/out")"
  done
done
# A failed scan records nothing new: the staged blob with the violation is not listed.
if grep -q "$(git_ rev-parse :scripts/a.sh)" "$cache"/passed-*; then fail "a failed scan recorded its file"; fi

# A file the index is told not to look at is read from the disk: a violation in a file marked
# assume-unchanged or skip-worktree is found, with the cache and without.
git_ reset -q --hard
rm -f "$repo/.gitignore"
scan "$cache" || fail "the clean tree failed: $(cat "$work/out")"
for mark in assume-unchanged skip-worktree; do
  git_ update-index "--$mark" scripts/b.sh
  echo "$violation" >>"$repo/scripts/b.sh"
  git_ diff-files --quiet -- scripts/b.sh || fail "$mark: git still sees the change, so the case proves nothing"
  for with in cache none; do
    status=0
    if [[ $with == cache ]]; then scan "$cache" || status=$?; else scan || status=$?; fi
    if [[ $status -eq 0 ]] || ! grep -q 'shell-sed-in-place' "$work/out"; then
      fail "$mark, $with: the violation passed: $(cat "$work/out")"
    fi
  done
  git_ update-index "--no-$mark" scripts/b.sh
  git_ checkout -q -- scripts/b.sh
done

# An exported AST_GREP_CACHE turns nothing on: without --cache no list is written.
rm -rf "$cache"
AST_GREP_CACHE="$cache" AST_GREP_VERSION="$want" "$here/ast-grep.sh" "$repo" >"$work/out" 2>&1 || fail "a clean tree failed: $(cat "$work/out")"
[[ ! -e "$cache" ]] || fail "AST_GREP_CACHE in the environment turned the cache on"

# A file committed clean and cached is found again once a rule that matches it is added: the
# rules are in the key.
git_ reset -q --hard
rm -f "$repo/.gitignore"
printf '#!/usr/bin/env bash\nreadlink -f x\n' >"$repo/scripts/b.sh"
git_ add scripts/b.sh
git_ commit -q -m readlink
scan "$cache" || fail "the tree with readlink failed before its rule: $(cat "$work/out")"
cp "$root/lint/ast-grep/shell-readlink-f.yml" "$repo/lint/ast-grep/"
status=0
scan "$cache" || status=$?
if [[ $status -eq 0 ]] || ! grep -q 'shell-readlink-f' "$work/out"; then
  fail "a new rule did not rescan a cached file: $(cat "$work/out")"
fi
[[ "$(find "$cache" -name 'passed-*' | wc -l)" -eq 1 ]] || fail "the lists of old keys were not dropped"

# Hook-safety rules apply to tools/scripts/git-hooks/**/*.sh and ignore *_test.sh.
git_ reset -q --hard
rm -f "$repo/lint/ast-grep/shell-readlink-f.yml"
git_ rm -q -f scripts/b.sh
cp "$root/lint/ast-grep/shell-hook-safety.yml" "$repo/lint/ast-grep/"
mkdir -p "$repo/tools/scripts/git-hooks"
cat >"$repo/tools/scripts/git-hooks/pre-commit_test.sh" <<'EOF'
#!/usr/bin/env bash
. "$remote_state_file"
bash "$root/tools/scripts/remote-dev.sh" sync
printf '%s\n' a | xargs -n1 dirname
EOF
cat >"$repo/tools/scripts/git-hooks/pre-commit.sh" <<'EOF'
#!/usr/bin/env bash
bash "$primary_cli/scripts/remote-dev.sh" sync
EOF
git_ add tools/scripts/git-hooks
scan || fail "clean hook and *_test.sh should pass shell-hook-safety: $(cat "$work/out")"

while IFS='|' read -r want_rule bad_line; do
  printf '#!/usr/bin/env bash\n%s\n' "$bad_line" >"$repo/tools/scripts/git-hooks/pre-commit.sh"
  status=0
  scan || status=$?
  if [[ $status -eq 0 ]] || ! grep -q "$want_rule" "$work/out"; then
    fail "$want_rule did not catch ($bad_line): $(cat "$work/out")"
  fi
done <<'EOF'
shell-hook-no-worktree-script|bash "$root/tools/scripts/remote-dev.sh" sync
shell-hook-no-dynamic-source|. "$remote_state_file"
shell-hook-no-dynamic-source|# shellcheck disable=SC1090
shell-hook-no-plain-xargs|printf "%s\n" a | xargs -n1 dirname
EOF

# shell-hook-no-dynamic-source also covers tools/scripts/remote-dev.sh and
# tools/scripts/lib/remote-auto.sh, shell-no-negated-if-exit-status covers
# tools/scripts/**/*.sh (ignoring *_test.sh), and shell-test-no-and-fail covers
# tools/scripts/**/*_test.sh.
printf '#!/usr/bin/env bash\necho clean\n' >"$repo/tools/scripts/git-hooks/pre-commit.sh"
cat >"$repo/tools/scripts/remote-dev.sh" <<'EOF'
#!/usr/bin/env bash
. "$STATE_FILE"
EOF
git_ add tools/scripts/remote-dev.sh
status=0
scan || status=$?
if [[ $status -eq 0 ]] || ! grep -q 'shell-hook-no-dynamic-source' "$work/out"; then
  fail "shell-hook-no-dynamic-source did not catch sourcing in tools/scripts/remote-dev.sh: $(cat "$work/out")"
fi
printf '#!/usr/bin/env bash\necho clean\n' >"$repo/tools/scripts/remote-dev.sh"
mkdir -p "$repo/tools/scripts/lib"
cat >"$repo/tools/scripts/lib/remote-auto.sh" <<'EOF'
#!/usr/bin/env bash
# shellcheck disable=SC1090
. "$ENV_FILE"
EOF
git_ add tools/scripts/lib/remote-auto.sh
status=0
scan || status=$?
if [[ $status -eq 0 ]] || ! grep -q 'shell-hook-no-dynamic-source' "$work/out"; then
  fail "shell-hook-no-dynamic-source did not catch sourcing in tools/scripts/lib/remote-auto.sh: $(cat "$work/out")"
fi
printf '#!/usr/bin/env bash\necho clean\n' >"$repo/tools/scripts/lib/remote-auto.sh"
cat >"$repo/tools/scripts/helper.sh" <<'EOF'
#!/usr/bin/env bash
if ! some_cmd; then
  rc=$?
  exit "$rc"
fi
EOF
cat >"$repo/tools/scripts/helper_test.sh" <<'EOF'
#!/usr/bin/env bash
if ! some_cmd; then
  rc=$?
fi
EOF
git_ add tools/scripts/helper.sh tools/scripts/helper_test.sh
status=0
scan || status=$?
if [[ $status -eq 0 ]] || ! grep -q 'shell-no-negated-if-exit-status' "$work/out"; then
  fail "shell-no-negated-if-exit-status did not catch negated if exit status: $(cat "$work/out")"
fi
cat >"$repo/tools/scripts/helper.sh" <<'EOF'
#!/usr/bin/env bash
rc=0
some_cmd || rc=$?
if [ "$rc" -ne 0 ]; then exit "$rc"; fi
EOF
scan || fail "clean helper.sh and helper_test.sh should pass shell-no-negated-if-exit-status: $(cat "$work/out")"

# shell-test-no-and-fail catches `<cmd> && fail ...` in tools/scripts/**/*_test.sh
# and allows `if <cmd>; then fail ...; fi` and `! <cmd> || fail ...`.
for bad_test_line in \
  'grep -q bad out && fail "unexpected match"' \
  'cat out | grep -q bad && fail "pipeline match"'; do
  printf '#!/usr/bin/env bash\n%s\n' "$bad_test_line" >"$repo/tools/scripts/helper_test.sh"
  status=0
  scan || status=$?
  if [[ $status -eq 0 ]] || ! grep -q 'shell-test-no-and-fail' "$work/out"; then
    fail "shell-test-no-and-fail did not catch ($bad_test_line): $(cat "$work/out")"
  fi
done
cat >"$repo/tools/scripts/helper_test.sh" <<'EOF'
#!/usr/bin/env bash
if grep -q bad out; then fail "unexpected match"; fi
! grep -q bad out || fail "unexpected match"
EOF
scan || fail "safe fail idioms in helper_test.sh should pass shell-test-no-and-fail: $(cat "$work/out")"

# no-unbounded-while-yield-in-tests catches bare `while ... { tokio::task::yield_now().await; }`
# while allowing bounded `for` loops and timeout-wrapped waits.
cp "$root/lint/ast-grep/rust-yield-loop.yml" "$repo/lint/ast-grep/"
mkdir -p "$repo/tests"
cat >"$repo/tests/yield_bad.rs" <<'EOF'
async fn spin(ready: &std::sync::atomic::AtomicBool) {
    while !ready.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::task::yield_now().await;
    }
}
EOF
git_ add tests/yield_bad.rs
status=0
scan || status=$?
if [[ $status -eq 0 ]] || ! grep -q 'no-unbounded-while-yield-in-tests' "$work/out"; then
  fail "no-unbounded-while-yield-in-tests did not catch unbounded while yield_now: $(cat "$work/out")"
fi
cat >"$repo/tests/yield_bad.rs" <<'EOF'
async fn bounded(ready: &std::sync::atomic::AtomicBool) {
    for _ in 0..10_000 {
        if ready.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        tokio::task::yield_now().await;
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while !ready.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await;
}
EOF
scan || fail "bounded loop and timeout-wrapped yield should pass no-unbounded-while-yield-in-tests: $(cat "$work/out")"

# no-undrained-bun-socket-end catches discarded socket.write() before socket.end() inside
# Bun.listen/Bun.connect while allowing return-value-checked writes and Node HTTP responses.
cp "$root/lint/ast-grep/no-undrained-bun-socket-end.yml" "$repo/lint/ast-grep/"
mkdir -p "$repo/providers/compute/podman/test"
cat >"$repo/providers/compute/podman/test/socket_bad.test.ts" <<'EOF'
Bun.listen({
  unix: "/tmp/podman.sock",
  socket: {
    data(socket, _chunk) {
      socket.write("HTTP/1.1 101 Switching Protocols\r\n\r\n");
      socket.end();
    },
  },
});
EOF
git_ add providers/compute/podman/test/socket_bad.test.ts
status=0
scan || status=$?
if [[ $status -eq 0 ]] || ! grep -q 'no-undrained-bun-socket-end' "$work/out"; then
  fail "no-undrained-bun-socket-end did not catch undrained socket.write before socket.end: $(cat "$work/out")"
fi
cat >"$repo/providers/compute/podman/test/socket_bad.test.ts" <<'EOF'
Bun.listen({
  unix: "/tmp/podman.sock",
  socket: {
    data(socket, _chunk) {
      const written = socket.write(payload);
      if (written < payload.length) {
        socket.data.pending = payload.subarray(written);
      } else {
        socket.end();
      }
    },
  },
});
function httpOk(res: { write(s: string): void; end(): void }) {
  res.write("ok");
  res.end();
}
EOF
scan || fail "checked socket.write and http res.write should pass no-undrained-bun-socket-end: $(cat "$work/out")"

# no-hlc-saturating-rollover catches .saturating_add(1) paired with logical = 0 in core/daemon
# while allowing checked_add(1) and separate non-rollover branches.
cp "$root/lint/ast-grep/no-hlc-saturating-rollover.yml" "$repo/lint/ast-grep/"
mkdir -p "$repo/daemon/federation/src"
cat >"$repo/daemon/federation/src/hlc.rs" <<'EOF'
fn tick(hlc: &mut Hlc, now_ms: u64) {
    if now_ms > hlc.wall_ms {
        hlc.wall_ms = now_ms;
        hlc.logical = 0;
    } else if let Some(next) = hlc.logical.checked_add(1) {
        hlc.logical = next;
    } else {
        hlc.wall_ms = hlc.wall_ms.saturating_add(1);
        hlc.logical = 0;
    }
}
EOF
git_ add daemon/federation/src/hlc.rs
status=0
scan || status=$?
if [[ $status -eq 0 ]] || ! grep -q 'no-hlc-saturating-rollover' "$work/out"; then
  fail "no-hlc-saturating-rollover did not catch saturating_add(1) with logical = 0: $(cat "$work/out")"
fi
cat >"$repo/daemon/federation/src/hlc.rs" <<'EOF'
fn tick(hlc: &mut Hlc, now_ms: u64) {
    if now_ms > hlc.wall_ms {
        hlc.wall_ms = now_ms;
        hlc.logical = 0;
    } else if let Some(next) = hlc.logical.checked_add(1) {
        hlc.logical = next;
    } else if let Some(next_wall) = hlc.wall_ms.checked_add(1) {
        hlc.wall_ms = next_wall;
        hlc.logical = 0;
    }
}
EOF
scan || fail "checked_add(1) rollover should pass no-hlc-saturating-rollover: $(cat "$work/out")"

# no-unisolated-var-shell-c-in-ts-tests catches Bun.spawn([$SH, "-c", ...], { env: { ...process.env } })
# in **/*.test.ts while allowing sanitized childEnv variables and join(..., "sh") helpers.
cp "$root/lint/ast-grep/no-unisolated-var-shell-c-in-ts-tests.yml" "$repo/lint/ast-grep/"
mkdir -p "$repo/sdk/ts/provider-sdk/test"
cat >"$repo/sdk/ts/provider-sdk/test/properties.test.ts" <<'EOF'
const proc = Bun.spawn([shellBin, "-c", script], {
  stdin: "ignore",
  stdout: "pipe",
  stderr: "pipe",
  env: { ...process.env, SW_INJECT_CANARY: "PWNED_FROM_ENV" },
});
EOF
git_ add sdk/ts/provider-sdk/test/properties.test.ts
status=0
scan || status=$?
if [[ $status -eq 0 ]] || ! grep -q 'no-unisolated-var-shell-c-in-ts-tests' "$work/out"; then
  fail "no-unisolated-var-shell-c-in-ts-tests did not catch Bun.spawn([shellBin, -c], { env: { ...process.env } }): $(cat "$work/out")"
fi
cat >"$repo/sdk/ts/provider-sdk/test/properties.test.ts" <<'EOF'
const childEnv: Record<string, string | undefined> = { ...process.env };
delete childEnv.BASH_ENV;
delete childEnv.SSH_CLIENT;
const proc = Bun.spawn([shellBin, "-c", script], {
  stdin: "ignore",
  stdout: "pipe",
  stderr: "pipe",
  env: childEnv,
});
const shProc = Bun.spawn([join(binDir, "sh"), "-c", script], {
  env: { ...process.env, PATH: binDir },
});
EOF
scan || fail "sanitized childEnv and join(..., sh) should pass no-unisolated-var-shell-c-in-ts-tests: $(cat "$work/out")"

# no-utf8-decode-in-run-output catches UTF-8 string decoding (.toString / TextDecoder.decode)
# passed into RunOutputWriter stdout/stderr under providers/compute/**/src/**/*.ts while allowing
# raw Uint8Array / Buffer writes.
cp "$root/lint/ast-grep/no-utf8-decode-in-run-output.yml" "$repo/lint/ast-grep/"
mkdir -p "$repo/providers/compute/sample/src"
for bad_out_line in \
  'await output.stdout(Buffer.from(ran.stdout_b64, "base64").toString("utf8"));' \
  'await output.stderr(buf.toString());' \
  'await output.stdout(new TextDecoder().decode(bytes));' \
  'await output.stderr(new TextDecoder("utf-8").decode(chunk));' \
  'const text = buf.toString("utf8"); await output.stdout(text);' \
  'if (ran.stdoutBytes.byteLength > 0) await output.stdout(ran.stdout);'; do
  printf 'export async function run(output: any, ran: any, buf: any, bytes: any, chunk: any) {\n  %s\n}\n' "$bad_out_line" >"$repo/providers/compute/sample/src/provider.ts"
  git_ add providers/compute/sample/src/provider.ts
  status=0
  scan || status=$?
  if [[ $status -eq 0 ]] || ! grep -q 'no-utf8-decode-in-run-output' "$work/out"; then
    fail "no-utf8-decode-in-run-output did not catch ($bad_out_line): $(cat "$work/out")"
  fi
done
cat >"$repo/providers/compute/sample/src/provider.ts" <<'EOF'
export async function run(output: any, ran: { stdout_b64?: string; stderrBytes: Uint8Array }) {
  if (ran.stdout_b64) await output.stdout(Buffer.from(ran.stdout_b64, "base64"));
  if (ran.stderrBytes.byteLength > 0) await output.stderr(ran.stderrBytes);
  await output.stderr("static warning\n");
}
EOF
scan || fail "raw Buffer/Uint8Array writes should pass no-utf8-decode-in-run-output: $(cat "$work/out")"

# no-unchecked-tmp-socket-mkdir catches raw /tmp/ mkdirSync calls and unchecked mkdirSync calls
# in providers/**/bridge/**/*.ts and providers/compute/**/src/**/*.ts while allowing lstatSync-verified
# directory helpers (as in lima/bridge/server.ts) and helper calls.
cp "$root/lint/ast-grep/no-unchecked-tmp-socket-mkdir.yml" "$repo/lint/ast-grep/"
mkdir -p "$repo/providers/compute/sample/bridge"
while IFS= read -r bad_mkdir_snippet; do
  printf '%s\n' "$bad_mkdir_snippet" >"$repo/providers/compute/sample/bridge/server.ts"
  git_ add providers/compute/sample/bridge/server.ts
  status=0
  scan || status=$?
  if [[ $status -eq 0 ]] || ! grep -q 'no-unchecked-tmp-socket-mkdir' "$work/out"; then
    fail "no-unchecked-tmp-socket-mkdir did not catch ($bad_mkdir_snippet): $(cat "$work/out")"
  fi
done <<'EOF'
mkdirSync("/tmp/sw-sample", { recursive: true, mode: 0o700 });
function init(uid: number) { mkdirSync(`/tmp/sw-sample-${uid}`, { recursive: true }); const st = lstatSync(`/tmp/sw-sample-${uid}`); if (st.uid !== uid || (st.mode & 0o077) !== 0) throw new Error("bad"); return st; }
function init(dir: string) { mkdirSync(dir, { recursive: true, mode: 0o700 }); }
function init(dir: string) { fs.mkdirSync(dir, { recursive: true }); }
function init(dir: string, otherPath: string) { mkdirSync(dir, { recursive: true, mode: 0o700 }); const st = lstatSync(otherPath); if (st.uid !== process.getuid() || (st.mode & 0o077) !== 0) throw new Error("bad"); }
function init(dir: string) { mkdirSync(dir, { recursive: true, mode: 0o700 }); const st = lstatSync(dir); if (st.isSymbolicLink() || !st.isDirectory()) throw new Error("bad"); }
function init(dir: string) { mkdirSync(dir, { recursive: true, mode: 0o700 }); const st = lstatSync(dir); if (st.uid !== process.getuid()) throw new Error("bad"); }
function init(dir: string) { mkdirSync(dir, { recursive: true, mode: 0o700 }); const st = lstatSync(dir); if ((st.mode & 0o077) !== 0) throw new Error("bad"); }
EOF
cat >"$repo/providers/compute/sample/bridge/server.ts" <<'EOF'
export function ensureSocketDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`insecure directory ${dir}`);
  }
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    throw new Error(`wrong uid ${st.uid}`);
  }
  if ((st.mode & 0o077) !== 0) {
    chmodSync(dir, 0o700);
  }
}
export function startBridge(dir: string): void {
  ensurePrivateSocketDir(dir);
}
EOF
scan || fail "lstatSync+uid+mode-verified ensureSocketDir and helper call should pass no-unchecked-tmp-socket-mkdir: $(cat "$work/out")"

# With --cache, failing rule tests under testConfigs must fail without writing passed-$key,
# and modifying a test file must invalidate the key and re-run rule tests.
mkdir -p "$repo/lint/ast-grep-tests"
printf 'ruleDirs:\n  - lint/ast-grep\ntestConfigs:\n  - testDir: lint/ast-grep-tests\n' >"$repo/sgconfig.yml"
cat >"$repo/lint/ast-grep-tests/shell-sed-in-place-test.yml" <<'EOF'
id: shell-sed-in-place
valid:
  - sed -i "s/a/b/" file
EOF
rm -rf "$cache"
status=0
scan "$cache" || status=$?
if [[ $status -eq 0 ]]; then fail "a failing rule test passed under --cache"; fi
if [[ -n "$(find "$cache" -name 'passed-*' 2>/dev/null)" ]]; then fail "a failing rule test wrote a cache entry"; fi
cat >"$repo/lint/ast-grep-tests/shell-sed-in-place-test.yml" <<'EOF'
id: shell-sed-in-place
invalid:
  - sed -i "s/a/b/" file
EOF
scan "$cache" || fail "a valid rule test failed under --cache: $(cat "$work/out")"
[[ "$(find "$cache" -name 'passed-*' | wc -l)" -eq 1 ]] || fail "valid rule test did not write cache entry"
cat >"$repo/lint/ast-grep-tests/shell-sed-in-place-test.yml" <<'EOF'
id: shell-sed-in-place
valid:
  - sed -i "s/a/b/" file
EOF
status=0
scan "$cache" || status=$?
if [[ $status -eq 0 ]]; then fail "breaking a cached rule test did not invalidate cache and re-run tests"; fi

echo "ast-grep_test: ok"
