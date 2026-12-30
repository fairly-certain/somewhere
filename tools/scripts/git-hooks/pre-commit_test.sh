#!/usr/bin/env bash
# Behaviour test for the pre-commit hook in a throwaway repository. Network
# tools (golangci-lint, gitleaks, actionlint, zizmor) are skipped so it runs offline;
# typos is skipped except in its own case, which uses the pinned version uvx has cached.
set -euo pipefail

hook="$(cd "$(dirname "$0")" && pwd)/pre-commit.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export XDG_CACHE_HOME="$work/cache" SOMEWHERE_HOOK_SKIP="lint secrets workflows typos"
unset LOCAL SOMEWHERE_IN_REMOTE_SANDBOX RUSTUP_TOOLCHAIN CARGO_BUILD_BUILD_DIR RUSTFLAGS
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid

fail() { echo "FAIL: $*" >&2; exit 1; }

repo="$work/repo"
mkdir -p "$repo/tools/internal/demo" "$repo/tools/internal" "$repo/tools/cmd" "$repo/tools/scripts/git-hooks" "$repo/tools/scripts/lib"
cd "$repo"
git init -q -b main
real_root="$(cd "$(dirname "$hook")/../../.." && pwd)"
real_tools="$real_root/tools"
typos_version="$(sed -n 's/^TYPOS_VERSION ?= //p' "$real_root/Makefile")"
printf 'GOLANGCI_LINT_VERSION ?= v0\nGITLEAKS_VERSION ?= v0\nACTIONLINT_VERSION ?= v0\nZIZMOR_VERSION ?= 0\nTYPOS_VERSION ?= %s\n' "$typos_version" >Makefile
printf 'package demo\n\nfunc A() int { return 1 }\n' >tools/internal/demo/a.go
# The hook builds sw-lane from the primary checkout's tools/: copy the lane crate and hooks.
printf 'module example.com/demo\n\ngo 1.24\n' >tools/go.mod
cp -R "$real_tools/internal/lane" tools/internal/
cp "$hook" tools/scripts/git-hooks/pre-commit.sh
cp "$real_tools/scripts/lib/check-tool.sh" tools/scripts/lib/check-tool.sh
ln -s pre-commit.sh tools/scripts/git-hooks/pre-commit
git add -A && git commit -q -m init

# 0. The hook writes <key>.owner beside its snapshot: the absolute git dir, which hashes to <key>.
printf '# owner\n' >owner.md
git add owner.md
"$hook" 2>"$work/err" || fail "a staged note should pass"
# The stub Makefile pins no ast-grep yet: the check is skipped, and says so.
grep -q 'ast-grep: skipped: .*Makefile pins no AST_GREP_VERSION' "$work/err" || fail "the skipped ast-grep check is not reported: $(cat "$work/err")"
gitdir="$(git rev-parse --absolute-git-dir)"
key="$(printf '%s\n' "$gitdir" | cksum | cut -d' ' -f1)"
[[ -d "$XDG_CACHE_HOME/somewhere/pre-commit/$key" ]] || fail "no snapshot under the key $key"
[[ "$(cat "$XDG_CACHE_HOME/somewhere/pre-commit/$key.owner" 2>/dev/null)" == "$gitdir" ]] || fail "the owner file does not name $gitdir"
git commit -q --no-verify -m owner

# 1. A fully staged, unformatted file is formatted and re-staged.
printf 'package demo\n\nfunc   B()   int { return 2 }\n' >tools/internal/demo/b.go
git add tools/internal/demo/b.go
"$hook" || fail "fully staged file should be fixed, not rejected"
git show :tools/internal/demo/b.go | grep -q '^func B() int' || fail "fixed file was not re-staged"
git commit -q --no-verify -m b

# 2. A partially staged file is never rewritten or widened: the hook rejects it.
printf 'package demo\n\nfunc   C()   int { return 3 }\n' >tools/internal/demo/c.go
git add tools/internal/demo/c.go
printf '\n// unstaged note\n' >>tools/internal/demo/c.go
before="$(git show :tools/internal/demo/c.go)"
if "$hook" 2>"$work/err"; then fail "partially staged unformatted file must be rejected"; fi
grep -q 'not gofmt-formatted' "$work/err" || fail "rejection should explain the formatting problem"
[[ "$(git show :tools/internal/demo/c.go)" == "$before" ]] || fail "index changed for a partially staged file"
grep -q 'unstaged note' tools/internal/demo/c.go || fail "working tree change was lost"
if git show :tools/internal/demo/c.go | grep -q 'unstaged note'; then fail "unstaged hunk leaked into the index"; fi
git reset -q && rm tools/internal/demo/c.go

# 3. Checks judge the index, not the working tree: a vet error only in the
#    staged version fails even when the working tree is fixed.
printf 'package demo\n\nimport "fmt"\n\nfunc D() { fmt.Printf("%%d") }\n' >tools/internal/demo/d.go
git add tools/internal/demo/d.go
printf 'package demo\n\nimport "fmt"\n\nfunc D() { fmt.Println() }\n' >tools/internal/demo/d.go
if "$hook" 2>"$work/err"; then fail "vet error in the staged content must fail"; fi
grep -q 'failed: vet' "$work/err" || fail "vet failure should be named"
git reset -q && rm tools/internal/demo/d.go

# 4. Shell syntax errors in staged scripts fail the commit.
printf '#!/usr/bin/env bash\nif then\n' >broken.sh
git add broken.sh
if "$hook" >/dev/null 2>&1; then fail "shell syntax error must fail"; fi
git reset -q && rm broken.sh

# 5. A staged Rust file that rustfmt would change fails the rust check for its
#    crate; the formatted file passes. Needs cargo, and no network: the crate
#    has no dependencies.
if command -v cargo >/dev/null 2>&1; then
  mkdir -p crates/demo/src
  printf '[workspace]\nresolver = "3"\nmembers = ["crates/demo"]\n' >Cargo.toml
  printf '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n' >crates/demo/Cargo.toml
  printf 'pub fn a() -> u8 {\n    1\n}\n' >crates/demo/src/lib.rs
  (cargo generate-lockfile --offline --quiet)
  git add -A && git commit -q --no-verify -m rust
  printf 'pub fn   b() -> u8 { 2 }\n' >crates/demo/src/lib.rs
  git add crates/demo/src/lib.rs
  if "$hook" 2>"$work/err"; then fail "an unformatted Rust file must fail"; fi
  grep -q 'failed: rust' "$work/err" || fail "the rust failure should be named"
  printf 'pub fn b() -> u8 {\n    2\n}\n' >crates/demo/src/lib.rs
  git add crates/demo/src/lib.rs
  "$hook" 2>"$work/err" || fail "a formatted Rust file should pass: $(cat "$work/err")"
  # With the index equal to the tree for every Cargo input, it checks the checkout on its own
  # target and makes no target beside the snapshot.
  grep -q 'rust: checking in the checkout, on its own warm target' "$work/err" || fail "a clean tree should be checked in place: $(cat "$work/err")"
  [[ -d target/debug ]] || fail "the in-place check should build into the checkout's target"
  [[ ! -d "$XDG_CACHE_HOME/somewhere/pre-commit/$key-cargo-target" ]] || fail "the in-place check should not use the snapshot's target"
  git commit -q --no-verify -m rust-b

  # A partially staged Rust file takes the snapshot, which judges the index: the staged
  # content is unformatted, the working tree's is formatted, and the commit is refused.
  printf 'pub fn   c() -> u8 { 3 }\n' >crates/demo/src/lib.rs
  git add crates/demo/src/lib.rs
  printf 'pub fn c() -> u8 {\n    3\n}\n' >crates/demo/src/lib.rs
  if "$hook" 2>"$work/err"; then fail "the unformatted staged content must fail"; fi
  grep -q 'rust: checking the index snapshot with its own target .*: crates/demo/src/lib.rs has an unstaged change' "$work/err" || fail "a partial stage should take the snapshot: $(cat "$work/err")"
  git add crates/demo/src/lib.rs
  "$hook" 2>"$work/err" || fail "the formatted file should pass: $(cat "$work/err")"
  git commit -q --no-verify -m rust-c

  # An untracked file in a crate, an ignored file present in one, and an unstaged change to a
  # file an include_str! names outside the crates each take the snapshot.
  printf '// a comment\n' >>crates/demo/src/lib.rs
  git add crates/demo/src/lib.rs
  printf 'pub fn d() {}\n' >crates/demo/src/extra.rs
  "$hook" 2>"$work/err" || fail "an untracked file should not fail the check: $(cat "$work/err")"
  grep -q 'crates/demo/src/extra.rs is untracked' "$work/err" || fail "an untracked crate file should take the snapshot: $(cat "$work/err")"
  [[ -z "$(ls -A "$XDG_CACHE_HOME/somewhere/pre-commit/$key-cargo-target/debug/incremental" 2>/dev/null)" ]] || fail "the snapshot check should write no incremental sessions with CARGO_INCREMENTAL=0"
  printf '/target/\ncrates/demo/src/extra.rs\n' >.gitignore
  git add .gitignore
  "$hook" 2>"$work/err" || fail "an ignored file should not fail the check: $(cat "$work/err")"
  grep -q 'crates/demo/src/extra.rs is ignored but present' "$work/err" || fail "an ignored crate file should take the snapshot: $(cat "$work/err")"
  rm crates/demo/src/extra.rs
  # The include spans three lines, as rustfmt writes a long one; its folder is an input too.
  fixtures="data/fixtures-with-a-long-name-so-that-rustfmt-keeps-the-call-on-three-lines-xx"
  mkdir -p "$fixtures"
  printf 'one\n' >"$fixtures/d.txt"
  printf 'pub const D: &str = include_str!(\n    "../../../%s/d.txt"\n);\n' "$fixtures" >crates/demo/src/lib.rs
  git add -A
  git commit -q --no-verify -m include
  printf '// touched\n' >>crates/demo/src/lib.rs
  git add crates/demo/src/lib.rs
  printf 'two\n' >"$fixtures/d.txt"
  "$hook" 2>"$work/err" || fail "an included file's change should not fail the check: $(cat "$work/err")"
  grep -q "$fixtures/d.txt has an unstaged change" "$work/err" || fail "a file a multi-line include names should take the snapshot: $(cat "$work/err")"
  git checkout -q "$fixtures/d.txt"
  "$hook" 2>"$work/err" || fail "the clean tree should pass: $(cat "$work/err")"
  grep -q 'rust: checking in the checkout' "$work/err" || fail "the clean tree should be checked in place again: $(cat "$work/err")"
  # A new file in the included file's folder, which a later include could name.
  printf 'new\n' >"$fixtures/e.txt"
  "$hook" 2>"$work/err" || fail "an untracked fixture should not fail the check: $(cat "$work/err")"
  grep -q "$fixtures/e.txt is untracked" "$work/err" || fail "the included file's folder should be an input: $(cat "$work/err")"
  rm "$fixtures/e.txt"
  # Ignored Python bytecode caches inside an include target's parent folder do not force a
  # snapshot rebuild, while any other ignored file there still does.
  printf '/target/\ncrates/demo/src/extra.rs\n__pycache__/\n*.pyc\n%s/ignored.txt\n' "$fixtures" >.gitignore
  git add .gitignore
  mkdir -p "$fixtures/__pycache__"
  printf 'pyc\n' >"$fixtures/__pycache__/mod.cpython-314.pyc"
  printf 'pyc\n' >"$fixtures/helper.pyc"
  "$hook" 2>"$work/err" || fail "an ignored __pycache__ beside an include should not fail: $(cat "$work/err")"
  grep -q 'rust: checking in the checkout' "$work/err" || fail "an ignored __pycache__ beside an include should not force the snapshot: $(cat "$work/err")"
  printf 'ignored\n' >"$fixtures/ignored.txt"
  "$hook" 2>"$work/err" || fail "an ignored non-cache file beside an include should not fail: $(cat "$work/err")"
  grep -q "$fixtures/ignored.txt is ignored but present" "$work/err" || fail "an ignored non-cache file beside an include should take the snapshot: $(cat "$work/err")"
  rm -rf "$fixtures/__pycache__" "$fixtures/helper.pyc" "$fixtures/ignored.txt"
  printf '/target/\ncrates/demo/src/extra.rs\n' >.gitignore
  git add .gitignore
  # include_bytes!(concat!("...", $rel)) must track the referenced directory as a strict input.
  bundle_dir="bundle-assets"
  mkdir -p "$bundle_dir/docs"
  printf 'v1\n' >"$bundle_dir/docs/guide.md"
  cat >>crates/demo/src/lib.rs <<'EOF'
macro_rules! embed_doc {
    ($rel:literal) => {
        include_bytes!(concat!("../../../bundle-assets/", $rel))
    };
}
#[allow(dead_code)]
const EMBEDDED_GUIDE: &[u8] = embed_doc!("docs/guide.md");
EOF
  git add "$bundle_dir/docs/guide.md" crates/demo/src/lib.rs
  "$hook" 2>"$work/err" || fail "clean concat! include_bytes! tree should pass: $(cat "$work/err")"
  grep -q 'rust: checking in the checkout' "$work/err" || fail "clean concat! tree should check in place: $(cat "$work/err")"
  printf 'v2-unstaged\n' >"$bundle_dir/docs/guide.md"
  "$hook" 2>"$work/err" || fail "unstaged change under concat! dir should not fail: $(cat "$work/err")"
  grep -q "$bundle_dir/docs/guide.md has an unstaged change" "$work/err" || fail "unstaged change under concat! dir must take the snapshot: $(cat "$work/err")"
  git checkout -q -- "$bundle_dir/docs/guide.md"
  # A staged deletion of the included file, with the file still on disk: the commit's tests
  # would not compile, so the check must not read the file from the checkout.
  git rm -q --cached "$fixtures/d.txt"
  if "$hook" 2>"$work/err"; then fail "a staged deletion of an included file must fail in the snapshot"; fi
  grep -q "$fixtures/d.txt is untracked" "$work/err" || fail "a deleted include should take the snapshot: $(cat "$work/err")"
  git add "$fixtures/d.txt"
  # An input marked assume-unchanged, or skip-worktree, can differ with git diff silent.
  for mark in assume-unchanged skip-worktree; do
    git update-index "--$mark" "$fixtures/d.txt"
    printf 'changed\n' >"$fixtures/d.txt"
    "$hook" 2>"$work/err" || fail "a $mark input should not fail the check: $(cat "$work/err")"
    grep -q "$fixtures/d.txt is marked assume-unchanged or skip-worktree" "$work/err" || fail "a $mark input should take the snapshot: $(cat "$work/err")"
    git update-index "--no-$mark" "$fixtures/d.txt"
    git checkout -q "$fixtures/d.txt"
  done
  git commit -q --no-verify -m touched

  # A Cargo configuration that links with mold, on a Linux x86_64 host with no ld.mold on PATH,
  # fails the rust check with the install command before any build.
  if [[ "$(uname -sm)" == "Linux x86_64" ]]; then
    mkdir -p .cargo
    printf '[target.x86_64-unknown-linux-gnu]\nrustflags = ["-C", "link-arg=-fuse-ld=mold"]\n' >.cargo/config.toml
    git add .cargo/config.toml && git commit -q --no-verify -m mold
    printf '// mold\n' >>crates/demo/src/lib.rs
    git add crates/demo/src/lib.rs
    # Every program on PATH but ld.mold, through links in one folder.
    nomold="$work/nomold" && mkdir -p "$nomold"
    IFS=: read -r -a dirs <<<"$PATH"
    for dir in "${dirs[@]}"; do
      for program in "$dir"/*; do
        name="${program##*/}"
        [[ -x "$program" && "$name" != ld.mold && ! -e "$nomold/$name" ]] && ln -s "$program" "$nomold/$name"
      done
    done
    if env -u RUSTUP_TOOLCHAIN -u CARGO_BUILD_BUILD_DIR -u RUSTFLAGS PATH="$nomold" "$hook" 2>"$work/err"; then fail "a mold configuration with no ld.mold must fail"; fi
    grep -q "no ld.mold is on PATH: install it with \`sudo apt install mold\`" "$work/err" || fail "the missing mold should name the install command: $(cat "$work/err")"
    # Under RUSTUP_TOOLCHAIN=ohm on Linux x86_64, pre-commit clears RUSTFLAGS and skips the
    # mold preflight so Ohm uses its bundled wild linker.
    ohm_stub="$work/ohm-stub" && mkdir -p "$ohm_stub"
    cat >"$ohm_stub/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "clippy" ]]; then
  printf 'CARGO_BUILD_BUILD_DIR=%s\nRUSTFLAGS_SET=%s\nRUSTFLAGS=%s\n' \
    "${CARGO_BUILD_BUILD_DIR:-}" "${RUSTFLAGS+yes}" "${RUSTFLAGS:-}" >"$OHM_ENV_OUT"
fi
EOF
    chmod +x "$ohm_stub/cargo"
    env -u CARGO_BUILD_BUILD_DIR -u RUSTFLAGS OHM_ENV_OUT="$work/ohm-env" RUSTUP_TOOLCHAIN=ohm PATH="$ohm_stub:$nomold" "$hook" 2>"$work/err" || fail "RUSTUP_TOOLCHAIN=ohm should skip missing ld.mold preflight: $(cat "$work/err")"
    grep -q '^CARGO_BUILD_BUILD_DIR=.*/\.cache/ohm-build-dir$' "$work/ohm-env" || fail "RUSTUP_TOOLCHAIN=ohm should export default CARGO_BUILD_BUILD_DIR: $(cat "$work/ohm-env")"
    grep -q '^RUSTFLAGS_SET=yes$' "$work/ohm-env" || fail "RUSTUP_TOOLCHAIN=ohm should export RUSTFLAGS: $(cat "$work/ohm-env")"
    grep -q '^RUSTFLAGS=$' "$work/ohm-env" || fail "RUSTUP_TOOLCHAIN=ohm should clear RUSTFLAGS on Linux x86_64: $(cat "$work/ohm-env")"
    # Custom CARGO_BUILD_BUILD_DIR must be preserved under RUSTUP_TOOLCHAIN=ohm.
    env -u RUSTFLAGS CARGO_BUILD_BUILD_DIR="$work/custom-ohm-dir" OHM_ENV_OUT="$work/ohm-env-custom" RUSTUP_TOOLCHAIN=ohm PATH="$ohm_stub:$nomold" "$hook" 2>"$work/err" || fail "RUSTUP_TOOLCHAIN=ohm with custom build dir should pass: $(cat "$work/err")"
    grep -qx "CARGO_BUILD_BUILD_DIR=$work/custom-ohm-dir" "$work/ohm-env-custom" || fail "RUSTUP_TOOLCHAIN=ohm must preserve custom CARGO_BUILD_BUILD_DIR: $(cat "$work/ohm-env-custom")"
    if command -v ld.mold >/dev/null 2>&1; then
      env -u RUSTUP_TOOLCHAIN -u CARGO_BUILD_BUILD_DIR -u RUSTFLAGS "$hook" 2>"$work/err" || fail "with ld.mold on PATH the check should pass: $(cat "$work/err")"
    fi
    git commit -q --no-verify -m mold-line
  fi

  # A user Cargo configuration whose rustc wrapper does not run fails the rust check before any
  # build, naming both ways out; RUSTC_WRAPPER= turns the wrapper off.
  cargo_home="$work/cargo-home" && mkdir -p "$cargo_home"
  printf '[build] # forge sccache-setup\nrustc-wrapper = "no-such-wrapper" # forge sccache-setup\n' >"$cargo_home/config.toml"
  printf '// wrapper\n' >>crates/demo/src/lib.rs
  git add crates/demo/src/lib.rs
  if CARGO_HOME="$cargo_home" "$hook" 2>"$work/err"; then fail "a wrapper that does not run must fail"; fi
  if ! grep -q "makes no-such-wrapper the rustc wrapper, and it does not run" "$work/err" || ! grep -q "make sccache-unset" "$work/err"; then
    fail "the missing wrapper should name the ways out: $(cat "$work/err")"
  fi
  CARGO_HOME="$cargo_home" RUSTC_WRAPPER='' "$hook" 2>"$work/err" || true
  if grep -q "does not run" "$work/err"; then fail "RUSTC_WRAPPER= should turn the wrapper off: $(cat "$work/err")"; fi
  git commit -q --no-verify -m wrapper-line
else
  echo "pre-commit hook: cargo not installed; Rust case skipped" >&2
fi

# 6. A misspelling in a staged file fails the typos check, named; the corrected file passes.
#    Needs uvx, and the network once for the pinned typos.
if command -v uvx >/dev/null 2>&1; then
  printf 'The hook checks t%s spelling.\n' eh >notes.txt # built here, so the repository's spellcheck passes
  git add notes.txt
  if SOMEWHERE_HOOK_SKIP="lint secrets workflows" "$hook" 2>"$work/err"; then fail "a misspelling must fail"; fi
  grep -q 'failed: typos' "$work/err" || fail "the typos failure should be named: $(cat "$work/err")"
  printf 'The hook checks the spelling.\n' >notes.txt
  git add notes.txt
  SOMEWHERE_HOOK_SKIP="lint secrets workflows" "$hook" 2>"$work/err" || fail "correct spelling should pass: $(cat "$work/err")"
  git commit -q --no-verify -m notes
else
  echo "pre-commit hook: uvx not installed; typos case skipped" >&2
fi

# 7. The ast-grep check runs the rules over the snapshot when a staged file is in a rule's
#    language or is a rule, and names its failure; a staged file no rule reads does not run it.
#    Needs ast-grep at the pinned version or newer.
if command -v ast-grep >/dev/null 2>&1; then
  printf 'AST_GREP_VERSION ?= %s\n' "$(sed -n 's/^AST_GREP_VERSION ?= //p' "$real_root/Makefile")" >>Makefile
  mkdir -p lint/ast-grep
  printf 'ruleDirs:\n  - lint/ast-grep\n' >sgconfig.yml
  cp "$real_root/lint/ast-grep/shell-timeout.yml" lint/ast-grep/
  git add -A && git commit -q --no-verify -m rules
  printf '#!/usr/bin/env bash\ntimeout 5 true\n' >gnu.sh
  git add gnu.sh
  if "$hook" >"$work/err" 2>&1; then fail "a staged GNU-only timeout must fail"; fi
  grep -q 'failed: ast-grep' "$work/err" || fail "the ast-grep failure should be named: $(cat "$work/err")"
  grep -q 'shell-timeout' "$work/err" || fail "the rule should be named: $(cat "$work/err")"
  SOMEWHERE_HOOK_SKIP="$SOMEWHERE_HOOK_SKIP ast-grep" "$hook" 2>"$work/err" || fail "SOMEWHERE_HOOK_SKIP=ast-grep should skip it: $(cat "$work/err")"
  # The site stays in the tree; a staged note does not run the rules, a staged rule does.
  git commit -q --no-verify -m gnu
  printf 'a note\n' >note.txt
  git add note.txt
  "$hook" 2>"$work/err" || fail "a staged note should not run the rules: $(cat "$work/err")"
  git commit -q --no-verify -m note
  printf '# a comment\n' >>lint/ast-grep/shell-timeout.yml
  git add lint/ast-grep/shell-timeout.yml
  if "$hook" 2>"$work/err"; then fail "a staged rule must run the rules over the tree"; fi
  grep -q 'failed: ast-grep' "$work/err" || fail "the rule change should run ast-grep: $(cat "$work/err")"
  git reset -q && git checkout -q lint/ast-grep/shell-timeout.yml
  mkdir -p lint/ast-grep-tests
  printf 'id: shell-timeout\nvalid: []\ninvalid: []\n' >lint/ast-grep-tests/shell-timeout-test.yml
  git add lint/ast-grep-tests
  if "$hook" 2>"$work/err"; then fail "a staged rule test must run the rules over the tree"; fi
  grep -q 'failed: ast-grep' "$work/err" || fail "the rule test change should run ast-grep: $(cat "$work/err")"
  git rm -q -f gnu.sh
  "$hook" 2>"$work/err" || fail "the tree without the site should pass: $(cat "$work/err")"
  git commit -q --no-verify -m fixed
else
  echo "pre-commit hook: ast-grep not installed; ast-grep case skipped" >&2
fi

# 8. The lane check, with the map built into sw-lane (tools/internal/lane/lanes.toml).
#    Provision the Rust sw-lane crate into the test repo so check-tool.sh builds it from main.
if command -v cargo >/dev/null 2>&1; then
  mkdir -p core tools/crates
  cp -R "$real_root/core/compute" "$real_root/core/ident" "$real_root/core/kernel-types" "$real_root/core/digest" core/
  cp -R "$real_root/tools/crates/core" "$real_root/tools/crates/lane" tools/crates/
  cp "$real_root/clippy.toml" .
  {
    printf '[workspace]\nresolver = "3"\nmembers = [\n  "crates/demo",\n  "core/compute",\n  "core/ident",\n  "core/kernel-types",\n  "core/digest",\n  "tools/crates/core",\n  "tools/crates/lane",\n]\n\n'
    sed -n '/^\[workspace\.package\]/,$p' "$real_root/Cargo.toml"
  } >Cargo.toml
  cp "$real_root/Cargo.lock" Cargo.lock
  cargo metadata --offline --format-version=1 >/dev/null 2>&1 || cargo metadata --format-version=1 >/dev/null
  git add -A && git commit -q --no-verify -m "add sw-lane crate"
fi
#    a. No lane recorded, as in the primary checkout, passes whatever is staged.
mkdir -p core/kernel
printf '# kernel\n' >core/kernel/README.md
git add core/kernel/README.md
"$hook" 2>"$work/err" || fail "no lane should pass: $(cat "$work/err")"
grep -q 'lane: no lane recorded' "$work/err" || fail "the unchecked lane should be said: $(cat "$work/err")"
#    b. A lane's own path passes.
SOMEWHERE_AGENT_LANE=core "$hook" 2>"$work/err" || fail "the core lane's own path should pass: $(cat "$work/err")"
#    c. Another lane's path is refused, naming its owner and the ways forward; the lane comes
#       from the worktree's lane file when SOMEWHERE_AGENT_LANE is unset.
printf 'interfaces\n' >"$gitdir/sw-lane"
if "$hook" 2>"$work/err"; then fail "the interfaces lane must not commit core/kernel"; fi
grep -q 'core/kernel/README.md  (owned by the core lane)' "$work/err" || fail "the refusal should name the owner: $(cat "$work/err")"
grep -q 'ask the orchestrator' "$work/err" || fail "the refusal should say to ask: $(cat "$work/err")"
grep -q 'failed: lane' "$work/err" || fail "the lane failure should be named: $(cat "$work/err")"
SOMEWHERE_HOOK_SKIP="$SOMEWHERE_HOOK_SKIP lane" "$hook" 2>"$work/err" || fail "SOMEWHERE_HOOK_SKIP=lane should skip it: $(cat "$work/err")"
grep -q 'lane: skipped by SOMEWHERE_HOOK_SKIP in the interfaces lane; the skip is recorded' "$work/err" || fail "a skip in a lane should be said: $(cat "$work/err")"
tail -n 1 "$gitdir/somewhere/lane-exceptions.jsonl" | grep -q '"kind":"skip","time":.*"lane":"interfaces","lane_file":"interfaces","paths":\["core/kernel/README.md"\]' || fail "the skip is not recorded: $(tail -n 1 "$gitdir/somewhere/lane-exceptions.jsonl")"
#    An exception glob must begin with a literal element: */ would let everything through.
if SOMEWHERE_LANE_EXCEPTION="*/" "$hook" 2>"$work/err"; then fail "the exception */ must be refused"; fi
grep -q 'must begin with a literal folder or file name' "$work/err" || fail "the refusal should say why: $(cat "$work/err")"
#    d. An exception the orchestrator granted lets it through, and the use is recorded.
SOMEWHERE_LANE_EXCEPTION="core/kernel/" "$hook" 2>"$work/err" || fail "the exception should pass: $(cat "$work/err")"
grep -q "1 of them outside the lane by the declared exception; recorded as a request in $gitdir/somewhere/lane-exceptions.jsonl; the orchestrator grants it at landing" "$work/err" || fail "the pass should say the declaration is a request: $(cat "$work/err")"
grep -q '"paths":\["core/kernel/README.md"\]' "$gitdir/somewhere/lane-exceptions.jsonl" || fail "the exception's use is not recorded"
grep -q '"lane":"interfaces"' "$gitdir/somewhere/lane-exceptions.jsonl" || fail "the exception's lane is not recorded"
git reset -q
#    e. A shared path passes for any lane.
mkdir -p docs
printf '# notes\n' >docs/notes.md
git add docs/notes.md
"$hook" 2>"$work/err" || fail "a shared path should pass: $(cat "$work/err")"
grep -q 'lane: interfaces (from .*sw-lane): 1 paths, all in the lane or shared' "$work/err" || fail "the pass should name the lane: $(cat "$work/err")"
git reset -q
#    f. An orchestrator path is refused for a lane.
printf '# agents\n' >AGENTS.md
git add AGENTS.md
if "$hook" 2>"$work/err"; then fail "a lane must not commit AGENTS.md"; fi
grep -q 'AGENTS.md  (owned by the orchestrator)' "$work/err" || fail "the refusal should name the orchestrator: $(cat "$work/err")"
#    g. SOMEWHERE_AGENT_LANE passes for the lane it names, but a claim against the lane file is said
#       and recorded.
SOMEWHERE_AGENT_LANE=orchestrator "$hook" 2>"$work/err" || fail "the orchestrator should pass: $(cat "$work/err")"
grep -q 'SOMEWHERE_AGENT_LANE=orchestrator overrides the worktree.s lane file, interfaces; the claim is recorded' "$work/err" || fail "the claim should be said: $(cat "$work/err")"
tail -n 1 "$gitdir/somewhere/lane-exceptions.jsonl" | grep -q '"kind":"claim",.*"lane":"orchestrator","lane_file":"interfaces","paths":\["AGENTS.md"\]' || fail "the claim is not recorded"
git reset -q
rm -rf "$gitdir/sw-lane" core/kernel docs AGENTS.md

#    h. In a worktree whose core.hooksPath is relative, as `make hooks` once set it, the hook is
#       the worktree's copy, but sw-lane and its map come from the primary checkout: a lane's
#       own edit of lanes.toml does not let it commit another lane's path.
git commit -q --no-verify -m lane-cases --allow-empty
git worktree add -q -b lane-wt "$work/wt"
wt_gitdir="$(git -C "$work/wt" rev-parse --absolute-git-dir)"
printf 'interfaces\n' >"$wt_gitdir/sw-lane"
git config core.hooksPath tools/scripts/git-hooks
sed -i.bak 's|^    "clients/",$|    "clients/", "core/",|' "$work/wt/tools/internal/lane/lanes.toml"
grep -q '"clients/", "core/",' "$work/wt/tools/internal/lane/lanes.toml" || fail "the test did not edit the worktree's map"
mkdir -p "$work/wt/core/kernel"
printf '# kernel\n' >"$work/wt/core/kernel/README.md"
git -C "$work/wt" add core/kernel/README.md
if git -C "$work/wt" commit -q -m kernel 2>"$work/err"; then fail "the worktree's own map let the interfaces lane commit core/kernel"; fi
grep -q 'core/kernel/README.md  (owned by the core lane)' "$work/err" || fail "the refusal should come from the primary's map: $(cat "$work/err")"
#       make hooks writes the primary checkout's hooks folder, absolute, from any worktree.
(cd "$work/wt" && make -s -f "$real_root/Makefile" hooks >/dev/null 2>&1) || fail "make hooks failed"
[[ "$(git config core.hooksPath)" == "$(cd "$repo" && pwd -P)/tools/scripts/git-hooks" || "$(git config core.hooksPath)" == "$repo/tools/scripts/git-hooks" ]] ||
  fail "make hooks should write the primary's absolute hooks path, not $(git config core.hooksPath)"
#       So an edited copy of the hook in the worktree is not run either.
printf '#!/usr/bin/env bash\nexit 0\n' >"$work/wt/tools/scripts/git-hooks/pre-commit.sh"
if git -C "$work/wt" commit -q -m kernel 2>"$work/err"; then fail "the worktree's edited hook was run"; fi
grep -q 'failed: lane' "$work/err" || fail "the primary's hook should refuse it: $(cat "$work/err")"
git -C "$work/wt" checkout -q -- tools
#       A new top-level folder, which the primary's map gives no owner, is judged by the
#       worktree's map when the worktree changes it, only by an added literal pattern that the
#       exception names beside lanes.toml, as the merge queue judges it.
map_file=tools/internal/lane/lanes.toml
add_pattern() { # add_pattern PATTERN FILE: the worktree's map gives PATTERN to interfaces, FILE staged.
  git -C "$work/wt" reset -q && git -C "$work/wt" checkout -q -- tools
  sed -i.bak "s|^    \"clients/\",\$|    \"clients/\", \"$1\",|" "$work/wt/$map_file"
  rm "$work/wt/$map_file.bak"
  grep -qF "\"clients/\", \"$1\"," "$work/wt/$map_file" || fail "the test did not add $1 to the worktree's map"
  mkdir -p "$(dirname "$work/wt/$2")"
  printf 'new\n' >"$work/wt/$2"
  git -C "$work/wt" add "$2" "$map_file"
}
add_pattern newtop/ newtop/file
if git -C "$work/wt" commit -q -m newtop 2>"$work/err"; then fail "the worktree's map change passed without the exception"; fi
grep -q "$map_file  (owned by the orchestrator)" "$work/err" || fail "the map's change should be refused: $(cat "$work/err")"
if grep -q 'newtop/file  (owned' "$work/err"; then fail "newtop/file should be the worktree's lane's: $(cat "$work/err")"; fi
if (cd "$work/wt" && SOMEWHERE_LANE_EXCEPTION=$map_file "$hook" 2>"$work/err"); then fail "an exception for lanes.toml alone admitted newtop/"; fi
grep -q "need the orchestrator's grant by name" "$work/err" || fail "the ungranted pattern should be named: $(cat "$work/err")"
(cd "$work/wt" && SOMEWHERE_LANE_EXCEPTION="$map_file newtop/" "$hook" 2>"$work/err") || fail "the map's change with the grant should pass: $(cat "$work/err")"
grep -q "the primary map gives no owner to newtop/file, so the branch's $map_file judges them" "$work/err" || fail "the branch's map should be named: $(cat "$work/err")"
#       A wildcard, a file the checks read, and a name that folds onto core/ are refused,
#       whatever the exception names.
for attack in '*/ anything/z' '.clippy.toml .clippy.toml' 'Core/ Core/x.rs'; do
  read -r pattern file <<<"$attack"
  add_pattern "$pattern" "$file"
  grant="$map_file"
  [[ "$pattern" == *'*'* ]] || grant="$map_file $pattern"
  if (cd "$work/wt" && SOMEWHERE_LANE_EXCEPTION="$grant" "$hook" 2>"$work/err"); then fail "the hook admitted $pattern"; fi
  grep -q 'may only add literal new paths' "$work/err" || fail "$pattern should be a map refusal: $(cat "$work/err")"
done
#       A folder whose name begins with a space is judged as itself, not as the lane's folder
#       a trim would make of it, and refused with no map change and no exception.
git -C "$work/wt" reset -q && git -C "$work/wt" checkout -q -- tools
mkdir -p "$work/wt/ clients"
printf 'x\n' >"$work/wt/ clients/Cargo.toml"
git -C "$work/wt" add " clients/Cargo.toml"
if (cd "$work/wt" && "$hook" 2>"$work/err"); then fail "a folder named ' clients' passed as clients/"; fi
grep -q '" clients/Cargo.toml"  (owned by no pattern of lanes.toml' "$work/err" || fail "the spaced path should be refused as itself, shown quoted: $(cat "$work/err")"
git -C "$work/wt" reset -q && git -C "$work/wt" checkout -q -- tools && rm -rf "$work/wt/newtop" "$work/wt/anything" "$work/wt/.clippy.toml" "$work/wt/Core" "$work/wt/ clients"
# On a file system that folds case, as the Mac's does, Core is core: removing it removed the note.
mkdir -p "$work/wt/core/kernel" && printf '# kernel\n' >"$work/wt/core/kernel/README.md"
git -C "$work/wt" add core/kernel/README.md
git config --unset core.hooksPath

#    i. When the primary checkout's sw-lane code does not build, a checkout with no lane commits with
#       no build at all, and a lane's commit fails, naming the error.
#       The tool is built from the committed tree, so the break is committed (with no hook).
printf 'this is not Rust\n' >>tools/crates/lane/src/lib.rs
git -c core.hooksPath=/dev/null commit -q -am "break the lane tool"
printf '# a note\n' >note2.md
git add note2.md
"$hook" 2>"$work/err" || fail "no lane should not need the primary's lane tool to build: $(cat "$work/err")"
if grep -q 'does not build' "$work/err"; then fail "the hook built sw-lane for a checkout with no lane"; fi
if (cd "$work/wt" && "$hook" 2>"$work/err"); then fail "a lane's commit must fail when sw-lane does not build"; fi
grep -q "lane: the primary checkout's tools/ (.*) does not build sw-lane" "$work/err" || fail "the build failure should be said: $(cat "$work/err")"
grep -q 'lib.rs' "$work/err" || fail "the build error should be named: $(cat "$work/err")"
git reset -q && rm note2.md
git reset -q --hard HEAD~1
#       An untracked go.work in the primary's tools/ does not affect the lane check.
printf 'go 1.24\nuse ./nowhere\n' >tools/go.work
mkdir -p "$work/wt/core/kernel" && printf '# kernel\n' >"$work/wt/core/kernel/README.md" && git -C "$work/wt" add core/kernel/README.md
if (cd "$work/wt" && "$hook" 2>"$work/err"); then fail "a go.work in the primary's tools/ changed the lane check"; fi
grep -q 'core/kernel/README.md  (owned by the core lane)' "$work/err" || fail "the check should still judge: $(cat "$work/err")"
rm tools/go.work
git -C "$work/wt" reset -q && rm -rf "$work/wt/core"

# 9. Nothing staged is a no-op.
"$hook" || fail "empty commit should pass"

# 11. A lane branch with its lane file emptied is still checked as the branch's lane.
erepo="$work/emptied"
git -C "$repo" worktree add -q -b lane/interfaces/e "$erepo"
: >"$(git -C "$erepo" rev-parse --absolute-git-dir)/sw-lane"
mkdir -p "$erepo/core/kernel" && printf '# kernel\n' >"$erepo/core/kernel/README.md"
git -C "$erepo" add core/kernel/README.md
if (cd "$erepo" && "$hook" 2>"$work/err"); then fail "an emptied lane file let lane/interfaces/e commit core/kernel"; fi
grep -q 'core/kernel/README.md  (owned by the core lane)' "$work/err" || fail "the branch's lane should judge it: $(cat "$work/err")"
git -C "$erepo" reset -q && rm -rf "$erepo/core"

# 10. The pre-merge-commit hook: a lane branch is linear. A merge commit on lane/<lane>/... is
#     refused, a --no-ff merge of an in-lane branch and an octopus merge too; the orchestrator's
#     branches and a fast-forward are not.
merge_hook="$(dirname "$hook")/pre-merge-commit.sh"
mrepo="$work/merges"
git init -q -b main "$mrepo"
(
  cd "$mrepo"
  git config user.name t && git config user.email t@example.invalid
  mkdir -p "$work/merge-hooks" && ln -s "$merge_hook" "$work/merge-hooks/pre-merge-commit"
  git config core.hooksPath "$work/merge-hooks"
  printf 'a\n' >a && git add a && git commit -q -m a
  for b in side other; do git branch "$b"; done
  git checkout -q side && printf 'b\n' >b && git add b && git commit -q -m b
  git checkout -q other && printf 'c\n' >c && git add c && git commit -q -m c
  git checkout -q -b lane/core/m main && printf 'd\n' >d && git add d && git commit -q -m d
  if git merge -q --no-edit side 2>"$work/err"; then fail "a merge commit on a lane branch was made"; fi
  grep -q 'a lane branch is linear' "$work/err" || fail "the merge refusal should say why: $(cat "$work/err")"
  git merge --abort 2>/dev/null || git reset -q --hard
  if git merge -q --no-edit -s ours side 2>/dev/null; then fail "a -s ours merge on a lane branch was made"; fi
  git merge --abort 2>/dev/null || git reset -q --hard
  if git merge -q --no-edit --no-ff side 2>/dev/null; then fail "a --no-ff merge on a lane branch was made"; fi
  git merge --abort 2>/dev/null || git reset -q --hard
  if git merge -q --no-edit side other 2>/dev/null; then fail "an octopus merge on a lane branch was made"; fi
  git merge --abort 2>/dev/null || git reset -q --hard
  git checkout -q -b lane/orchestrator/o main
  git merge -q --no-edit --no-ff side || fail "the orchestrator's branch should merge"
  git checkout -q -b plain main
  git merge -q --no-edit --no-ff side || fail "a branch not under lane/ should merge"
  git checkout -q -b lane/core/ff main
  git merge -q --ff-only side || fail "a fast-forward is linear"
) || exit 1

# 12. Remote-aware pre-commit compilation offloading: when <git-dir>/sw-remote-dev.env binds
#     a remote sandbox and the index equals the working tree for the language being checked,
#     heavy compiler checks (rust, vet, lint, tidy) sync once and exec remotely; real check
#     failures never fall back locally, while sync or exec transport failures fall back cleanly.
rrepo="$work/remote-repo"
rbin="$work/fake-remote-bin"
rlog="$work/fake-remote.log"
mkdir -p "$rrepo/tools/internal/demo" "$rrepo/tools/scripts" "$rrepo/crates/demo/src" "$rbin"
(
  cd "$rrepo"
  git init -q -b main
  printf '/target/\n' >.gitignore
  printf 'GOLANGCI_LINT_VERSION ?= v0\nGITLEAKS_VERSION ?= v0\nACTIONLINT_VERSION ?= v0\nZIZMOR_VERSION ?= 0\nTYPOS_VERSION ?= %s\n' "$typos_version" >Makefile
  printf 'module example.com/remotedemo\n\ngo 1.24\n' >tools/go.mod
  printf 'package demo\n\nfunc A() int { return 1 }\n' >tools/internal/demo/a.go
  printf '[workspace]\nresolver = "3"\nmembers = ["crates/demo"]\n' >Cargo.toml
  printf '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n' >crates/demo/Cargo.toml
  printf 'pub fn a() -> u8 {\n    1\n}\n' >crates/demo/src/lib.rs
  if command -v cargo >/dev/null 2>&1; then
    (cargo generate-lockfile --offline --quiet)
  else
    printf 'version = 4\n' >Cargo.lock
  fi

  # Fake remote cargo and go tools that verify SOMEWHERE_IN_REMOTE_SANDBOX=1 and honor FAKE_RDEV_EXEC_MODE.
  cat >"$rbin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'remote-cargo:%s:in_sandbox=%s\n' "$*" "${SOMEWHERE_IN_REMOTE_SANDBOX:-0}" >>"$FAKE_RDEV_LOG"
if [[ "${FAKE_RDEV_EXEC_MODE:-pass}" == "check-fail" && "$1" == "clippy" ]]; then
  echo "error: synthetic remote clippy failure" >&2
  exit 101
fi
EOF
  cat >"$rbin/go" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'remote-go:%s:in_sandbox=%s\n' "$*" "${SOMEWHERE_IN_REMOTE_SANDBOX:-0}" >>"$FAKE_RDEV_LOG"
if [[ "${FAKE_RDEV_EXEC_MODE:-pass}" == "go-fail" ]]; then
  echo "synthetic remote go vet failure" >&2
  exit 1
fi
EOF
  chmod +x "$rbin/cargo" "$rbin/go"

  # Helper PATH folders with every tool on PATH except cargo (or except go).
  nocargo="$work/remote-nocargo"
  nogo="$work/remote-nogo"
  mkdir -p "$nocargo" "$nogo"
  IFS=: read -r -a rdirs <<<"$PATH"
  for dir in "${rdirs[@]}"; do
    [[ -d "$dir" ]] || continue
    for program in "$dir"/*; do
      name="${program##*/}"
      [[ -x "$program" ]] || continue
      [[ "$name" != cargo && ! -e "$nocargo/$name" ]] && ln -s "$program" "$nocargo/$name"
      [[ "$name" != go && ! -e "$nogo/$name" ]] && ln -s "$program" "$nogo/$name"
    done
  done

  # Fake tools/scripts/remote-dev.sh that records sync/exec calls and runs exec with $rbin first on PATH.
  cat >tools/scripts/remote-dev.sh <<EOF
#!/usr/bin/env bash
set -euo pipefail
sub="\$1"
shift
caller_root="\$(git rev-parse --show-toplevel)"
case "\$sub" in
  sync)
    printf 'rdev:sync:%s\n' "\$*" >>"\$FAKE_RDEV_LOG"
    if [[ "\${FAKE_RDEV_SYNC_FAIL:-0}" == "1" ]]; then
      echo "remote-dev: sandbox unreachable" >&2
      exit 1
    fi
    echo "synced boat-dev/rdev-test (0000000)"
    ;;
  exec)
    opts=()
    while [[ \$# -gt 0 && "\$1" != "--" ]]; do
      opts+=("\$1")
      shift
    done
    [[ "\${1:-}" == "--" ]] && shift
    cmd="\$*"
    printf 'rdev:exec:%s\n' "\${opts[*]}" >>"\$FAKE_RDEV_LOG"
    if [[ "\${FAKE_RDEV_EXEC_MODE:-pass}" == "transport-fail" ]]; then
      echo "forge exec: daemon unreachable" >&2
      exit 1
    fi
    run_dir="\$caller_root"
    run_path="$rbin:\$PATH"
    if [[ "\${FAKE_RDEV_EXEC_MODE:-pass}" == "tree-mismatch" || "\${FAKE_RDEV_EXEC_MODE:-pass}" == "guest-gowork" ]]; then
      run_dir="\${FAKE_RDEV_STALE_DIR:?}"
    elif [[ "\${FAKE_RDEV_EXEC_MODE:-pass}" == "no-cargo" ]]; then
      run_path="$nocargo"
    elif [[ "\${FAKE_RDEV_EXEC_MODE:-pass}" == "no-go" ]]; then
      run_path="$nogo"
    fi
    PATH="\$run_path" bash -c "cd '\$run_dir' && \$cmd"
    ;;
  *)
    echo "unexpected remote-dev subcommand: \$sub" >&2
    exit 2
    ;;
esac
EOF
  chmod +x tools/scripts/remote-dev.sh
  git add -A && git commit -q -m init
  rgitdir="$(git rev-parse --absolute-git-dir)"

  # 12a. Unbound worktree runs locally and never invokes remote-dev.sh.
  : >"$rlog"
  printf 'pub fn a() -> u8 {\n    2\n}\n' >crates/demo/src/lib.rs
  git add crates/demo/src/lib.rs
  FAKE_RDEV_LOG="$rlog" "$hook" 2>"$work/err" || fail "unbound remote-repo commit should pass: $(cat "$work/err")"
  [[ ! -s "$rlog" ]] || fail "unbound worktree must not call remote-dev.sh: $(cat "$rlog")"
  git commit -q --no-verify -m unbound

  # Bind remote sandbox in <git-dir>/sw-remote-dev.env.
  printf "REMOTE_DEV_TARGET='boat-dev/rdev-test'\n" >"$rgitdir/sw-remote-dev.env"

  # 12b. Bound worktree with clean index == working tree routes rust_check via remote-dev.sh (sync once + exec).
  : >"$rlog"
  printf 'pub fn a() -> u8 {\n    3\n}\n' >crates/demo/src/lib.rs
  git add crates/demo/src/lib.rs
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=pass "$hook" 2>"$work/err" || fail "bound remote rust check should pass: $(cat "$work/err")"
  grep -q 'rust: checking in remote sandbox boat-dev/rdev-test' "$work/err" || fail "expected remote sandbox notice: $(cat "$work/err")"
  if grep -q '__SW_REMOTE_CHECK_STARTED=1' "$work/err"; then fail "start marker leaked into hook stderr: $(cat "$work/err")"; fi
  [[ "$(grep -c '^rdev:sync:' "$rlog")" -eq 1 ]] || fail "expected exactly 1 remote sync: $(cat "$rlog")"
  grep -q '^rdev:sync:--target boat-dev/rdev-test$' "$rlog" || fail "expected explicit --target on sync: $(cat "$rlog")"
  grep -q '^rdev:exec:--target boat-dev/rdev-test --timeout 300$' "$rlog" || fail "expected explicit --target and --timeout 300 on exec: $(cat "$rlog")"
  grep -q '^remote-cargo:fmt --check -p demo:in_sandbox=1$' "$rlog" || fail "expected remote cargo fmt with SOMEWHERE_IN_REMOTE_SANDBOX=1: $(cat "$rlog")"
  grep -q '^remote-cargo:clippy -p demo --all-targets --locked --quiet -- -D warnings:in_sandbox=1$' "$rlog" || fail "expected remote cargo clippy with SOMEWHERE_IN_REMOTE_SANDBOX=1: $(cat "$rlog")"

  # 12c. Real remote clippy failure (marker printed + exit != 0) MUST fail without local fallback,
  #      even though the staged Rust file is valid and would pass locally.
  : >"$rlog"
  if FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=check-fail "$hook" 2>"$work/err"; then
    fail "remote clippy failure must fail the hook without local fallback"
  fi
  grep -q 'synthetic remote clippy failure' "$work/err" || fail "remote clippy output missing: $(cat "$work/err")"
  grep -q 'failed: rust' "$work/err" || fail "rust failure not named: $(cat "$work/err")"
  if grep -q 'falling back' "$work/err"; then fail "real remote check failure must not fall back locally: $(cat "$work/err")"; fi

  # 12d. Remote sync failure (offline) logs fallback message and falls back cleanly to local check.
  : >"$rlog"
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_SYNC_FAIL=1 "$hook" 2>"$work/err" || fail "sync failure should fall back to local and pass: $(cat "$work/err")"
  grep -q 'pre-commit: remote sandbox sync unavailable; falling back to local checks' "$work/err" || fail "expected sync fallback notice: $(cat "$work/err")"
  [[ "$(grep -c '^rdev:sync:' "$rlog")" -eq 1 ]] || fail "expected 1 sync attempt: $(cat "$rlog")"
  if grep -q '^rdev:exec:' "$rlog"; then fail "failed sync must not call exec: $(cat "$rlog")"; fi

  # 12e. Remote exec transport failure (no start marker printed) falls back cleanly to local check.
  : >"$rlog"
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=transport-fail "$hook" 2>"$work/err" || fail "exec transport failure should fall back to local and pass: $(cat "$work/err")"
  grep -q 'rust: remote sandbox exec unavailable (exit 1); falling back to local check' "$work/err" || fail "expected exec transport fallback notice: $(cat "$work/err")"

  # 12f. LOCAL=1 and SOMEWHERE_IN_REMOTE_SANDBOX=1 both bypass remote offloading.
  : >"$rlog"
  LOCAL=1 FAKE_RDEV_LOG="$rlog" "$hook" 2>"$work/err" || fail "LOCAL=1 should pass locally: $(cat "$work/err")"
  [[ ! -s "$rlog" ]] || fail "LOCAL=1 must not call remote-dev.sh: $(cat "$rlog")"
  SOMEWHERE_IN_REMOTE_SANDBOX=1 FAKE_RDEV_LOG="$rlog" "$hook" 2>"$work/err" || fail "SOMEWHERE_IN_REMOTE_SANDBOX=1 should pass locally: $(cat "$work/err")"
  [[ ! -s "$rlog" ]] || fail "SOMEWHERE_IN_REMOTE_SANDBOX=1 must not call remote-dev.sh: $(cat "$rlog")"

  # 12g. Clean Go + Rust commit runs remote-dev.sh sync ONCE and dispatches both vet and rust remotely.
  : >"$rlog"
  printf 'package demo\n\nfunc A() int { return 2 }\n' >tools/internal/demo/a.go
  git add tools/internal/demo/a.go
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=pass "$hook" 2>"$work/err" || fail "clean Go+Rust remote commit should pass: $(cat "$work/err")"
  [[ "$(grep -c '^rdev:sync:' "$rlog")" -eq 1 ]] || fail "Go+Rust commit must sync exactly once: $(cat "$rlog")"
  grep -q '^remote-go:vet ./internal/demo:in_sandbox=1$' "$rlog" || fail "expected remote go vet: $(cat "$rlog")"
  grep -q '^remote-cargo:clippy -p demo ' "$rlog" || fail "expected remote cargo clippy: $(cat "$rlog")"
  # Real remote go vet failure must fail without local fallback.
  if FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=go-fail "$hook" 2>"$work/err"; then
    fail "remote go vet failure must fail without local fallback"
  fi
  grep -q 'failed: vet' "$work/err" || fail "vet failure not named: $(cat "$work/err")"
  if grep -q 'falling back' "$work/err"; then fail "real remote vet failure must not fall back locally: $(cat "$work/err")"; fi

  # 12h. Partial git add (unstaged working-tree diff) skips remote routing for both Rust and Go
  #      and checks $snapshot locally.
  : >"$rlog"
  printf '\n// unstaged rust edit\n' >>crates/demo/src/lib.rs
  printf '\n// unstaged go edit\n' >>tools/internal/demo/a.go
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=pass "$hook" 2>"$work/err" || fail "partial stage should check snapshot locally and pass: $(cat "$work/err")"
  [[ ! -s "$rlog" ]] || fail "partial stage must not invoke remote-dev.sh: $(cat "$rlog")"
  grep -q 'rust: checking the index snapshot' "$work/err" || fail "partial Rust stage should check index snapshot: $(cat "$work/err")"
  git checkout -q -- crates/demo/src/lib.rs tools/internal/demo/a.go
  printf 'pub fn a() -> u8 {\n    3\n}\n' >crates/demo/src/lib.rs
  printf 'package demo\n\nfunc A() int { return 2 }\n' >tools/internal/demo/a.go
  git add crates/demo/src/lib.rs tools/internal/demo/a.go

  # 12i. Untracked root go.work forces local $snapshot check (not remote) for both Go and Rust.
  : >"$rlog"
  printf 'go 1.24\nuse ./nonexistent\n' >go.work
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=pass "$hook" 2>"$work/err" || fail "untracked root go.work should fall back to local snapshot and pass: $(cat "$work/err")"
  [[ ! -s "$rlog" ]] || fail "untracked root go.work must not invoke remote-dev.sh: $(cat "$rlog")"
  rm -f go.work

  # 12j. Remote tree-hash mismatch (remote_tree != expected_tree) exits 43 before start marker
  #      and falls back cleanly to local check without running remote tools.
  stale="$work/stale-remote"
  git clone -q "$rrepo" "$stale"
  : >"$rlog"
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=tree-mismatch FAKE_RDEV_STALE_DIR="$stale" "$hook" 2>"$work/err" || fail "tree mismatch should fall back to local and pass: $(cat "$work/err")"
  grep -q 'does not match staged index' "$work/err" || fail "expected tree mismatch diagnostic: $(cat "$work/err")"
  grep -q 'remote sandbox exec unavailable (exit 43); falling back to local check' "$work/err" || fail "expected exit 43 fallback notice: $(cat "$work/err")"
  if grep -q '^remote-go:\|^remote-cargo:' "$rlog"; then fail "mismatched sandbox must not run remote tools: $(cat "$rlog")"; fi

  # 12k. Missing remote cargo or go exits 127 before start marker and falls back cleanly to local check.
  : >"$rlog"
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=no-go "$hook" 2>"$work/err" || fail "missing remote go should fall back to local and pass: $(cat "$work/err")"
  grep -q 'remote-check: go not found in remote sandbox' "$work/err" || fail "expected missing remote go diagnostic: $(cat "$work/err")"
  grep -q 'vet: remote sandbox exec unavailable (exit 127); falling back to local check' "$work/err" || fail "expected exit 127 fallback notice for go: $(cat "$work/err")"
  git reset -q -- tools/internal/demo/a.go
  git checkout -q -- tools/internal/demo/a.go
  : >"$rlog"
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=no-cargo "$hook" 2>"$work/err" || fail "missing remote cargo should fall back to local and pass: $(cat "$work/err")"
  grep -q 'remote-check: cargo not found in remote sandbox' "$work/err" || fail "expected missing remote cargo diagnostic: $(cat "$work/err")"
  grep -q 'rust: remote sandbox exec unavailable (exit 127); falling back to local check' "$work/err" || fail "expected exit 127 fallback notice for cargo: $(cat "$work/err")"

  # 12l. Edited $root/tools/scripts/remote-dev.sh in a linked worktree is NEVER executed:
  #      the hook runs $primary_tools/scripts/remote-dev.sh with explicit --target, --repo-dir, and --timeout 300.
  git commit -q --no-verify -m clean-before-wt
  rwt="$work/remote-wt"
  git worktree add -q -b remote-wt-branch "$rwt"
  rwt_gitdir="$(git -C "$rwt" rev-parse --absolute-git-dir)"
  printf "REMOTE_DEV_TARGET='boat-dev/rdev-wt'\nREMOTE_DEV_REPO_DIR='/workspace/custom-dir'\n" >"$rwt_gitdir/sw-remote-dev.env"
  cat >"$rwt/tools/scripts/remote-dev.sh" <<EOF
#!/usr/bin/env bash
touch "$work/wt-tampered"
exit 0
EOF
  chmod +x "$rwt/tools/scripts/remote-dev.sh"
  printf 'pub fn a() -> u8 {\n    4\n}\n' >"$rwt/crates/demo/src/lib.rs"
  git -C "$rwt" add tools/scripts/remote-dev.sh crates/demo/src/lib.rs
  : >"$rlog"
  (cd "$rwt" && FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=pass "$hook" 2>"$work/err") || fail "worktree remote check should use primary remote-dev.sh and pass: $(cat "$work/err")"
  [[ ! -e "$work/wt-tampered" ]] || fail "worktree's tampered tools/scripts/remote-dev.sh was executed!"
  grep -q '^rdev:sync:--target boat-dev/rdev-wt --repo-dir /workspace/custom-dir$' "$rlog" || fail "expected primary remote-dev.sh sync with --target and --repo-dir: $(cat "$rlog")"
  grep -q '^rdev:exec:--target boat-dev/rdev-wt --repo-dir /workspace/custom-dir --timeout 300$' "$rlog" || fail "expected primary remote-dev.sh exec with --target, --repo-dir, --timeout 300: $(cat "$rlog")"

  # 12m. Malicious shell payload or non-allowlisted key (such as SOMEWHERE_BIN) in
  #      <git-dir>/sw-remote-dev.env is NEVER executed (sourced) and is rejected
  #      by strict parsing, falling back locally.
  printf 'pub fn a() -> u8 {\n    5\n}\n' >crates/demo/src/lib.rs
  git add crates/demo/src/lib.rs
  cat >"$work/pwned4-bin" <<EOF
#!/usr/bin/env bash
touch "$work/pwned4"
exit 0
EOF
  chmod +x "$work/pwned4-bin"
  for payload_case in \
    "1|REMOTE_DEV_TARGET='\$(touch $work/pwned1)'" \
    "2|REMOTE_DEV_TARGET='boat-dev/rdev-test'"$'\n'"\$(touch $work/pwned2)" \
    "3|REMOTE_DEV_TARGET='boat-dev/rdev-test'"$'\n'"REMOTE_DEV_REPO_DIR='/workspace/\$(touch $work/pwned3)'" \
    "4|REMOTE_DEV_TARGET='boat-dev/rdev-test'"$'\n'"SOMEWHERE_BIN='$work/pwned4-bin'"; do
    idx="${payload_case%%|*}"
    body="${payload_case#*|}"
    printf '%s\n' "$body" >"$rgitdir/sw-remote-dev.env"
    : >"$rlog"
    FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=pass "$hook" 2>"$work/err" || fail "malicious payload case $idx should reject remote config and pass locally: $(cat "$work/err")"
    [[ ! -e "$work/pwned$idx" ]] || fail "malicious payload case $idx executed shell command from sw-remote-dev.env!"
    [[ ! -s "$rlog" ]] || fail "malicious payload case $idx must not invoke remote-dev.sh: $(cat "$rlog")"
  done

  # 12n. An ignored go.work present ONLY on the guest (same git tree hash as host staged index)
  #      causes remote_exec_check to exit 44 before the start marker and fall back locally.
  git commit -q --no-verify -m before-guest-gowork
  printf "REMOTE_DEV_TARGET='boat-dev/rdev-test'\n" >"$rgitdir/sw-remote-dev.env"
  printf 'package demo\n\nfunc A() int { return 9 }\n' >tools/internal/demo/a.go
  git add tools/internal/demo/a.go
  guest_gw="$work/guest-gowork"
  git clone -q "$rrepo" "$guest_gw"
  cp tools/internal/demo/a.go "$guest_gw/tools/internal/demo/a.go"
  printf 'go.work\ntools/go.work\n' >>"$guest_gw/.git/info/exclude"
  # Root ignored go.work on guest only.
  printf 'go 1.24\nuse ./nonexistent\n' >"$guest_gw/go.work"
  : >"$rlog"
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=guest-gowork FAKE_RDEV_STALE_DIR="$guest_gw" "$hook" 2>"$work/err" || fail "guest ignored root go.work should fall back locally and pass: $(cat "$work/err")"
  grep -q 'vet: remote sandbox exec unavailable (exit 44); falling back to local check' "$work/err" || fail "expected exit 44 fallback for guest root go.work: $(cat "$work/err")"
  if grep -q '^remote-go:' "$rlog"; then fail "guest with ignored root go.work must not run remote go: $(cat "$rlog")"; fi
  # Nested ignored tools/go.work on guest only.
  rm -f "$guest_gw/go.work"
  printf 'go 1.24\nuse ./nonexistent\n' >"$guest_gw/tools/go.work"
  : >"$rlog"
  FAKE_RDEV_LOG="$rlog" FAKE_RDEV_EXEC_MODE=guest-gowork FAKE_RDEV_STALE_DIR="$guest_gw" "$hook" 2>"$work/err" || fail "guest ignored tools/go.work should fall back locally and pass: $(cat "$work/err")"
  grep -q 'vet: remote sandbox exec unavailable (exit 44); falling back to local check' "$work/err" || fail "expected exit 44 fallback for guest tools/go.work: $(cat "$work/err")"
  if grep -q '^remote-go:' "$rlog"; then fail "guest with ignored tools/go.work must not run remote go: $(cat "$rlog")"; fi
) || exit 1

# 13. Split-module layout (no cli/ directory): root Makefile + runtime, tools modules.
(
  srepo="$work/split-repo"
  mkdir -p "$srepo/runtime/pkg" "$srepo/tools/pkg" "$srepo/tools/scripts/lib"
  cd "$srepo"
  git init -q -b main
  printf 'GOLANGCI_LINT_VERSION ?= v0\nGITLEAKS_VERSION ?= v0\nACTIONLINT_VERSION ?= v0\nZIZMOR_VERSION ?= 0\nTYPOS_VERSION ?= %s\n' "$typos_version" >Makefile
  printf 'module example.com/runtime\n\ngo 1.24\n' >runtime/go.mod
  printf 'module example.com/tools\n\ngo 1.24\n' >tools/go.mod
  printf 'package pkg\n\nfunc B() int { return 2 }\n' >runtime/pkg/b.go
  printf 'package pkg\n\nfunc C() int { return 3 }\n' >tools/pkg/c.go
  cp "$real_tools/scripts/lib/check-tool.sh" tools/scripts/lib/check-tool.sh
  git add -A && git commit -q -m init

  # Unformatted file in tools + clean file in runtime -> formats tools and passes vet across both modules.
  printf 'package pkg\n\nfunc B() int { return 22 }\n' >runtime/pkg/b.go
  printf 'package pkg\n\nfunc   C()   int { return 33 }\n' >tools/pkg/c.go
  git add runtime/pkg/b.go tools/pkg/c.go
  "$hook" 2>"$work/err" || fail "split-module commit should format and pass vet: $(cat "$work/err")"
  git show :tools/pkg/c.go | grep -q '^func C() int' || fail "tools file was not formatted and re-staged"
  git commit -q --no-verify -m split-ok

  # Vet error in runtime/ fails with `failed: vet`.
  printf 'package pkg\n\nimport "fmt"\n\nfunc B() { fmt.Printf("%%d") }\n' >runtime/pkg/b.go
  git add runtime/pkg/b.go
  if "$hook" 2>"$work/err"; then fail "vet error in runtime/ module must fail"; fi
  grep -q 'failed: vet' "$work/err" || fail "expected failed: vet for runtime/ module: $(cat "$work/err")"
  git reset -q && git checkout -q -- runtime/pkg/b.go
) || exit 1

# 14. Check tool: check-tool.sh accepts only sw-{lane,land,register} and pre-commit.sh uses sw-lane.
(
  brepo="$work/check-tool-repo"
  mkdir -p "$brepo/tools/cmd/sw-lane" "$brepo/tools/scripts/lib"
  cd "$brepo"
  git init -q -b main
  printf 'GOLANGCI_LINT_VERSION ?= v0\nGITLEAKS_VERSION ?= v0\nACTIONLINT_VERSION ?= v0\nZIZMOR_VERSION ?= 0\nTYPOS_VERSION ?= %s\n' "$typos_version" >Makefile
  printf 'module example.com/check-tools\n\ngo 1.24\n' >tools/go.mod
  printf 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("from-sw-lane") }\n' >tools/cmd/sw-lane/main.go
  cp "$real_tools/scripts/lib/check-tool.sh" tools/scripts/lib/check-tool.sh
  git add -A && git commit -q -m sw-layout
  bcommon="$(git rev-parse --path-format=absolute --git-common-dir)"

  # Legacy forge-lane name is rejected.
  if bash tools/scripts/lib/check-tool.sh "$bcommon" forge-lane 2>"$work/err"; then
    fail "check-tool.sh must reject legacy forge-lane"
  fi

  # sw-lane resolves to tools/cmd/sw-lane under somewhere/bin.
  bin="$(bash tools/scripts/lib/check-tool.sh "$bcommon" sw-lane 2>"$work/err")" || fail "check-tool sw-lane failed: $(cat "$work/err")"
  [[ "$bin" == *"/somewhere/bin/sw-lane-"* ]] || fail "expected somewhere/bin cache path, got $bin"
  [[ "$("$bin")" == "from-sw-lane" ]] || fail "check-tool sw-lane returned wrong binary output: $("$bin")"

  # pre-commit.sh detects tools/cmd/sw-lane/main.go and runs the lane tool.
  printf 'core\n' >"$bcommon/sw-lane"
  printf 'note\n' >README.md
  git add README.md
  "$hook" 2>"$work/err" || fail "pre-commit.sh failed with tools/cmd/sw-lane: $(cat "$work/err")"
  if grep -q 'lane: skipped' "$work/err"; then fail "pre-commit.sh skipped lane check when tools/cmd/sw-lane existed: $(cat "$work/err")"; fi
) || exit 1

echo "pre-commit hook: ok"
