#!/usr/bin/env bash
# Behaviour test for rust-test.sh, run by make test-installer: a fake cargo on PATH
# answers nextest's version and listings and records every other command.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir "$work/bin"
cat >"$work/bin/cargo" <<'EOF'
#!/usr/bin/env bash
if [[ "$1 $2" == "nextest --version" ]]; then echo "cargo-nextest ${FAKE_NEXTEST:-99.0.0}"; exit 0; fi
if [[ "$1 $2" == "nextest list" ]]; then
  # As nextest does under CARGO_TERM_COLOR=always, which CI sets: colour unless told not to.
  if [[ "${CARGO_TERM_COLOR:-}" == always && " $* " != *" --color never "* ]]; then
    case " $* " in
      *" --list-type binaries-only "*) printf '\033[35;1m%s\033[0m\n' $FAKE_BINARIES ;;
      *) printf '\033[35;1m%s\033[0m\n' $FAKE_TESTS ${FAKE_IGNORED:-} ;;
    esac
    exit 0
  fi
  case " $* " in
    *" --list-type binaries-only "*) printf '%s\n' $FAKE_BINARIES ;;
    *" --run-ignored all "*) printf '%s\n' $FAKE_TESTS ${FAKE_IGNORED:-} ;;
    *) printf '%s\n' $FAKE_TESTS ;;
  esac
  exit 0
fi
if [[ -n "${EXPECT_RUNTIME:-}" && "${XDG_RUNTIME_DIR:-}" != "$EXPECT_RUNTIME" ]]; then
  echo "cargo did not inherit the discovered runtime directory" >&2; exit 1
fi
echo "$*" >>"$FAKE_LOG"
EOF
chmod +x "$work/bin/cargo"

# Model the bus socket and scope command independently of the host's login session.
mkdir "$work/runtime"
python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$work/runtime/bus"
cat >"$work/bin/systemd-run" <<'EOF'
#!/bin/sh
[ "$DBUS_SESSION_BUS_ADDRESS" = "unix:path=$XDG_RUNTIME_DIR/bus" ] || exit 2
[ "$*" = "--user --scope --quiet --collect -- true" ] || exit 2
if [ -n "${FAKE_SCOPE_FAILURE:-}" ]; then echo "user manager refused scope" >&2; exit 1; fi
EOF
cat >"$work/bin/uname" <<'EOF'
#!/bin/sh
echo Linux
EOF
chmod +x "$work/bin/systemd-run" "$work/bin/uname"
export XDG_RUNTIME_DIR="$work/runtime"
unset SOMEWHERE_ALLOW_NO_SYSTEMD_SCOPE SOMEWHERE_EXTERNAL_PACK_DIR

# run ARGS...: the commands rust-test.sh ran, one a line, and its status in $status.
run() {
  : >"$work/log"
  status=0
  PATH="$work/bin:$PATH" FAKE_LOG="$work/log" NEXTEST_VERSION=0.9.152 "$here/rust-test.sh" "$@" 2>"$work/err" || status=$?
  ran="$(cat "$work/log")"
}
expect() {
  [[ "$ran" == "$1" ]] || fail "$2: ran
$ran
want
$1
$(cat "$work/err")"
}

# A package with no tests passes when no filter names a test; its libraryless package runs no
# doctest.
export FAKE_BINARIES="sw-conform::bin/sw-conform" FAKE_TESTS=""
run --locked -p sw-conform
expect "nextest run --locked -p sw-conform --no-tests=pass" "a package with no tests"
[[ $status -eq 0 ]] || fail "a package with no tests: status $status"

# A filter keeps nextest's own check that it matches something.
export FAKE_BINARIES="sw-scenario sw-scenario::sweep" FAKE_TESTS="sw-scenario::sweep sweep_file_s1"
run --locked --features faults --test sweep -p sw-scenario -- --exact sweep_file_s1
expect "nextest run --locked -p sw-scenario --features faults --test sweep -- --exact sweep_file_s1" "a filtered run"

# The harness-less binaries run under cargo test beside nextest, with the features and the
# resolution flags; a crate outside DOCTEST_CRATES skips cargo test --doc, while one in
# DOCTEST_CRATES runs its doctests after.
export FAKE_BINARIES="sw-extensions sw-extensions::security sw-extensions::provider sw-extensions::installed"
export FAKE_TESTS="sw-extensions a sw-extensions::installed b"
for form in "-p sw-extensions" "--package=sw-extensions" "-psw-extensions" "--package sw-extensions"; do
  # shellcheck disable=SC2086 # the form is two words or one
  run --locked --offline $form --features=x --no-default-features
  expect "nextest run --locked --offline -p sw-extensions --features x --no-default-features --no-tests=pass
test --locked --offline -p sw-extensions --features x --no-default-features --test security --test provider" "the form $form"
done

export FAKE_BINARIES="sw-kernel sw-kernel::kernel" FAKE_TESTS="sw-kernel a sw-kernel::kernel b"
run --locked -p sw-kernel
expect "nextest run --locked -p sw-kernel --no-tests=pass
test --locked -p sw-kernel --doc" "a crate in DOCTEST_CRATES"

# --lib skips nextest list and runs nextest directly.
export FAKE_BINARIES="" FAKE_TESTS=""
run --locked --lib -p sw-kernel
expect "nextest run --locked -p sw-kernel --lib --no-tests=pass" "--lib skips list"

# A run that names only harness-less binaries runs under cargo test alone, in either form.
export FAKE_BINARIES="sw-extensions sw-extensions::security sw-extensions::provider sw-extensions::installed"
export FAKE_TESTS="sw-extensions a sw-extensions::installed b"
run -p sw-extensions --features planted --locked --test security --test=provider
expect "test --locked -p sw-extensions --features planted --test security --test provider" "the planted rerun"

# The workspace, as --workspace or --all, reaches the harness-less binaries and every DOCTEST_CRATES doctest.
run --locked --all
expect "nextest run --locked --workspace --no-tests=pass
test --locked --workspace --test security --test provider
test --locked -p sw-digest -p sw-kernel -p sw-kernel-types -p sw-sdk -p sw-store -p sw-verb --doc" "the workspace"

# --exclude keeps an excluded doctest crate out of the workspace doctest pass.
run --locked --workspace --exclude sw-sdk
expect "nextest run --locked --workspace --exclude sw-sdk --no-tests=pass
test --locked --workspace --exclude sw-sdk --test security --test provider
test --locked -p sw-digest -p sw-kernel -p sw-kernel-types -p sw-store -p sw-verb --doc" "workspace with exclude"

# CARGO_TERM_COLOR=always, which CI's rust-toolchain action sets, does not colour the names the
# script matches: the first Forge CI run refused sw-extensions::provider for it.
CARGO_TERM_COLOR=always run -p sw-extensions --features planted --locked --test security --test provider
expect "test --locked -p sw-extensions --features planted --test security --test provider" "CARGO_TERM_COLOR=always"
[[ $status -eq 0 ]] || fail "CARGO_TERM_COLOR=always: status $status: $(cat "$work/err")"

# --doc alone runs the doctests alone.
export FAKE_BINARIES="sw-kernel sw-kernel::kernel" FAKE_TESTS="sw-kernel a"
run --locked --doc -p sw-kernel
expect "test --locked -p sw-kernel --doc" "--doc alone"

# A new test binary that lists no test fails the run, unless it is one whose file a feature
# gates.
export FAKE_BINARIES="sw-kernel sw-kernel::fresh" FAKE_TESTS="sw-kernel a"
run --locked -p sw-kernel
[[ $status -ne 0 && -z "$ran" ]] || fail "a binary with no listed test passed: $status, ran $ran"
grep -q 'sw-kernel::fresh lists no test' "$work/err" || fail "the refusal does not name the binary: $(cat "$work/err")"
export FAKE_BINARIES="sw-scenario sw-scenario::sweep" FAKE_TESTS="sw-scenario a"
run --locked -p sw-scenario
[[ $status -eq 0 ]] || fail "a feature-gated binary with no test failed: $(cat "$work/err")"
# provider-fake's conformance suite is compiled only with its faults feature.
export FAKE_BINARIES="sw-provider-fake sw-provider-fake::conformance" FAKE_TESTS="sw-provider-fake a"
run --locked -p sw-provider-fake
[[ $status -eq 0 ]] || fail "provider-fake's feature-gated conformance binary failed the run: $(cat "$work/err")"

# A binary whose only tests are ignored lists them with --run-ignored all, and is not empty.
export FAKE_BINARIES="sw-store sw-store::commit_latency" FAKE_TESTS="sw-store a" FAKE_IGNORED="sw-store::commit_latency latency"
run --locked -p sw-store
[[ $status -eq 0 ]] || fail "a binary of ignored tests failed the run: $(cat "$work/err")"
unset FAKE_IGNORED

# An argument the script cannot place is refused, and nothing runs.
run --locked -p sw-kernel --bogus
[[ $status -eq 2 && -z "$ran" ]] || fail "an unknown argument: status $status, ran $ran"

# Without the pinned nextest, cargo test runs the arguments as given.
FAKE_NEXTEST=0.1.0 run --locked -p sw-kernel -- name
expect "test --locked -p sw-kernel -- name" "the fallback"
grep -q 'falls back to cargo test' "$work/err" || fail "the fallback says nothing"

# Both runners must stop a selected suite before running any tests. A stale socket
# alone does not prove the manager can launch a scope.
export FAKE_BINARIES="swd::w4_external_org_pack" FAKE_TESTS="swd::w4_external_org_pack proof"
for FAKE_NEXTEST in 99.0.0 0.1.0; do
  export FAKE_NEXTEST FAKE_SCOPE_FAILURE=1
  for selection in '-p swd' '--workspace' '--test=w4_external_org_pack'; do
    # shellcheck disable=SC2086 # one or two arguments
    run $selection
    [[ $status -ne 0 && -z "$ran" ]] || fail "ran $selection with unusable scope: $ran"
    grep -Fq 'user manager refused scope' "$work/err" || fail "lost scope probe diagnostic"
  done
  for selection in '--workspace --exclude swd' '-p swd --lib' '-p swd --test harness' '-p swd --doc' '-p swd -- --exact another_test'; do
    # shellcheck disable=SC2086 # each selection is multiple arguments
    run $selection
    [[ $status -eq 0 ]] || fail "unrelated selection $selection: $(cat "$work/err")"
  done
  SOMEWHERE_ALLOW_NO_SYSTEMD_SCOPE=1 run -p swd
  [[ $status -eq 0 ]] || fail "intentional scope-less run: $(cat "$work/err")"
  SOMEWHERE_EXTERNAL_PACK_DIR="$work/pack" SOMEWHERE_ALLOW_NO_SYSTEMD_SCOPE=1 run -p swd
  [[ $status -ne 0 && -z "$ran" ]] || fail "skipped a required external pack"
  unset FAKE_SCOPE_FAILURE
  run -p swd --test w4_external_org_pack
  [[ $status -eq 0 && -n "$ran" ]] || fail "healthy scope: $(cat "$work/err")"
done

# Exercise inheritance when the host has a real login socket; scope execution stays mocked.
login_dir="/run/user/$(id -u)"
if [[ -S "$login_dir/bus" ]]; then
  unset XDG_RUNTIME_DIR
  for FAKE_NEXTEST in 99.0.0 0.1.0; do
    export FAKE_NEXTEST
    EXPECT_RUNTIME="$login_dir" run -p sw-extensions --lib
    [[ $status -eq 0 && -n "$ran" ]] || fail "lost login runtime: $(cat "$work/err")"
  done
fi

# Missing XDG_RUNTIME_DIR discovers the conventional directory for the effective user.
printf '#!/bin/sh\necho 4294967294\n' >"$work/bin/id"
chmod +x "$work/bin/id"
unset XDG_RUNTIME_DIR
run -p swd
[[ $status -ne 0 && -z "$ran" ]] || fail "missing user bus did not stop cargo"
grep -Fq '/run/user/4294967294/bus' "$work/err" || fail "did not discover the user's runtime"

echo "rust-test.sh: ok"
