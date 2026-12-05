#!/usr/bin/env bash
# Runs Rust tests with cargo test's arguments (development-loop-plan.md, phase 3): under
# cargo-nextest when the version cli/Makefile pins, or a newer one, is installed, each test in a
# process of its own under .config/nextest.toml, and under cargo test otherwise, saying so.
# smoke and targeted (cli/internal/checktier, RustTestCommand) and make rust-test run
# every Rust test run through it. Run from the repository root.
#
#   cli/scripts/rust-test.sh [CARGO TEST ARGUMENTS] [-- TEST ARGUMENTS]
#
# nextest runs no doctest, and no test of a binary with harness = false whose own main lists
# none. Beside nextest the script runs, under cargo test, the doctests of every selected
# library, and the harness-less binaries the selection reaches, which HARNESS_LESS names; the
# structural test in cli/internal/checktier holds that list to every [[test]] with
# harness = false. Any other test binary that lists no test fails the run, unless
# FEATURE_GATED names it: its file is compiled only with a feature this run may lack. With no
# test-name filter, a selected package with no test passes; a filter that matches nothing
# fails. The script refuses an argument it cannot place rather than guess.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
want="${NEXTEST_VERSION:-$(sed -n 's/^NEXTEST_VERSION ?= //p' "$here/../../Makefile")}"

# The test binaries with harness = false, as nextest names them.
HARNESS_LESS=" sw-extensions::security sw-extensions::provider sw-extensions::upgrade sw-extensions::w3_slice_d_gates "
# The test binaries whose file is compiled only with a feature: without it they list no test.
FEATURE_GATED=" sw-provider-fake::conformance sw-scenario::sweep sw-scenario::storage_loss "
# The library crates that carry doctests; harnessless_test.go holds this list exact so nextest
# runs do not spawn rustdoc across the 27+ library crates with none.
DOCTEST_CRATES=" sw-digest sw-kernel sw-kernel-types sw-sdk sw-store sw-verb "

# A runner started outside the login shell can still use the user's active session.
# Pass the same directory to every child, including the Cargo fallback.
if [[ -z "${XDG_RUNTIME_DIR:-}" && $(uname -s) == Linux ]]; then
  runtime="/run/user/$(id -u)"
  if [[ -S "$runtime/bus" ]]; then export XDG_RUNTIME_DIR="$runtime"; fi
fi

cargo_args=("$@")
fallback=""
if ! NEXTEST_VERSION="$want" "$here/nextest.sh" --quiet; then
  echo "rust-test: falls back to cargo test: no timeout for each test and no flaky check" >&2
  fallback=1
fi

cargo_fallback() {
  if [[ -n "$fallback" ]]; then exec cargo test ${cargo_args[@]+"${cargo_args[@]}"}; fi
}

refuse() {
  # Cargo accepts additional selectors and flags. The proof itself probes if it runs.
  cargo_fallback
  echo "rust-test: cannot place the argument $1; run cargo test or cargo nextest run directly" >&2
  exit 2
}

# The cargo arguments before --, sorted: the package selection, the features, the resolution
# flags every run takes, and the target selection, which nextest alone takes.
select_args=() feature_args=() resolve_args=() target_args=()
w4_package="" w4_excluded="" w4_target="" all_tests=""
excluded=" "
workspace=""
named=()      # the test binaries --test names
units=""      # --lib, --bins or --tests: no doctests
has_integration="" # set unless target_args restricts strictly to --lib / --bins
doc_only=""   # --doc: the doctests alone
test_args=()
matches_selector() {
  # shellcheck disable=SC2053 # Cargo package and test target selectors accept globs.
  [[ "$1" == $2 ]]
}
while [[ $# -gt 0 ]]; do
  arg="$1"
  shift
  value=""
  case "$arg" in
    --) test_args=("$@"); break ;;
    -p | --package | --exclude | --features | -F | --test)
      [[ $# -gt 0 ]] || refuse "$arg with no value"
      value="$1"
      shift
      ;;
    --package=* | --exclude=* | --features=* | --test=*) value="${arg#*=}"; arg="${arg%%=*}" ;;
    -p?*) value="${arg#-p}"; arg=-p ;;
    -F?*) value="${arg#-F}"; arg=-F ;;
  esac
  case "$arg" in
    -p | --package)
      [[ -n "$w4_package" ]] || w4_package=no
      matches_selector swd "$value" && w4_package=yes
      select_args+=(-p "$value") ;;
    --exclude)
      matches_selector swd "$value" && w4_excluded=1
      excluded+="$value "; select_args+=(--exclude "$value") ;;
    --workspace | --all) workspace=1; select_args+=(--workspace) ;;
    --features | -F) feature_args+=(--features "$value") ;;
    --all-features | --no-default-features) feature_args+=("$arg") ;;
    --locked | --offline | --frozen | --release) resolve_args+=("$arg") ;;
    --test)
      matches_selector w4_external_org_pack "$value" && w4_target=1
      named+=("$value"); target_args+=(--test "$value"); has_integration=1 ;;
    --lib | --bins) units=1; target_args+=("$arg") ;;
    --tests) all_tests=1; units=1; target_args+=("$arg"); has_integration=1 ;;
    --doc) doc_only=1 ;;
    *) refuse "$arg" ;;
  esac
done
if [[ -n "$doc_only" && ( ${#named[@]} -gt 0 || -n "$units" ) ]]; then
  refuse "--doc with other targets"
fi
if [[ -z "$units" && ${#named[@]} -eq 0 ]]; then
  has_integration=1
fi

# Probe before an unfiltered suite starts, even when nextest is missing. For test-name
# filters and other Cargo selectors, the proof probes when the runner actually selects it.
if [[ -n "$has_integration" && -z "$doc_only" && ${#test_args[@]} -eq 0 &&
      ( "$w4_package" != no || -n "$workspace" ) && -z "$w4_excluded" &&
      ( ${#named[@]} -eq 0 || -n "$w4_target" || -n "$all_tests" ) ]]; then
  "$here/w4-systemd-runtime.sh" >/dev/null
fi
cargo_fallback

# A test-name filter is a test argument that is not a flag.
filtered=""
for arg in ${test_args[@]+"${test_args[@]}"}; do
  [[ "$arg" == -* ]] || filtered=1
done

# list ARGS...: nextest's listing as plain names. --color never, because CARGO_TERM_COLOR=always,
# which CI's rust-toolchain action sets, colours the names, and a coloured name matches no list
# above (the first Forge CI run, 19 November 2026).
list() {
  cargo nextest list --color never "$@" --message-format oneline
}

status=0
base=(${resolve_args[@]+"${resolve_args[@]}"} ${select_args[@]+"${select_args[@]}"} ${feature_args[@]+"${feature_args[@]}"})

# The doctests: only the crates in DOCTEST_CRATES (or every selected library when --doc alone
# was requested), reusing the binaries already listed rather than spawning nextest list again.
doctests() {
  local selection=() line crate
  if [[ -n "$doc_only" ]]; then
    if [[ -n "$workspace" ]]; then
      cargo test "${base[@]}" --doc || status=$?
      return 0
    fi
    while IFS= read -r line; do
      [[ -z "$line" || "$line" == *::* ]] || selection+=(-p "$line")
    done < <(list "${base[@]}" --list-type binaries-only)
  elif [[ -n "$workspace" ]]; then
    for crate in $DOCTEST_CRATES; do
      [[ "$excluded" == *" $crate "* ]] || selection+=(-p "$crate")
    done
  else
    while IFS= read -r line; do
      [[ -z "$line" || "$line" == *::* ]] && continue
      [[ "$DOCTEST_CRATES" == *" $line "* ]] && selection+=(-p "$line")
    done <<<"$binaries"
  fi
  if [[ ${#selection[@]} -gt 0 ]]; then
    [[ -n "$doc_only" ]] || echo "rust-test: nextest runs no doctests: they run under cargo test --doc" >&2
    cargo test ${resolve_args[@]+"${resolve_args[@]}"} "${selection[@]}" ${feature_args[@]+"${feature_args[@]}"} --doc || status=$?
  fi
}

if [[ -n "$doc_only" ]]; then
  doctests
  exit "$status"
fi

# Every integration test binary the selection reaches, and those that list at least one test,
# an ignored one included: a binary of ignored tests only, such as forge-store's
# commit_latency, is not empty. When --lib or --bins alone is selected there is no integration
# test binary to inspect, so skip both nextest list calls.
binaries=""
harness_less=()
if [[ -n "$has_integration" ]]; then
  listing=(${base[@]+"${base[@]}"} ${target_args[@]+"${target_args[@]}"})
  list_out=""
  if command -v python3 >/dev/null 2>&1; then
    list_out="$(cargo nextest list --color never "${listing[@]}" --run-ignored all --message-format json)"
  fi
  if [[ "$list_out" == "{"* ]]; then
    parsed="$(python3 -c '
import json, sys
suites = json.load(sys.stdin).get("rust-suites", {})
for name in sorted(suites):
    has = "1" if suites[name].get("testcases") else "0"
    print(f"{has}\t{name}")
' <<<"$list_out")"
    binaries="$(awk -F'\t' '{print $2}' <<<"$parsed")"
    with_tests="$(awk -F'\t' '$1 == "1" {print $2}' <<<"$parsed")"
  else
    binaries="$(list "${listing[@]}" --list-type binaries-only)"
    if [[ -n "$list_out" ]]; then
      with_tests="$(awk '{print $1}' <<<"$list_out" | sort -u)"
    else
      with_tests="$(list "${listing[@]}" --run-ignored all | awk '{print $1}' | sort -u)"
    fi
  fi
  for binary in $binaries; do
    # A test binary is package::name; a library is package, a binary package::bin/name.
    [[ "$binary" == *::* && "$binary" != *::*/* ]] || continue
    grep -qxF -- "$binary" <<<"$with_tests" && continue
    if [[ "$HARNESS_LESS" == *" $binary "* ]]; then
      harness_less+=("${binary#*::}")
    elif [[ "$FEATURE_GATED" != *" $binary "* ]]; then
      echo "rust-test: the test binary $binary lists no test to nextest, so nextest would run none of it: if it has harness = false, add it to HARNESS_LESS in cli/scripts/rust-test.sh" >&2
      exit 1
    fi
  done
fi

# nextest runs the rest: the arguments less a --test that names a harness-less binary.
nextest_targets=()
others=""
for t in ${named[@]+"${named[@]}"}; do
  if [[ " ${harness_less[*]-} " == *" $t "* ]]; then
    continue
  fi
  nextest_targets+=(--test "$t")
  others=1
done
if [[ -n "$units" ]]; then
  for arg in ${target_args[@]+"${target_args[@]}"}; do
    case "$arg" in --lib | --bins | --tests) nextest_targets+=("$arg"); others=1 ;; esac
  done
fi
if [[ ${#named[@]} -eq 0 || -n "$others" ]]; then
  no_tests=()
  [[ -n "$filtered" ]] || no_tests=(--no-tests=pass)
  cargo nextest run "${base[@]}" ${nextest_targets[@]+"${nextest_targets[@]}"} ${no_tests[@]+"${no_tests[@]}"} \
    ${test_args[@]+-- "${test_args[@]}"} || status=$?
fi

if [[ ${#harness_less[@]} -gt 0 ]]; then
  echo "rust-test: nextest lists no test of the harness-less ${harness_less[*]}: they run under cargo test" >&2
  tests=()
  for t in "${harness_less[@]}"; do tests+=(--test "$t"); done
  cargo test "${base[@]}" "${tests[@]}" ${test_args[@]+-- "${test_args[@]}"} || status=$?
fi

if [[ ${#named[@]} -eq 0 && -z "$units" ]]; then
  doctests
fi
exit "$status"
