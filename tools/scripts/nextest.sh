#!/usr/bin/env bash
# Says whether cargo-nextest is the version cli/Makefile pins or newer, as .config/nextest.toml
# requires (development-loop-plan.md, phase 3). cli/mk/rust.mk runs the Rust tests with nextest
# when it is, and falls back to cargo test with a printed line when it is not.
#
#   NEXTEST_VERSION=0.9.152 cli/scripts/nextest.sh [--quiet]
#
# Exit 0: nextest is there. Exit 1: it is missing or older; the message names the install
# command. --quiet prints nothing on success.
set -euo pipefail

want="${NEXTEST_VERSION:?NEXTEST_VERSION names the pinned cargo-nextest version, as cli/Makefile sets it}"
quiet=
[[ "${1:-}" == --quiet ]] && quiet=1
install="curl -LsSf https://get.nexte.st/$want/linux | tar zxf - -C \"\${CARGO_HOME:-\$HOME/.cargo}/bin\" (mac for a Mac), or cargo install --locked cargo-nextest --version $want"

have="$(cargo nextest --version 2>/dev/null | awk 'NR == 1 {print $2}')" || have=
if [[ -z "$have" ]]; then
  echo "nextest: cargo-nextest is not installed; install $want with: $install" >&2
  exit 1
fi
# older A B: A is an earlier version than B, compared number by number.
older() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    n = split(a, x, "."); m = split(b, y, "."); if (m > n) n = m
    for (i = 1; i <= n; i++) { if (x[i] + 0 < y[i] + 0) exit 0; if (x[i] + 0 > y[i] + 0) exit 1 }
    exit 1
  }'
}
if older "$have" "$want"; then
  echo "nextest: cargo-nextest is version $have, older than the pinned $want; install it with: $install" >&2
  exit 1
fi
[[ -n "$quiet" ]] || echo "nextest: cargo-nextest $have"
