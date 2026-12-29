#!/usr/bin/env bash
# Run every Go fuzz target in the module for FUZZTIME each (default 10s).
# go test can fuzz only one target per package per invocation, so the targets
# are discovered with go test -list. Failing inputs are written by Go under
# <package>/testdata/fuzz/<Target>/; commit them as regression seeds.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
fuzztime="${FUZZTIME:-10s}"
pattern="${FUZZ:-^Fuzz}"
failed=0
found=0
ran=0

for mod in runtime tools; do
  while IFS= read -r package; do
    while IFS= read -r target; do
      found=$((found + 1))
      [[ "$target" =~ $pattern ]] || continue
      ran=$((ran + 1))
      echo "==> ${package#github.com/fairly-certain/somewhere/} ${target} (${fuzztime})"
      if ! (cd "$repo_root/$mod" && go test "$package" -run '^$' -fuzz "^${target}\$" -fuzztime "$fuzztime"); then
        failed=$((failed + 1))
      fi
    done < <(cd "$repo_root/$mod" && go test "$package" -list '^Fuzz' | grep '^Fuzz' || true)
  done < <(cd "$repo_root/$mod" && go list ./...)
done

if [[ "$found" -eq 0 ]]; then
  echo "fuzz: no Go fuzz targets found in runtime/ or tools/ (Rust fuzz targets run via make rust-fuzz)"
  exit 0
fi
if [[ "$ran" -eq 0 ]]; then
  echo "no fuzz targets match ${pattern}" >&2
  exit 1
fi
echo "fuzz: ${ran} target(s), ${failed} failed"
[[ "$failed" -eq 0 ]]
