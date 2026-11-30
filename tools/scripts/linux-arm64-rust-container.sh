#!/usr/bin/env bash
# jsonschema alone exceeded the Mac runner's default 1 GiB. Even a 9 GiB guest
# had under 50 MiB available during swd's final LTO link.
set -euo pipefail

exec container run --rm --memory 12g --cpus 4 -v "${PWD}:/src" -w /src \
  -e CARGO_BUILD_JOBS=1 -e RUSTC_WRAPPER="" \
  -e SOMEWHERE_VERSION="${TAG:?}" -e SOMEWHERE_COMMIT="${COMMIT:?}" -e SOMEWHERE_BUILD_DATE="${BUILD_DATE:?}" \
  rust:1.100.0-bookworm "$@"
