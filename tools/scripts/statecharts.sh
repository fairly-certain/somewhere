#!/usr/bin/env bash
# Model-check the Forge statecharts with TLC (docs/contributing/gates.md,
# "Q3: Statecharts in CI"). Each model in spec/ is checked
# with its own .cfg: its safety rules and the deadlock check. A broken rule or a deadlock
# fails the run. The TLC jar is downloaded once into the user's cache and refused unless its
# SHA-256 matches the pin below. The pin was taken from the first download of the v1.7.4
# release, whose GitHub release records the size (2274532 bytes) but no digest.
set -euo pipefail

TLA_VERSION="1.7.4"
TLA_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
TLA_URL="https://github.com/tlaplus/tlaplus/releases/download/v${TLA_VERSION}/tla2tools.jar"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lib/portable.sh
. "${root}/tools/scripts/lib/portable.sh"
models_dir="${root}/spec"
cache="${XDG_CACHE_HOME:-${HOME}/.cache}/somewhere/tla/${TLA_VERSION}"
jar="${cache}/tla2tools.jar"

# A Mac without a Java runtime still has /usr/bin/java, a stub that fails, so ask it to run.
if ! command -v java >/dev/null 2>&1 || ! java -version >/dev/null 2>&1; then
	echo "statecharts: no working java on PATH; TLC needs Java 11 or later: install one, such as" \
		"apt install default-jre-headless on Linux or brew install openjdk on a Mac, and run again" >&2
	exit 1
fi

verify() {
	[ "$(sha256 "$1" | cut -d' ' -f1)" = "${TLA_SHA256}" ]
}

if [ ! -f "${jar}" ] || ! verify "${jar}"; then
	mkdir -p "${cache}"
	partial="$(mktemp "${cache}/tla2tools.XXXXXX")"
	trap 'rm -f "${partial}"' EXIT
	curl -fsSL -o "${partial}" "${TLA_URL}"
	if ! verify "${partial}"; then
		echo "statecharts: ${TLA_URL} does not match the pinned SHA-256; refusing it" >&2
		exit 1
	fi
	mv "${partial}" "${jar}"
	trap - EXIT
fi

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
cp "${models_dir}"/*.tla "${models_dir}"/*.cfg "${work}/"

failed=0
for cfg in "${work}"/*.cfg; do
	model="$(basename "${cfg}" .cfg)"
	log="${work}/${model}.log"
	if (cd "${work}" && java -XX:+UseParallelGC -cp "${jar}" tlc2.TLC -workers 2 -metadir "${work}/${model}.states" -config "${model}.cfg" "${model}.tla") >"${log}" 2>&1 &&
		grep -q 'Model checking completed. No error has been found.' "${log}"; then
		states="$(grep -oE '[0-9]+ distinct states found' "${log}" | head -n 1)"
		echo "pass ${model}: ${states}"
	else
		echo "FAIL ${model}:"
		cat "${log}"
		failed=1
	fi
done
exit "${failed}"
