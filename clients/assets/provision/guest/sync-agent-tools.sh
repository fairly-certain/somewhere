#!/usr/bin/env bash
# Shared by provisioning and host/machine sync-agent-tools. No application or DB work.
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# Backend exec is non-interactive; use the same environment as forge exec.
# shellcheck source=toolchain.sh
. "$here/toolchain.sh"
if command -v mise >/dev/null; then
  exec mise -C "$HOME" exec -- python3 "$here/sync-agent-tools.py" "${SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION:?Forge must supply the MCP version}"
fi
if ! command -v node >/dev/null || ! command -v npm >/dev/null; then
  echo 'Provision mise (or install Node.js and npm) before syncing agent tools.' >&2
  exit 1
fi
exec python3 "$here/sync-agent-tools.py" "${SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION:?Forge must supply the MCP version}"
