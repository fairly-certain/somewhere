#!/usr/bin/env bash
# Shared by provisioning and host/machine sync-agent-tools. No application or DB work.
set -Eeuo pipefail
trap 'rc=$?; printf "sync-agent-tools: line %d failed (exit %d): %s\n" "$LINENO" "$rc" "$BASH_COMMAND" >&2; exit "$rc"' ERR
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# Backend exec is non-interactive; use the same environment as forge exec.
# shellcheck source=toolchain.sh
. "$here/toolchain.sh"
mcp_version="${SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION:-}"
if [[ -z "$mcp_version" ]]; then
  echo 'sync-agent-tools: SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION is unset; configure toolchain.chrome_devtools_mcp on the host' >&2
  exit 1
fi
if command -v mise >/dev/null; then
  exec mise -C "$HOME" exec -- python3 "$here/sync-agent-tools.py" "$mcp_version"
fi
if ! command -v node >/dev/null || ! command -v npm >/dev/null; then
  echo 'Provision mise (or install Node.js and npm) before syncing agent tools.' >&2
  exit 1
fi
exec python3 "$here/sync-agent-tools.py" "$mcp_version"
