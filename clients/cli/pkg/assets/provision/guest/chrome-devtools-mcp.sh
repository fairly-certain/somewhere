#!/usr/bin/env bash
# Forge writes the absolute Node and package paths above this body.
set -euo pipefail
: "${forge_node:?launcher must provide Node}"
: "${forge_mcp_entry:?launcher must provide the MCP entry point}"
browser="${SOMEWHERE_CHROME_EXECUTABLE_PATH:-}"
if [[ -z "$browser" ]]; then
  for chrome in google-chrome google-chrome-stable chromium chromium-browser; do
    if command -v "$chrome" >/dev/null; then browser=$(command -v "$chrome"); break; fi
  done
fi
if [[ -z "$browser" ]]; then
  shopt -s nullglob
  candidates=("$HOME"/.cache/ms-playwright/chromium-*/chrome-linux{,64}/chrome)
  for candidate in ${candidates[@]+"${candidates[@]}"}; do
    if [[ -x "$candidate" && ( -z "$browser" || "$candidate" -nt "$browser" ) ]]; then browser=$candidate; fi
  done
fi
args=(--headless --isolated --no-usage-statistics --no-performance-crux)
if [[ -n "$browser" ]]; then args+=(--executable-path "$browser"); fi
export CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS=1
exec "$forge_node" "$forge_mcp_entry" "${args[@]}" "$@"
