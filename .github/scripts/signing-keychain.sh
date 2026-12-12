#!/usr/bin/env bash
# The hosted Mac has no login identity. Use a disposable keychain for this job.
set -euo pipefail
keychain="${RUNNER_TEMP:?}/somewhere-signing.keychain-db"
if [[ "${1:-}" == cleanup ]]; then
  if [[ -f "$keychain" ]]; then security delete-keychain "$keychain"; fi
  exit 0
fi
: "${CERT:?missing APPLE_DEVELOPER_ID_CERT}" "${CERT_PASSWORD:?missing APPLE_DEVELOPER_ID_CERT_PASSWORD}"
: "${IDENTITY:?missing SOMEWHERE_CODESIGN_IDENTITY}"
[[ "$IDENTITY" != "-" ]] || { echo "::error::Release signing needs a stable identity"; exit 1; }
umask 077
cert="$(mktemp "$RUNNER_TEMP/signing.XXXXXX")"
trap 'rm -f -- "$cert"' EXIT
printf '%s' "$CERT" | base64 --decode > "$cert"
unset CERT
password="$(openssl rand -hex 32)"
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 7200 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$cert" -f pkcs12 -k "$keychain" -P "$CERT_PASSWORD" -T /usr/bin/codesign
unset CERT_PASSWORD
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null
security list-keychains -d user -s "$keychain"
security find-identity -v -p codesigning "$keychain" | grep -F -- "$IDENTITY" >/dev/null
