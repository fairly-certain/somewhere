#!/usr/bin/env bash
# Local mail capture only: no SMTP relay, forwarding configuration or real credentials.
set -euo pipefail
image='ghcr.io/axllent/mailpit@sha256:98b916bd3c8d61f7633a52d3ea2f58d00620cb01ca57ab59edde68c347a95365' # v1.31.1, amd64 + arm64
name='forge-mailpit'
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
owner_template='{{ index .Config.Labels "dev.fairlycertain.somewhere" }}'
action="${1:-status}"
# Readiness polling bounds; overridable so tests can exercise the failure path
# without waiting out the real 40-second budget.
ready_attempts="${MAILPIT_READY_ATTEMPTS:-40}"
ready_delay="${MAILPIT_READY_DELAY:-1}"

case "$action" in
  install)
    # A base bakes the pinned image (provision.sh base, images step); pull only what is missing.
    sudo -n podman image exists "$image" || sudo -n podman pull "$image"
    if sudo -n podman container exists "$name"; then
      owner="$(sudo -n podman inspect --format "$owner_template" "$name")"
      if [[ "$owner" != 'mailpit' ]]; then
        echo 'Existing container is not owned by Forge; refusing to change it' >&2
        exit 1
      fi
      existing_image="$(sudo -n podman inspect --format '{{.ImageName}}' "$name")"
      if [[ "$existing_image" != "$image" ]]; then
        echo 'Existing Mailpit image differs; coordinate replacement and preserve any needed messages first' >&2
        exit 1
      fi
    else
      sudo -n podman create --pull=never --name "$name" --label dev.fairlycertain.somewhere=mailpit \
        -p 0.0.0.0:8025:8025 -p 127.0.0.1:1025:1025 \
        --memory 256m --cpus 1 --cap-drop ALL --security-opt no-new-privileges \
        -e MP_MAX_MESSAGES=500 -e MP_MAX_MESSAGE_SIZE=10 \
        -e MP_DISABLE_VERSION_CHECK=true -e MP_SMTP_DISABLE_RDNS=true \
        -e MP_BLOCK_REMOTE_CSS_AND_FONTS=true "$image"
    fi
    sudo -n install -m 644 "$here/mailpit.service" /etc/systemd/system/forge-mailpit.service
    sudo -n systemctl daemon-reload
    sudo -n systemctl enable --now forge-mailpit.service
    # Each readiness check must be able to fail without ending the script: a
    # container still starting makes podman inspect and the HTTP probe fail for
    # the first few seconds. Under `set -e` a bare assignment from a failing
    # command substitution exited here instead, skipping the diagnostic below.
    #
    # podman's and curl's own stderr is captured rather than shown per attempt,
    # which would print the same line up to 40 times. Both the first and the
    # last distinct failure are reported: the first is usually the informative
    # one (a port conflict, a missing image), while the last says how it ended.
    first_error=''
    last_error='no readiness attempt completed'
    for ((attempt=1; attempt<="$ready_attempts"; attempt++)); do
      if ! running="$(sudo -n podman inspect --format '{{.State.Running}}' "$name" 2>&1)"; then
        last_error="podman inspect failed: $running"
      elif [[ "$running" != true ]]; then
        last_error="container state Running=$running"
      elif ! probe="$(curl -fsS --max-time 1 http://127.0.0.1:8025/readyz 2>&1)"; then
        last_error="inbox readiness probe on 127.0.0.1:8025 failed: $probe"
      else
        exit 0
      fi
      [ -n "$first_error" ] || first_error="$last_error"
      sleep "$ready_delay"
    done
    printf 'Mailpit did not become ready after %s attempts: %s\n' "$ready_attempts" "$last_error" >&2
    if [[ "$first_error" != "$last_error" ]]; then
      printf 'First failure was: %s\n' "$first_error" >&2
    fi
    printf 'Inspect it with: %s status, then %s logs (port 8025 or 1025 may be taken)\n' "$0" "$0" >&2
    exit 1
    ;;
  start|stop|status) sudo -n systemctl "$action" forge-mailpit.service ;;
  logs) sudo -n journalctl -u forge-mailpit.service -n 100 --no-pager ;;
  *) echo 'usage: mailpit.sh install|start|stop|status|logs' >&2; exit 2 ;;
esac
