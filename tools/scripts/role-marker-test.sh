#!/usr/bin/env bash
# Exercise root-owned role files without granting tests access to host paths.
set -euo pipefail
umask 077
if [[ "$(uname -s)" != Linux ]]; then
  echo 'Linux root role component checks run on the Linux verification host.'
  exit 0
fi
docker info >/dev/null 2>&1 || { echo 'Linux root role component checks require a running Docker daemon.' >&2; exit 1; }
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo_root"
go_command="${GO:-go}"
stage="$(mktemp -d -t sw-role-test.XXXXXXXX)"
image=
cleanup() {
  if [[ -n "$image" ]]; then docker image rm "$image" >/dev/null 2>&1 || true; fi
  rm -rf -- "$stage"
}
trap cleanup EXIT
architecture="$("$go_command" env GOHOSTARCH)"
CGO_ENABLED=0 GOOS=linux GOARCH="$architecture" "$go_command" -C "$repo_root/clients/cli" test -c -o "$stage/role.test" ./pkg/role
CGO_ENABLED=0 GOOS=linux GOARCH="$architecture" "$go_command" -C "$repo_root/clients/cli" build -trimpath -o "$stage/somewhere" ./cmd/somewhere
CGO_ENABLED=0 GOOS=linux GOARCH="$architecture" "$go_command" -C "$repo_root/runtime" build -trimpath -o "$stage/sw-machined" ./cmd/sw-machined
mkdir "$stage/etc"
chmod 0755 "$stage/etc"
printf 'root:x:0:0:root:/tmp:/bin/false\n' >"$stage/etc/passwd"
printf 'root:x:0:\n' >"$stage/etc/group"
chmod 0644 "$stage/etc/passwd" "$stage/etc/group"
printf 'isolated-role-component\n' >"$stage/scope"
cat >"$stage/Dockerfile" <<DOCKERFILE
FROM scratch
LABEL sw.role-test="${stage##*/}"
COPY role.test /role.test
COPY somewhere /somewhere
COPY sw-machined /sw-machined
COPY scope /sw-role-component-test
COPY etc/ /etc/
ENTRYPOINT ["/role.test"]
DOCKERFILE
image="$(docker build --network none --quiet "$stage")"
docker run --rm --network none --user 0:0 --memory 512m --cpus 2 \
  --tmpfs /tmp:rw,nosuid,nodev,mode=1777 --env SOMEWHERE_ROLE_COMPONENT_TEST=1 \
  "$image" -test.v -test.timeout=60s
