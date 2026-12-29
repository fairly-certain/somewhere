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
cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
stage="$(mktemp -d -t sw-role-test.XXXXXXXX)"
image=
cleanup() {
  if [[ -n "$image" ]]; then docker image rm "$image" >/dev/null 2>&1 || true; fi
  rm -rf -- "$stage"
}
trap cleanup EXIT
role_bin="$(
  cargo test --locked --no-run -p sw-machined --test role_component --message-format=json \
    | python3 -c 'import json,sys
found = None
for line in sys.stdin:
    try: msg = json.loads(line)
    except Exception: continue
    if msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") == "role_component":
        exe = msg.get("executable")
        if exe:
            found = exe
if not found:
    sys.exit(1)
print(found)'
)"
install -m 0755 "$role_bin" "$stage/role.test"
cargo build --locked --profile gates -p sw-client-cli --bin somewhere -p sw-machined --bin sw-machined
install -m 0755 "$cargo_target_dir/gates/somewhere" "$stage/somewhere"
install -m 0755 "$cargo_target_dir/gates/sw-machined" "$stage/sw-machined"
mkdir -p "$stage/sysroot"
# Stage only the minimal host shared libraries required by the Rust binaries so the
# scratch container stays offline (--network none) and isolated from host paths.
copy_libs() {
  local bin="$1" line lib dest
  while IFS= read -r line; do
    lib="$(awk '{
      for (i = 1; i <= NF; i++) {
        if ($i == "=>" && $(i+1) ~ /^\//) { print $(i+1); exit }
        if ($i ~ /^\// && $i !~ /linux-vdso/) { print $i; exit }
      }
    }' <<<"$line")"
    [[ -n "$lib" && -e "$lib" ]] || continue
    dest="$stage/sysroot$lib"
    mkdir -p "$(dirname "$dest")"
    cp -L -- "$lib" "$dest"
    chmod 0755 "$dest"
  done < <(ldd "$bin" 2>/dev/null || true)
}
copy_libs "$stage/role.test"
copy_libs "$stage/somewhere"
copy_libs "$stage/sw-machined"
mkdir "$stage/etc"
chmod 0755 "$stage/etc"
printf 'root:x:0:0:root:/tmp:/bin/false\n' >"$stage/etc/passwd"
printf 'root:x:0:\n' >"$stage/etc/group"
chmod 0644 "$stage/etc/passwd" "$stage/etc/group"
printf 'isolated-role-component\n' >"$stage/scope"
cat >"$stage/Dockerfile" <<DOCKERFILE
FROM scratch
LABEL sw.role-test="${stage##*/}"
COPY sysroot/ /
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
  "$image" --nocapture --test-threads=1
