import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmod, copyFile, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { Resource } from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { IMAGE, INPUT_BYTES, OUTPUT_BYTES, type CommandResult, type Receipt } from "../src/protocol.ts";

process.umask(0o077);
assert.notEqual(process.getuid?.(), 0, "run conformance as a rootless Podman user");
const directory = await mkdtemp("/tmp/sw-podman-");
const state = join(directory, "state");
const bridgeDirectory = join(directory, "bridge");
const socket = join(bridgeDirectory, "podman-bridge.sock");
const engine = join(state, "engine.sock");
const api = join(state, "api.sock");
const bundle = join(directory, "bundle");
const root = join(import.meta.dir, "..");
const instance = "conform";
const conf = join(state, "containers.conf");
const env = {
  ...process.env, XDG_RUNTIME_DIR: join(state, "xdg"), XDG_DATA_HOME: join(directory, "xdg-data"),
  CONTAINERS_CONF_OVERRIDE: conf,
};
const podmanBin = process.env.PODMAN_BIN ?? "podman";
const podmanArgs = [podmanBin, "--remote=false", "--root", join(state, "graph"), "--runroot", join(state, "run"),
  "--tmpdir", join(state, "tmp"), "--volumepath", join(state, "volumes"), "--network-config-dir", join(state, "networks"),
  "--storage-driver=vfs", "--cgroup-manager=cgroupfs"];
const libpod = "/v5.7.0/libpod";
const exitDelaySeconds = 5;
let service: ReturnType<typeof spawn> | undefined;
let bridge: ReturnType<typeof spawn> | undefined;
let proxy: ReturnType<typeof Bun.serve> | undefined;
let releaseReply = () => {};
let verified = false;

for (const path of [env.XDG_RUNTIME_DIR, bridgeDirectory, bundle]) await mkdir(path, {recursive: true, mode: 0o700});
await writeFile(conf, `[engine]\nstatic_dir = ${JSON.stringify(join(state, "static"))}\nexit_command_delay = ${exitDelaySeconds}\n`);

function spawn(argv: string[]) {
  return Bun.spawn(argv, {cwd: root, env, stdout: "inherit", stderr: "inherit"});
}

async function stop(process: ReturnType<typeof spawn> | undefined, signal: "SIGTERM" | "SIGKILL" = "SIGTERM") {
  if (process?.exitCode === null) {
    process.kill(signal);
    await process.exited;
  }
}

async function ready(process: ReturnType<typeof spawn>, probe: () => Promise<boolean>) {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    assert.equal(process.exitCode, null, "runtime exited before startup");
    if (await probe().catch(() => false)) return;
    await Bun.sleep(25);
  }
  throw new Error("runtime did not become ready");
}

function native(path: string, method = "GET", socket = api, json?: unknown) {
  return fetch(`http://localhost${libpod}${path}`, {method, unix: socket, signal: AbortSignal.timeout(10_000),
    ...(json === undefined ? {} : {headers: {"Content-Type": "application/json"}, body: JSON.stringify(json)})});
}

async function startService(socket: string) {
  service = spawn([...podmanArgs, "--log-level=info", "system", "service", "--time", "0", `unix://${socket}`]);
  await ready(service, async () => (await native("/_ping", "GET", socket)).ok);
}

function request(path: string, json?: unknown, scope = instance) {
  return fetch(`http://localhost/v1/${path}`, {
    unix: socket, signal: AbortSignal.timeout(90_000),
    headers: {"X-Sw-Podman-Instance": scope, "Content-Type": "application/json"},
    ...(json === undefined ? {} : {method: "POST", body: JSON.stringify(json)}),
  });
}

async function startBridge() {
  bridge = spawn([process.execPath, join(root, "bridge/main.ts"), bridgeDirectory, instance, api]);
  await ready(bridge, async () => (await checked<{holds: boolean}>(await request("ready"), 200)).holds);
}

async function checked<T>(response: Pick<Response, "status" | "text">, status: number): Promise<T> {
  const data = await response.text();
  assert.equal(response.status, status, data);
  return JSON.parse(data) as T;
}

function effect(key: number, target: string, verb: string, generation?: number) {
  const hex = key.toString(16);
  return {key: hex.padStart(32, "0"), fingerprint: "sha256:" + hex.padStart(64, "0"), target, verb, generation};
}

async function exec(key: number, target: string, argv: string[], stdin?: Buffer, timeout_ms = 5000) {
  return checked<CommandResult>(await request("run", {
    ...effect(key, target, "run"), argv, cwd: "/tmp", env: {},
    stdin: stdin?.toString("base64"), timeout_ms,
  }), 200);
}

try {
  const policy = process.env.PODMAN_SIGNATURE_POLICY;
  assert.equal(await spawn([...podmanArgs, "pull", ...(policy ? ["--signature-policy", policy] : []), IMAGE]).exited, 0);
  await startService(engine);

  // Let the real Podman commit the allocation. Hold its 201 at the socket and
  // kill the bridge before it can record the native ID.
  let recordNativeCreate!: (id: string) => void;
  const nativeCreate = new Promise<string>((resolve) => { recordNativeCreate = resolve; });
  const heldReply = new Promise<void>((resolve) => { releaseReply = resolve; });
  proxy = Bun.serve({
    unix: api,
    async fetch(request) {
      const url = new URL(request.url);
      const response = await fetch(url, {
        unix: engine, method: request.method, headers: request.headers, body: request.body,
      });
      if (url.pathname === libpod + "/containers/create" && response.status === 201) {
        const {Id} = await checked<{Id: string}>(response.clone(), 201);
        recordNativeCreate(Id);
        await heldReply;
      }
      return response;
    },
  });
  await chmod(api, 0o600);
  await startBridge();
  assert.equal((await request("containers", undefined, "another-instance")).status, 403);
  const create = {...effect(1, "reply-lost", "allocate"), cpus: 1, memory_mib: 256, metadata: {qualification: "true"}};
  const lost = request("effects", create).then(() => false, () => true);
  const nativeId = await Promise.race([nativeCreate, Bun.sleep(8000).then(() => "")]);
  assert.match(nativeId, /^[a-f0-9]{64}$/, "the native service committed the create before the bridge crashed");
  await stop(bridge, "SIGKILL");
  assert.ok(await lost, "the calling side never got the create reply");
  releaseReply();
  await proxy.stop(true);
  proxy = undefined;

  // Move the real service onto the bridge's original endpoint using the same store.
  await stop(service);
  await rm(api, {force: true});
  await startService(api);
  await startBridge();
  const recovered = await checked<{kind: string; receipt: Receipt}>(await request("lookup", create), 200);
  assert.equal(recovered.kind, "completed");
  const initial = recovered.receipt.resource;
  assert.equal(initial.external_id, nativeId);
  assert.equal(initial.metadata?.qualification, "true");
  const replay = await checked<Receipt>(await request("effects", create), 200);
  assert.equal(replay.repeated, true);
  assert.deepEqual(replay.resource, initial);
  console.log("PASS native create reply lost, bridge and Libpod restarted, one exact ID recovered and replayed");

  const owned = await checked<{Config: {Labels: Record<string, string>}}>(await native(`/containers/${nativeId}/json`), 200);
  const foreign = await checked<{Id: string}>(await native("/containers/create", "POST", api, {
    name: "foreign-container", image: IMAGE, netns: {nsmode: "none"}, labels: owned.Config.Labels,
  }), 201);
  assert.deepEqual(await checked<Resource[]>(await request("containers"), 200), [initial]);
  for (const verb of ["start", "delete"]) {
    const refusal = await checked<{reason: string}>(await request("effects",
      effect(2, `res_podman_${foreign.Id}`, verb, initial.generation)), 404);
    assert.equal(refusal.reason, "SW_PROVIDER_TARGET_ABSENT");
  }
  assert.equal((await native(`/containers/${foreign.Id}/json`)).status, 200);
  assert.equal((await native(`/containers/${foreign.Id}?force=false`, "DELETE")).status, 200);
  console.log("PASS inventory and mutation reject an unowned full ID with copied Podman labels");

  let resource = initial;
  async function lifecycle(key: number, verb: "start" | "stop") {
    const old = resource;
    const receipt = await checked<Receipt>(await request("effects", effect(key, old.id, verb, old.generation)), 200);
    resource = receipt.resource;
    assert.equal(resource.id, old.id);
    assert.equal(resource.state.kind, verb === "start" ? "running" : "stopped");
    assert.ok(resource.generation > old.generation);
  }

  await lifecycle(3, "start");
  const payload = Buffer.alloc(INPUT_BYTES);
  for (let i = 0; i < payload.length; i++) payload[i] = i % 256;
  const checksum = createHash("sha256").update(payload).digest("hex");
  const binary = await exec(4, resource.id, ["sh", "-c", "cat > marker; sha256sum marker; printf error >&2; exit 7"], payload);
  assert.equal(binary.kind, "exited");
  assert.equal(binary.status, 7);
  assert.equal(Buffer.from(binary.stdout, "base64").toString(), `${checksum}  marker\n`);
  assert.equal(Buffer.from(binary.stderr, "base64").toString(), "error");
  assert.equal(binary.truncated, false);
  assert.equal((await request("run", {
    ...effect(4, resource.id, "run"), argv: ["rm", "marker"], cwd: "/tmp", env: {}, timeout_ms: 5000,
  })).status, 502);
  const capped = await exec(5, resource.id, ["sh", "-c",
    `head -c ${OUTPUT_BYTES + 999} /dev/zero; head -c ${OUTPUT_BYTES + 999} /dev/zero >&2`]);
  assert.equal(capped.kind, "exited");
  assert.equal(capped.status, 0);
  assert.equal(capped.truncated, true);
  assert.deepEqual(Buffer.from(capped.stdout, "base64"), Buffer.alloc(OUTPUT_BYTES));
  assert.deepEqual(Buffer.from(capped.stderr, "base64"), Buffer.alloc(OUTPUT_BYTES));
  const deadline = await exec(6, resource.id, ["sleep", "15"], undefined, 100);
  assert.equal(deadline.kind, "exited");
  assert.equal(deadline.status, 137);
  const containment = await exec(7, resource.id, ["sh", "-c",
    "id -u; ls /sys/class/net; grep -E '^(NoNewPrivs|Seccomp|CapEff):' /proc/self/status"]);
  assert.equal(containment.kind, "exited");
  assert.equal(containment.status, 0);
  const check = Buffer.from(containment.stdout, "base64").toString();
  assert.match(check, /^65534\nlo\n/);
  assert.match(check, /^NoNewPrivs:\s+1$/m);
  assert.match(check, /^Seccomp:\s+2$/m);
  assert.match(check, /^CapEff:\s+0+$/m);
  console.log("PASS native batch exec: 512 KiB binary stdin, separate output caps, exact exit, deadline and containment");

  await stop(bridge);
  await stop(service);
  await startService(api);
  await startBridge();
  const afterRestart = await checked<Resource[]>(await request("containers"), 200);
  assert.deepEqual(afterRestart, [resource]);
  const restarted = await exec(14, resource.id, ["sha256sum", "marker"]);
  assert.equal(restarted.kind, "exited");
  assert.equal(Buffer.from(restarted.stdout, "base64").toString(), `${checksum}  marker\n`);
  console.log("PASS running container, generation and marker survive a bridge and Libpod service restart");

  await lifecycle(8, "stop");
  await lifecycle(9, "start");
  const after = await exec(10, resource.id, ["sha256sum", "marker"]);
  assert.equal(after.kind, "exited");
  assert.equal(Buffer.from(after.stdout, "base64").toString(), `${checksum}  marker\n`);
  await lifecycle(11, "stop");
  assert.ok(resource.generation > initial.generation);
  const stale = await checked<{reason: string}>(await request("effects",
    effect(12, initial.id, "delete", initial.generation)), 409);
  assert.equal(stale.reason, "SW_PROVIDER_TARGET_CHANGED");
  console.log("PASS disk marker survives stop and wake, stale generation cannot delete the container");

  await copyFile(join(root, "package.json"), join(bundle, "package.json"));
  await symlink(join(root, "src"), join(bundle, "src"));
  await writeFile(join(bundle, "conform.yaml"), JSON.stringify({
    configuration: {socket},
    seeded: resource.name,
    no_partial: "the bridge returns a whole instance inventory or reports it unavailable",
  }));
  assert.equal(await spawn(["sw", "provider", "conform", bundle]).exited, 0, "Somewhere provider conformance");
  const listed = await checked<Resource[]>(await request("containers"), 200);
  assert.equal(listed.length, 1, "conformance left only the seeded container");
  const exact = listed[0]!;
  assert.equal(exact.id, initial.id);
  const deletion = effect(13, exact.id, "delete", exact.generation);
  assert.equal((await request("effects", deletion)).status, 200);
  assert.equal((await native(`/containers/${nativeId}/json`)).status, 404);
  assert.equal((await checked<{kind: string}>(await request("lookup", deletion), 200)).kind, "completed");
  assert.deepEqual(await checked<Resource[]>(await request("containers"), 200), []);
  assert.deepEqual(await checked<unknown[]>(await native("/containers/json?all=true"), 200), []);
  console.log("PASS exact deletion, tombstone lookup and zero remaining native containers");

  const report = join(root, "target", "sw-conform");
  await mkdir(report, {recursive: true});
  await copyFile(join(bundle, "target", "sw-conform", "report.json"), join(report, "report.json"));
  console.log(`Podman conformance report: ${join(report, "report.json")}`);
  verified = true;
} finally {
  releaseReply();
  await stop(bridge, "SIGKILL");
  await proxy?.stop(true);
  await stop(service);
  // Let any scheduled exec cleanup finish while its private store still exists.
  if (service) await Bun.sleep(exitDelaySeconds * 1000);
  // Both the store and XDG_RUNTIME_DIR belong to this test. Retire the rootless
  // pause process after the last operation that can join its namespace.
  const cleanup = verified
    ? await spawn([...podmanArgs, "unshare", "rm", "-rf", join(state, "graph"), join(state, "run")]).exited
    : await spawn([...podmanArgs, "rm", "-f", "--all"]).exited;
  const retired = await spawn([...podmanArgs, "system", "migrate"]).exited;
  if (verified && cleanup === 0 && retired === 0) {
    await rm(directory, {recursive: true, force: true});
  } else {
    console.error(`Podman evidence retained at ${directory}`);
    if (verified) assert.fail(`Podman cleanup exited ${cleanup}, pause process retirement exited ${retired}`);
  }
}
