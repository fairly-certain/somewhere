import assert from "node:assert/strict";
import { copyFile, mkdir, mkdtemp, rm, stat, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { JsBoxlite } from "../bridge/node_modules/@boxlite-ai/boxlite/dist/index.js";
import type { Resource } from "../../../../sdk/ts/provider-sdk/src/index.ts";
import type { Receipt } from "../src/protocol.ts";

const directory = await mkdtemp("/tmp/sw-boxlite-conform-");
const state = join(directory, "state");
const socket = join(state, "boxlite.sock");
const bundle = join(directory, "bundle");
const root = join(import.meta.dir, "..");

await mkdir(state, {mode: 0o700});
await mkdir(bundle);
const env = {...process.env, XDG_DATA_HOME: join(directory, "xdg")};
const instance = "conform";
let bridge: ReturnType<typeof spawnBridge> | undefined;
let verified = false;

function spawnBridge() {
  return Bun.spawn([process.execPath, join(root, "bridge/main.ts"), state, instance], {
    env, stdout: "inherit", stderr: "inherit",
  });
}

async function startBridge() {
  const process = spawnBridge();
  bridge = process;
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (process.exitCode !== null) throw new Error(`BoxLite bridge exited with ${process.exitCode}`);
    const status = await stat(socket).catch(() => undefined);
    if (status?.isSocket()) {
      try {
        const response = await request("/v1/ready");
        if (response.ok) return;
      } catch {
        // An earlier bridge's socket is briefly visible after a crash.
      }
    }
    await Bun.sleep(25);
  }
  throw new Error("BoxLite bridge did not become ready");
}

function request(path: string, body?: unknown, scope = instance) {
  return fetch(`http://localhost${path}`, {
    unix: socket,
    signal: AbortSignal.timeout(90_000),
    headers: {"X-Sw-BoxLite-Instance": scope, "Content-Type": "application/json"},
    ...(body === undefined ? {} : {method: "POST", body: JSON.stringify(body)}),
  });
}

async function run(...argv: string[]) {
  const child = Bun.spawn(argv, {cwd: root, env, stdout: "inherit", stderr: "inherit"});
  assert.equal(await child.exited, 0, argv.join(" "));
}

try {
  await startBridge();
  assert.equal((await request("/v1/boxes", undefined, "another-instance")).status, 403);
  const create = {
    key: "9".repeat(32), fingerprint: "sha256:" + "1".repeat(64), target: "reply-lost",
    verb: "allocate", cpus: 1, memory_mib: 256, metadata: {},
  };
  const initial = await request("/v1/effects", create);
  assert.equal(initial.status, 200);
  const receipt = await initial.json() as Receipt;
  assert.equal(receipt.repeated, false);

  // The host-side bridge can crash independently of the provider process and still find the effect.
  bridge!.kill("SIGKILL");
  await bridge!.exited;
  await startBridge();
  const lookup = await request("/v1/lookup", create);
  assert.equal(lookup.status, 200);
  assert.deepEqual(await lookup.json(), {kind: "completed", receipt});
  const repeated = await request("/v1/effects", create);
  assert.equal(repeated.status, 200);
  assert.equal((await repeated.json() as Receipt).resource.id, receipt.resource.id);
  let attemptNumber = 0;
  let current = receipt.resource;
  async function lifecycle(verb: "start" | "stop") {
    const key = (++attemptNumber).toString(16).padStart(32, "0");
    const response = await request("/v1/effects", {
      key, fingerprint: "sha256:" + key.repeat(2), verb, target: receipt.resource.id,
      generation: current.generation,
    });
    assert.equal(response.status, 200);
    const next = (await response.json() as Receipt).resource;
    assert.ok(next.generation > current.generation, `BoxLite ${verb} must advance the generation`);
    current = next;
  }
  async function execute(script: string) {
    const response = await request("/v1/run", {
      key: (++attemptNumber).toString(16).padStart(32, "0"),
      target: receipt.resource.id, argv: ["sh", "-ec", script], cwd: "/root",
      env: {}, timeout_ms: 10_000,
    });
    assert.equal(response.status, 200);
    return response.json();
  }
  await lifecycle("start");
  const staleKey = (++attemptNumber).toString(16).padStart(32, "0");
  const staleStop = await request("/v1/effects", {
    key: staleKey, fingerprint: "sha256:" + staleKey.repeat(2), verb: "stop", target: receipt.resource.id,
    generation: receipt.resource.generation,
  });
  assert.equal(staleStop.status, 409);
  const rejected = await staleStop.json() as {reason: string};
  assert.equal(rejected.reason, "SW_PROVIDER_TARGET_CHANGED");
  assert.deepEqual(await execute("test ! -e /sys/class/net/eth0; echo persistent > marker; uname -s; echo error >&2; exit 17"),
    {kind: "exited", status: 17, stdout: "Linux\n", stderr: "error\n", truncated: false});
  await lifecycle("stop");
  await lifecycle("start");
  assert.deepEqual(await execute("cat marker"),
    {kind: "exited", status: 0, stdout: "persistent\n", stderr: "", truncated: false});
  await lifecycle("stop");

  // A source bundle exercises the trust tier that can declare Unix sockets.
  await copyFile(join(root, "package.json"), join(bundle, "package.json"));
  await symlink(join(root, "src"), join(bundle, "src"));
  await writeFile(join(bundle, "conform.yaml"), JSON.stringify({
    configuration: {socket},
    seeded: receipt.resource.name,
    no_partial: "the dedicated BoxLite bridge lists this instance's boxes in one read",
  }));
  await run("sw", "provider", "conform", bundle);
  const listed = await (await request("/v1/boxes")).json() as Resource[];
  const seeded = listed.find((resource) => resource.id === receipt.resource.id);
  assert.ok(seeded, "the seeded BoxLite box remains in inventory until exact deletion");
  const remove = await request("/v1/effects", {
    key: "8".repeat(32), fingerprint: "sha256:" + "2".repeat(64),
    target: receipt.resource.id, verb: "delete", generation: seeded.generation,
  });
  assert.equal(remove.status, 200);

  assert.deepEqual(await (await request("/v1/boxes")).json(), []);
  verified = true;
} finally {
  if (bridge?.exitCode === null) {
    bridge.kill("SIGTERM");
    await bridge.exited;
  }
  if (await stat(join(state, "boxes")).catch(() => undefined)) {
    // Cleanup is deliberately restricted to this run's dedicated native home.
    const runtime = new JsBoxlite({homeDir: join(state, "boxes")});
    try {
      const remaining = await runtime.listInfo();
      if (remaining.length) {
        const detail = `BoxLite left ${remaining.length} boxes; cleaned up in ${directory}`;
        for (const box of remaining) await runtime.remove(box.id, true);
        if (verified) {
          verified = false;
          throw new Error(detail);
        }
        console.error(detail);
      }
    } finally {
      await runtime.shutdown();
    }
  }
  if (verified) {
    const report = join(root, "target", "sw-conform");
    await mkdir(report, {recursive: true});
    await copyFile(join(bundle, "target", "sw-conform", "report.json"), join(report, "report.json"));
    await rm(directory, {recursive: true});
    console.log(`BoxLite conformance report: ${join(report, "report.json")}`);
  } else console.error(`BoxLite conformance evidence retained at ${directory}`);
}
