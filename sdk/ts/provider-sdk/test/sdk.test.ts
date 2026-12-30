import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import {
  admitRestoreInto,
  admitVerb,
  buildManifest,
  canonicalDigest,
  canonicalDigestOfText,
  canonicalizeText,
  constraintsRefuse,
  defineComputeProvider,
  deriveAttemptKey,
  ForgeAlchemyStateStore,
  ForgeBrokerFetch,
  formatCanonicalNumber,
  FoundResult,
  Net,
  OutcomeUnknown,
  Ran,
  Reason,
  Refusal,
  requireExitStatus,
  State,
  writeManifest,
  type ComputeInstance,
} from "../src/index.ts";
import { destinationToManifest } from "../src/manifest.ts";

describe("RFC 8785 canonical JSON and Forge digests", () => {
  test("matches every shared test vector in core/digest/testdata/digest-vectors.json", () => {
    const vectorsPath = resolve(import.meta.dir, "../../../../core/digest/testdata/digest-vectors.json");
    const vectors = JSON.parse(readFileSync(vectorsPath, "utf8")) as {
      documents: Array<{ name: string; input: string; canonical: string; digest: string }>;
      numbers: Array<{ bits: string; canonical: string }>;
      invalid: Array<{ name: string; input: string }>;
    };

    for (const doc of vectors.documents) {
      expect(canonicalizeText(doc.input), doc.name).toBe(doc.canonical);
      expect(canonicalDigestOfText(doc.input), doc.name).toBe(doc.digest);
    }

    for (const num of vectors.numbers) {
      const buf = Buffer.from(num.bits, "hex");
      const val = buf.readDoubleBE(0);
      expect(formatCanonicalNumber(val), num.bits).toBe(num.canonical);
    }

    for (const bad of vectors.invalid) {
      expect(() => canonicalizeText(bad.input), bad.name).toThrow();
    }
  });

  test("derives AttemptKey identically to forge-compute", () => {
    const key = deriveAttemptKey("op_test_123", 2);
    const want = createHash("sha256").update("forge-attempt:op_test_123:2").digest("hex").slice(0, 32);
    expect(key).toBe(want);
    expect(key.length).toBe(32);
  });
});

describe("manifest generation, verbs, and constraint checks", () => {
  test("rejects unpaired verbs and emits manifest matching Rust role shape", () => {
    expect(() =>
      defineComputeProvider({
        kind: "bad-pair",
        verbs: ["inventory", "allocate"],
        configSchema: { type: "object" },
        describe: {
          constraints: {
            architectures: ["amd64"],
            isolation: "container",
            persistence: "persistent",
            allocation: "allocate",
          },
        },
        configure: () => {
          throw new Error("unused");
        },
      }),
    ).toThrow("allocate and delete are served together");

    const app = defineComputeProvider({
      kind: "demo",
      package: { bundle: "sw-kind-demo", version: "0.2.0", publisher: "acme" },
      verbs: ["allocate", "delete", "start", "stop", "run", "capture", "restore"],
      configSchema: {
        type: "object",
        additionalProperties: false,
        properties: { arch: { type: "string" } },
      },
      describe: {
        constraints: {
          architectures: ["amd64", "arm64"],
          isolation: "vm",
          persistence: "persistent",
          max_memory_mib: 8192,
          allocation: "allocate",
        },
        narrowing: { architectures: "/arch" },
        destinations: [
          {
            kind: "https",
            name: "cloud",
            base: "https://api.example.test/",
            account: "DEMO_TOKEN",
            credential: { kind: "bearer" },
            methods: ["GET", "POST"],
            paths: ["/v1/"],
          },
          {
            kind: "https",
            name: "gcp",
            base: "https://compute.googleapis.com/",
            account: "gcloud",
            credential: { kind: "gcp_bearer" },
          },
        ],
        ready: ["api"],
        sealed: { pointers: ["/id"], pattern: "^c-[0-9]+$" },
        inFlight: 4,
      },
      configure: () => {
        throw new Error("unused");
      },
    });

    const dir = mkdtempSync(join(tmpdir(), "forge-ts-sdk-manifest-"));
    try {
      const gen = writeManifest(dir, app.spec);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const schemas = JSON.parse(readFileSync(join(dir, "schemas.json"), "utf8"));
      expect(manifest.host_protocol).toEqual({ min: 2, max: 2 });
      expect(manifest.provider.kind).toBe("demo");
      expect(manifest.provider.class).toBe("evidence_only");
      expect(manifest.provider.verbs).toEqual([
        "inventory",
        "allocate",
        "start",
        "stop",
        "run",
        "capture",
        "restore",
        "delete",
      ]);
      expect(manifest.destinations).toEqual([
        {
          name: "cloud",
          base: "https://api.example.test",
          account: "DEMO_TOKEN",
          credential: "bearer",
          methods: ["GET", "POST"],
          paths: ["/v1/"],
        },
        {
          name: "gcp",
          base: "https://compute.googleapis.com",
          account: "gcloud",
          credential: "gcp_bearer",
        },
      ]);
      expect(schemas[manifest.configuration]).toEqual(app.spec.configSchema);
      expect(gen.digest).toBe(canonicalDigest(manifest));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("destinationToManifest emits allowed_hosts and configurable_base additively", () => {
    expect(
      destinationToManifest({
        kind: "https",
        name: "plain",
        base: "https://api.example.test/",
        account: "TOKEN",
        credential: { kind: "bearer" },
        allowedHosts: [],
        configurableBase: false,
      }),
    ).toEqual({
      name: "plain",
      base: "https://api.example.test",
      account: "TOKEN",
      credential: "bearer",
    });

    expect(
      destinationToManifest({
        kind: "https",
        name: "modal",
        base: "https://forge-modal-bridge.modal.run",
        account: "MODAL_BRIDGE_TOKEN",
        credential: { kind: "bearer" },
        allowedHosts: ["*.modal.run"],
        configurableBase: true,
      }),
    ).toEqual({
      name: "modal",
      base: "https://forge-modal-bridge.modal.run",
      account: "MODAL_BRIDGE_TOKEN",
      credential: "bearer",
      allowed_hosts: ["*.modal.run"],
      configurable_base: true,
    });
  });

  test("verb state admission and constraint checks refuse invalid actions", () => {
    expect(() => admitVerb("capture", "vm-1", { kind: "listed", state: State.running() })).toThrow(Refusal);
    expect(() => admitVerb("allocate", "vm-1", { kind: "listed", state: State.stopped() })).toThrow(Refusal);
    expect(() =>
      admitRestoreInto({ in_place: { resource: "vm-1", generation: 1 } }, { kind: "unlisted" }),
    ).toThrow(Refusal);
    expect(
      constraintsRefuse(
        {
          architectures: ["amd64"],
          isolation: "vm",
          persistence: "persistent",
          max_memory_mib: 4096,
          allocation: "allocate",
        },
        { arch: "arm64" },
      ),
    ).toContain("architectures");
  });
});

describe("ForgeBrokerFetch over Unix domain socket", () => {
  test("routes HTTPS destination requests through broker Unix socket without Authorization header", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-ts-broker-"));
    const sockPath = join(dir, "broker.sock");
    let seenMethod = "";
    let seenUrl = "";
    let seenAuth: string | undefined;
    let seenBody = "";

    const server = http.createServer((req, res) => {
      seenMethod = req.method ?? "";
      seenUrl = req.url ?? "";
      seenAuth = req.headers.authorization;
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        seenBody = Buffer.concat(chunks).toString("utf8");
        res.writeHead(201, { "content-type": "application/json", "idempotent-replayed": "false" });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => server.listen(sockPath, resolve));
    try {
      const net = new Net(
        [
          {
            kind: "https",
            name: "cloud",
            base: "https://cloud.internal",
            account: "CLOUD_TOKEN",
            credential: { kind: "bearer" },
          },
        ],
        {},
        () => sockPath,
      );
      const brokerFetch = ForgeBrokerFetch(net, "cloud");
      const resp = await brokerFetch("https://cloud.internal/v1/machines?label=a=b", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer should-be-stripped",
          "idempotency-key": "k-1",
        },
        body: JSON.stringify({ name: "web-1" }),
      });
      expect(resp.status).toBe(201);
      expect(await resp.json()).toEqual({ ok: true });
      expect(seenMethod).toBe("POST");
      expect(seenUrl).toBe("/cloud/v1/machines?label=a=b");
      expect(seenAuth).toBeUndefined();
      expect(seenBody).toBe('{"name":"web-1"}');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("ForgeAlchemyStateStore", () => {
  test("performs atomic CRUD operations scoped per machine", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-ts-state-"));
    try {
      const store = new ForgeAlchemyStateStore({ rootDir: dir, scope: "gcp/int-8847" });
      await store.init();
      expect(await store.count()).toBe(0);
      await store.set("vm/primary", { id: "vm/primary", status: "created", output: { ip: "10.0.0.2" } });
      await store.set("disk/root", { id: "disk/root", status: "created" });
      expect(await store.count()).toBe(2);
      expect(await store.list()).toEqual(["disk/root", "vm/primary"]);
      expect((await store.get("vm/primary"))?.output).toEqual({ ip: "10.0.0.2" });
      await store.delete("disk/root");
      expect(await store.count()).toBe(1);
      expect(await store.get("disk/root")).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Protocol 2 stdio RPC transport", () => {
  test("handles hello, probe, instance.configure, inventory.observe, executor.run streaming, and lookup", async () => {
    const app = defineComputeProvider({
      kind: "echo",
      verbs: ["inventory", "run"],
      configSchema: {
        type: "object",
        additionalProperties: false,
        properties: { prefix: { type: "string" } },
      },
      describe: {
        constraints: {
          architectures: ["amd64"],
          isolation: "container",
          persistence: "persistent",
          allocation: "enroll",
        },
        ready: ["ping"],
      },
      configure(config: { prefix?: string }): ComputeInstance {
        const prefix = config.prefix ?? "";
        return {
          async list() {
            return {
              resources: [
                {
                  id: "m-1",
                  name: `${prefix}box`,
                  generation: 3,
                  state: State.running(),
                  platform: { os: "linux", arch: "amd64" },
                  actions: [],
                },
              ],
              coverage: [{ scope: "inventory", status: "checked", complete: true }],
            };
          },
          async run(_cx, req, output) {
            await output.stdout(`ran:${req.argv.join(",")}:${Buffer.from(req.stdin ?? []).toString("utf8")}`);
            await output.stderr("warn");
            return Ran.exited(0);
          },
          async lookup() {
            return FoundResult.absent("proof-should-become-unknown-for-run");
          },
          async checkReady(step) {
            return { holds: true, detail: `step ${step} ok` };
          },
        };
      },
    });

    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const received: Array<Record<string, unknown>> = [];
    let buf = "";
    serverToClient.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      while (buf.includes("\n")) {
        const idx = buf.indexOf("\n");
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        received.push(JSON.parse(line) as Record<string, unknown>);
      }
    });

    const serverDone = app.serve(clientToServer, serverToClient);
    const send = (msg: Record<string, unknown>) => {
      clientToServer.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n");
    };
    const waitForId = async (id: number): Promise<Record<string, unknown>> => {
      for (let i = 0; i < 100; i++) {
        const found = received.find((m) => m.id === id);
        if (found) return found;
        await Bun.sleep(5);
      }
      throw new Error(`timeout waiting for id ${id}`);
    };

    send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 }, broker: "/tmp/b.sock" } });
    const hello = await waitForId(1);
    expect((hello.result as Record<string, unknown>).bundle).toBe(app.manifest().digest);

    send({ id: 2, method: "probe", params: {} });
    expect((await waitForId(2)).result).toEqual({ ready: true });

    send({
      id: 3,
      method: "instance.configure",
      params: { instance: "e1", configuration: { prefix: "p-" } },
    });
    expect((await waitForId(3)).result).toEqual({});

    send({ id: 4, method: "inventory.observe", params: { instance: "e1", query: { names: [] } } });
    const inv = (await waitForId(4)).result as { resources: Array<{ name: string; state: string }> };
    expect(inv.resources[0]!.name).toBe("p-box");
    expect(inv.resources[0]!.state).toBe("running");

    const opKey = deriveAttemptKey("op_1", 0);
    send({
      id: 5,
      method: "executor.run",
      params: {
        instance: "e1",
        op: {
          attempt: { operation: "op_1", restart: 0, fence: 1 },
          key: opKey,
          daemon: { id: "d1" },
          capability: "machine.exec.v1",
        },
        request: {
          machine: "p-box",
          argv: ["echo", "hi"],
          dir: "home",
          timeout: "PT10S",
        },
        stdin: { inline: Buffer.from("in").toString("base64") },
      },
    });
    const runRes = await waitForId(5);
    expect(runRes.result).toEqual({ ran: { exit: 0, truncated: false } });
    const outputs = received.filter((m) => m.method === "stream.chunk");
    expect(outputs.length).toBe(2);
    expect(
      Buffer.from(((outputs[0]!.params as Record<string, unknown>).bytes as string), "base64").toString("utf8"),
    ).toBe("ran:echo,hi:in");

    send({
      id: 6,
      method: "lookup",
      params: {
        instance: "e1",
        at: {
          attempt: { operation: "op_1", restart: 0, fence: 1 },
          key: opKey,
          daemon: { id: "d1" },
          capability: "machine.exec.v1",
        },
        verb: "run",
        request: {
          machine: "p-box",
          argv: ["echo", "hi"],
          dir: "home",
          timeout: "PT10S",
        },
      },
    });
    const lookupRes = (await waitForId(6)).result as { kind: string };
    expect(lookupRes.kind).toBe("unknown");

    send({ id: 7, method: "ready.check", params: { instance: "e1", step: "ping" } });
    expect((await waitForId(7)).result).toEqual({ holds: true, detail: "step ping ok" });

    // Invalid config refused with SW_PROVIDER_CONFIGURATION
    send({
      id: 8,
      method: "instance.configure",
      params: { instance: "e2", configuration: { unknownKey: 123 } },
    });
    const badCfg = await waitForId(8);
    expect(((badCfg.error as Record<string, unknown>).data as Record<string, unknown>).reason).toBe(
      Reason.SW_PROVIDER_CONFIGURATION,
    );

    clientToServer.end();
    await serverDone;
  });

  test("handles back-to-back synchronous Writable callbacks without stalling writeChain", async () => {
    const app = defineComputeProvider({
      kind: "syncwrite",
      verbs: ["inventory"],
      configSchema: { type: "object" },
      describe: {
        constraints: {
          architectures: ["amd64"],
          isolation: "container",
          persistence: "persistent",
          allocation: "enroll",
        },
      },
      configure: () => ({
        async list() {
          return { resources: [], coverage: [{ scope: "inventory", status: "checked", complete: true }] };
        },
        async lookup() {
          return FoundResult.unknown("unused");
        },
      }),
    });

    const input = new PassThrough();
    const lines: string[] = [];
    const { Writable } = await import("node:stream");
    const syncOut = new Writable({
      write(chunk, _enc, cb) {
        lines.push(chunk.toString("utf8"));
        cb(); // Invoke callback synchronously before write() returns.
      },
    });

    const done = app.serve(input, syncOut);
    input.write(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } }) +
        "\n" +
        JSON.stringify({ jsonrpc: "2.0", id: 2, method: "probe", params: {} }) +
        "\n",
    );
    input.end();
    await done;
    expect(lines.length).toBe(2);
    expect((JSON.parse(lines[1]!) as { result: { ready: boolean } }).result.ready).toBe(true);
  });

  test("forwards the active RPC call ID on deps.http requests for unix destinations", async () => {
    const app = defineComputeProvider({
      kind: "unix-echo",
      verbs: ["inventory"],
      configSchema: {
        type: "object",
        additionalProperties: false,
        properties: { socket: { type: "string", minLength: 1 } },
      },
      describe: {
        constraints: {
          architectures: ["arm64"],
          isolation: "container",
          persistence: "ephemeral",
          allocation: "enroll",
        },
        destinations: [
          { kind: "unix", name: "bridge", pointer: "/socket", default: "/tmp/test-bridge.sock" },
        ],
      },
      configure(_cfg, setup): ComputeInstance {
        return {
          async list(cx) {
            const res = await setup.net.http("bridge", {
              method: "GET",
              path: "/v1/spaces",
              signal: cx.signal,
            });
            const data = res.json<{ names: string[] }>();
            return {
              resources: data.names.map((name) => ({
                id: `res_${name}`,
                name,
                generation: 1,
                state: State.running(),
                platform: { os: "linux", arch: "arm64" },
                actions: [],
              })),
              coverage: [{ scope: "inventory", status: "checked", complete: true }],
            };
          },
          async lookup() {
            return FoundResult.unknown("unused");
          },
        };
      },
    });

    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const received: Array<Record<string, unknown>> = [];
    const seenDepsHttp: Array<Record<string, unknown>> = [];
    let buf = "";
    serverToClient.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      while (buf.includes("\n")) {
        const idx = buf.indexOf("\n");
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        const msg = JSON.parse(line) as Record<string, unknown>;
        received.push(msg);
        if (msg.method === "deps.http" && typeof msg.id === "number") {
          seenDepsHttp.push(msg.params as Record<string, unknown>);
          const payload = Buffer.from(JSON.stringify({ names: ["tab-1"] }), "utf8").toString("base64");
          clientToServer.write(
            JSON.stringify({
              jsonrpc: "2.0",
              id: msg.id,
              result: { answered: { status: 200, headers: [["content-type", "application/json"]], body: payload } },
            }) + "\n",
          );
        }
      }
    });

    const serverDone = app.serve(clientToServer, serverToClient);
    const send = (msg: Record<string, unknown>) => {
      clientToServer.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n");
    };
    const waitForId = async (id: number): Promise<Record<string, unknown>> => {
      for (let i = 0; i < 100; i++) {
        const found = received.find((m) => m.id === id && ("result" in m || "error" in m));
        if (found) return found;
        await Bun.sleep(5);
      }
      throw new Error(`timeout waiting for id ${id}`);
    };

    send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await waitForId(1);
    send({ id: 2, method: "instance.configure", params: { instance: "u1", configuration: {} } });
    await waitForId(2);
    send({ id: 42, method: "inventory.observe", params: { instance: "u1", query: {} } });
    const inv = await waitForId(42);
    expect(inv.error).toBeUndefined();
    expect(seenDepsHttp.length).toBe(1);
    expect(seenDepsHttp[0]!.instance).toBe("u1");
    expect(seenDepsHttp[0]!.call).toBe(42);
    const resources = ((inv.result as Record<string, unknown>).resources as Array<Record<string, unknown>>);
    expect(resources.map((r) => r.name)).toEqual(["tab-1"]);

    clientToServer.end();
    await serverDone;
  });
});

describe("requireExitStatus", () => {
  test("accepts finite integer exit codes including 0 and non-zero", () => {
    expect(requireExitStatus(0, "test")).toBe(0);
    expect(requireExitStatus(1, "test")).toBe(1);
    expect(requireExitStatus(137, "test")).toBe(137);
    expect(requireExitStatus(255, "test")).toBe(255);
  });

  test("maps explicit POSIX signal numbers and names to 128 + signal", () => {
    expect(requireExitStatus(null, "test", { signal: 9 })).toBe(137);
    expect(requireExitStatus(undefined, "test", { signal: "SIGKILL" })).toBe(137);
    expect(requireExitStatus(null, "test", { signal: "TERM" })).toBe(143);
    expect(requireExitStatus(null, "test", { signal: "15" })).toBe(143);
  });

  test("throws OutcomeUnknown on null, undefined, NaN, Infinity, floats, strings, objects, and stream errors", () => {
    for (const bad of [null, undefined, NaN, Infinity, -Infinity, 3.7, "0", "3", true, {}, []]) {
      expect(() => requireExitStatus(bad, "test")).toThrow(OutcomeUnknown);
    }
    expect(() => requireExitStatus(0, "test", { error: "OOM killed" })).toThrow(OutcomeUnknown);
    expect(() => requireExitStatus(null, "test", { signal: "UNKNOWN_SIG" })).toThrow(OutcomeUnknown);
  });
});
