import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import {
  buildForgeMetadata,
  commentMatchesVmName,
  daemonIdentityIds,
  defaultLookupByAttempt,
  defineComputeProvider,
  deriveAccountScope,
  deriveAttemptKey,
  extractOwnerDaemonId,
  fetchOperationState,
  fetchWithEtag,
  SW_META_ACCOUNT_SCOPE,
  SW_META_ATTEMPT,
  SW_META_INSTANCE,
  SW_META_LEASE_UNTIL,
  SW_META_MANAGED,
  SW_META_OWNER_DAEMON,
  SW_META_REAP_ACTION,
  formatBenchmarkNote,
  inventoryPageToWire,
  isOwnedMachine,
  Net,
  readBenchmarkNote,
  Reason,
  Refusal,
  resourceToWire,
  scopeCapture,
  shellQuote,
  sleepAbortable,
  State,
  unscopeCapture,
  unscopeCaptureOrRefuse,
  type AllocateContext,
  type AllocateRequest,
  type ComputeInstance,
  type InventoryPage,
  type InventoryQuery,
  type LookupContext,
  type ProviderEconomics,
  type Resource,
  type WatchEvent,
} from "../src/index.ts";

function makeResource(overrides: Partial<Resource> = {}): Resource {
  return {
    id: "vm-1",
    name: "box-1",
    generation: 1,
    state: State.running(),
    platform: { os: "linux", arch: "amd64" },
    actions: ["start", "stop"],
    ...overrides,
  };
}

function makeLookupCtx(key: string): LookupContext {
  return {
    attempt: { operation: "op_lookup", restart: 0, fence: 1 },
    key,
    daemon: { id: "daemon-alpha" },
    capability: "machine.create.v1",
    signal: new AbortController().signal,
  };
}

function createRpcHarness() {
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
  const send = (msg: Record<string, unknown>) => {
    clientToServer.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n");
  };
  const waitForId = async (id: number): Promise<Record<string, unknown>> => {
    for (let i = 0; i < 200; i++) {
      const found = received.find((m) => m.id === id);
      if (found) return found;
      await Bun.sleep(5);
    }
    throw new Error(`timeout waiting for response id=${id}`);
  };
  const waitForNotice = async (method: string): Promise<Record<string, unknown>> => {
    for (let i = 0; i < 200; i++) {
      const found = received.find((m) => m.method === method);
      if (found) return found;
      await Bun.sleep(5);
    }
    throw new Error(`timeout waiting for notice method=${method}`);
  };
  return { clientToServer, serverToClient, received, send, waitForId, waitForNotice };
}

describe("Canonical metadata, TTL stamping, and wire serialization", () => {
  test("buildForgeMetadata stamps all canonical keys and prevents spoofing", () => {
    const scope = deriveAccountScope("boat", "acct-42");
    const meta = buildForgeMetadata({
      attemptKey: "attempt-abc",
      instanceId: "boat-dev",
      daemon: { id: "daemon-1", earlier: ["daemon-0"] },
      accountScope: scope,
      leaseUntil: "2026-12-01T12:00:00Z",
      reapAction: "delete",
      requestMetadata: {
        "forge.ticket": "INT-9001",
        "sw.managed": "false",
        "sw.instance": "hijacked",
      },
    });

    expect(meta[SW_META_MANAGED]).toBe("true");
    expect(meta[SW_META_ATTEMPT]).toBe("attempt-abc");
    expect(meta[SW_META_OWNER_DAEMON]).toBe("daemon-1");
    expect(meta[SW_META_ACCOUNT_SCOPE]).toBe(scope);
    expect(meta[SW_META_LEASE_UNTIL]).toBe("2026-12-01T12:00:00Z");
    expect(meta[SW_META_REAP_ACTION]).toBe("delete");
    expect(meta[SW_META_INSTANCE]).toBe("boat-dev");
    expect(meta["forge.ticket"]).toBe("INT-9001");
    expect(Object.isFrozen(meta)).toBe(true);

    // Defaults: reap_action = "stop", optional fields omitted when absent.
    const minimal = buildForgeMetadata({
      attemptKey: "attempt-xyz",
      instanceId: "exe-main",
    });
    expect(minimal[SW_META_REAP_ACTION]).toBe("stop");
    expect(minimal[SW_META_OWNER_DAEMON]).toBeUndefined();
    expect(minimal[SW_META_ACCOUNT_SCOPE]).toBeUndefined();
    expect(minimal[SW_META_LEASE_UNTIL]).toBeUndefined();

    expect(extractOwnerDaemonId({ id: "d-2", earlier: ["d-1"] })).toBe("d-2");
    expect(daemonIdentityIds({ id: "d-2", earlier: ["d-1", "d-0", "d-1"] })).toEqual([
      "d-2",
      "d-1",
      "d-0",
    ]);
  });

  test("resourceToWire omits absent or empty metadata and sorts non-empty metadata keys", () => {
    const withoutMeta = resourceToWire(makeResource());
    expect("metadata" in withoutMeta).toBe(false);

    const emptyMeta = resourceToWire(makeResource({ metadata: {} }));
    expect("metadata" in emptyMeta).toBe(false);

    const withMeta = resourceToWire(
      makeResource({ metadata: { "z.key": "2", "a.key": "1", [SW_META_MANAGED]: "true" } }),
    );
    expect(withMeta.metadata).toEqual({
      "a.key": "1",
      [SW_META_MANAGED]: "true",
      "z.key": "2",
    });
    expect(Object.keys(withMeta.metadata as Record<string, unknown>)).toEqual([
      "a.key",
      SW_META_MANAGED,
      "z.key",
    ]);
  });

  test("Protocol2Server stamps cx.metadata, cx.ttlSeconds, and caches account_scope across allocate & economics", async () => {
    let identityCalls = 0;
    const seenAllocations: Array<{ cx: AllocateContext; req: AllocateRequest }> = [];

    const app = defineComputeProvider({
      kind: "cloudx",
      verbs: ["inventory", "allocate", "delete"],
      defaultTtlSeconds: 7200,
      configSchema: {
        type: "object",
        properties: { overrideTtl: { type: "number" } },
      },
      describe: {
        constraints: {
          architectures: ["amd64"],
          isolation: "vm",
          persistence: "persistent",
          allocation: "allocate",
        },
        economics: true,
      },
      configure(config: { overrideTtl?: number }): ComputeInstance {
        return {
          defaultTtlSeconds: config.overrideTtl,
          async list() {
            return {
              resources: [],
              coverage: [{ scope: "inventory", status: "checked", complete: true }],
            };
          },
          async accountIdentity() {
            identityCalls++;
            return { kind: "cloudx", accountId: "org_secret_id_98765" };
          },
          async allocate(cx, request) {
            seenAllocations.push({ cx, req: request });
            return {
              action: "create",
              resource: makeResource({
                name: request.name ?? "auto",
                metadata: { ...cx.metadata },
              }),
              repeated: false,
              native: { ttl: cx.ttlSeconds ?? null },
            };
          },
          async economics(): Promise<ProviderEconomics> {
            return {
              currency: "USD",
              billing_model: "payg",
              source: "provider_default",
              tiers: [],
              server_ttl_exempt: false,
            };
          },
        };
      },
    });

    const rpc = createRpcHarness();
    const serverDone = app.serve(rpc.clientToServer, rpc.serverToClient);

    rpc.send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await rpc.waitForId(1);

    // Instance 1 uses spec-level defaultTtlSeconds (7200)
    rpc.send({ id: 2, method: "instance.configure", params: { instance: "cx-1", configuration: {} } });
    await rpc.waitForId(2);

    // Instance 2 overrides with instance-level defaultTtlSeconds (3600)
    rpc.send({
      id: 3,
      method: "instance.configure",
      params: { instance: "cx-2", configuration: { overrideTtl: 3600 } },
    });
    await rpc.waitForId(3);

    const expectedScope = deriveAccountScope("cloudx", "org_secret_id_98765");

    // 1. Allocate on cx-1 without ttl_seconds -> gets spec default 7200 + canonical metadata + account_scope
    const key1 = deriveAttemptKey("op_alloc_1", 0);
    rpc.send({
      id: 4,
      method: "allocator.apply",
      params: {
        instance: "cx-1",
        op: {
          attempt: { operation: "op_alloc_1", restart: 0, fence: 1 },
          key: key1,
          daemon: { id: "daemon-eu-1" },
          capability: "machine.create.v1",
        },
        request: {
          create: {
            name: "web-1",
            spec: { arch: "amd64" },
            metadata: { "custom.owner": "alice" },
            reap_action: "delete",
            lease_until: "2026-11-27T00:00:00Z",
          },
        },
      },
    });
    const alloc1 = await rpc.waitForId(4);
    expect(alloc1.error).toBeUndefined();
    expect(seenAllocations[0]!.cx.ttlSeconds).toBe(7200);
    expect(seenAllocations[0]!.cx.metadata).toEqual({
      "custom.owner": "alice",
      [SW_META_MANAGED]: "true",
      [SW_META_ATTEMPT]: key1,
      [SW_META_OWNER_DAEMON]: "daemon-eu-1",
      [SW_META_ACCOUNT_SCOPE]: expectedScope,
      [SW_META_LEASE_UNTIL]: "2026-11-27T00:00:00Z",
      [SW_META_REAP_ACTION]: "delete",
      [SW_META_INSTANCE]: "cx-1",
    });

    // Wire response resource carries metadata
    const wireRes1 = (alloc1.result as { resource: { metadata?: Record<string, string> } }).resource;
    expect(wireRes1.metadata?.[SW_META_ATTEMPT]).toBe(key1);
    expect(wireRes1.metadata?.[SW_META_ACCOUNT_SCOPE]).toBe(expectedScope);

    // 2. economics.observe on cx-1 reuses cached account_scope without calling accountIdentity again
    rpc.send({ id: 5, method: "economics.observe", params: { instance: "cx-1" } });
    const econ1 = (await rpc.waitForId(5)).result as ProviderEconomics;
    expect(econ1.account_scope).toBe(expectedScope);
    expect(econ1.server_ttl_exempt).toBe(false);
    expect(identityCalls).toBe(1);

    // 3. Allocate on cx-2 with no req.ttl_seconds gets instance default 3600; with req.ttl_seconds=900 gets 900
    const key2 = deriveAttemptKey("op_alloc_2", 0);
    rpc.send({
      id: 6,
      method: "allocator.apply",
      params: {
        instance: "cx-2",
        op: {
          attempt: { operation: "op_alloc_2", restart: 0, fence: 1 },
          key: key2,
          daemon: { id: "daemon-eu-1" },
          capability: "machine.create.v1",
        },
        request: { create: { name: "web-2", spec: {} } },
      },
    });
    await rpc.waitForId(6);
    expect(seenAllocations[1]!.cx.ttlSeconds).toBe(3600);
    expect(seenAllocations[1]!.cx.metadata[SW_META_REAP_ACTION]).toBe("stop");

    const key3 = deriveAttemptKey("op_alloc_3", 0);
    rpc.send({
      id: 7,
      method: "allocator.apply",
      params: {
        instance: "cx-2",
        op: {
          attempt: { operation: "op_alloc_3", restart: 0, fence: 1 },
          key: key3,
          daemon: { id: "daemon-eu-1" },
          capability: "machine.create.v1",
        },
        request: { create: { name: "web-3", spec: {}, ttl_seconds: 900 } },
      },
    });
    await rpc.waitForId(7);
    expect(seenAllocations[2]!.cx.ttlSeconds).toBe(900);

    rpc.clientToServer.end();
    await serverDone;
  });
});

describe("Unified ownership and snapshot-inherited comment safety", () => {
  test("matches canonical label ownership and rejects wrong instance, daemon, scope, or unmanaged", () => {
    const scope = deriveAccountScope("boat", "acct-1");
    expect(
      isOwnedMachine(
        {
          name: "vm-1",
          metadata: {
            [SW_META_MANAGED]: "true",
            [SW_META_INSTANCE]: "boat-dev",
            [SW_META_OWNER_DAEMON]: "daemon-1",
            [SW_META_ACCOUNT_SCOPE]: scope,
          },
        },
        { instanceId: "boat-dev", ownerDaemonId: ["daemon-2", "daemon-1"], accountScope: scope },
      ),
    ).toBe(true);

    // Underscore-normalized cloud labels (e.g. GCP) also match
    expect(
      isOwnedMachine(
        {
          name: "vm-gcp",
          metadata: {
            sw_managed: "true",
            sw_instance: "gcp-eu",
          },
        },
        { instanceId: "gcp-eu" },
      ),
    ).toBe(true);

    // Different instance must NOT fall back to allowedTags or namePrefixes
    expect(
      isOwnedMachine(
        {
          name: "fg-boat-vm-2",
          metadata: {
            [SW_META_MANAGED]: "true",
            [SW_META_INSTANCE]: "other-instance",
          },
          tags: ["forge-boat"],
        },
        { instanceId: "boat-dev", allowedTags: ["forge-boat"], namePrefixes: ["fg-boat-"] },
      ),
    ).toBe(false);

    // Different owner daemon rejected
    expect(
      isOwnedMachine(
        {
          name: "vm-3",
          metadata: {
            [SW_META_MANAGED]: "true",
            [SW_META_INSTANCE]: "boat-dev",
            [SW_META_OWNER_DAEMON]: "other-daemon",
          },
        },
        { instanceId: "boat-dev", ownerDaemonId: "daemon-1" },
      ),
    ).toBe(false);

    // Explicit sw.managed=false rejected even when prefix matches
    expect(
      isOwnedMachine(
        {
          name: "fg-boat-manual",
          metadata: { [SW_META_MANAGED]: "false" },
        },
        { instanceId: "boat-dev", namePrefixes: ["fg-boat-"] },
      ),
    ).toBe(false);
  });

  test("guards against snapshot-inherited comments whose recorded name belongs to another VM", () => {
    const normalize = (s: string) => s.toLowerCase().replace(/[^a-z0-9-]/g, "-");

    expect(
      commentMatchesVmName({
        recordedName: "fgsnap-exe-base",
        actualName: "int-9001-worker",
        normalize,
      }),
    ).toBe(false);

    expect(
      commentMatchesVmName({
        recordedName: "INT_9001_Worker",
        actualName: "int-9001-worker",
        normalize,
      }),
    ).toBe(true);

    // Stale comment inherited from snapshot: must NOT prove ownership on its own
    expect(
      isOwnedMachine(
        {
          name: "foreign-clone",
          commentMetadata: {
            instance: "exe-main",
            recordedName: "fgsnap-exe-base",
          },
        },
        { instanceId: "exe-main", normalizeName: normalize },
      ),
    ).toBe(false);

    // Stale comment inherited from another instance's snapshot does NOT block valid tag fallback
    expect(
      isOwnedMachine(
        {
          name: "worker-clone",
          tags: ["forge-exe-main"],
          commentMetadata: {
            instance: "other-instance",
            recordedName: "fgsnap-other-base",
          },
        },
        {
          instanceId: "exe-main",
          allowedTags: ["forge-exe-main"],
          normalizeName: normalize,
        },
      ),
    ).toBe(true);

    // Non-stale comment matching VM name for a DIFFERENT instance is rejected even with matching tag
    expect(
      isOwnedMachine(
        {
          name: "worker-other",
          tags: ["shared-tag"],
          commentMetadata: {
            instance: "exe-other",
            recordedName: "worker-other",
          },
        },
        { instanceId: "exe-main", allowedTags: ["shared-tag"] },
      ),
    ).toBe(false);
  });

  test("supports tag-scoped key fallback, exclusions, and rejects foreign VMs", () => {
    expect(
      isOwnedMachine(
        { name: "scoped-vm-1", tags: ["team-forge-tag"] },
        { instanceId: "exe-1", allowedTags: ["team-forge-tag"] },
      ),
    ).toBe(true);

    expect(
      isOwnedMachine(
        { name: "created-in-session" },
        { instanceId: "exe-1", knownOwnedIds: new Set(["created-in-session"]) },
      ),
    ).toBe(true);

    // Snapshot VMs are always excluded
    expect(
      isOwnedMachine(
        { name: "fgsnap-exe-1-abc", tags: ["team-forge-tag"] },
        { instanceId: "exe-1", allowedTags: ["team-forge-tag"], excludeNamePrefixes: ["fgsnap-"] },
      ),
    ).toBe(false);

    // Foreign VM rejected
    expect(
      isOwnedMachine(
        { name: "prod-database", metadata: { env: "prod" }, tags: ["production"] },
        { instanceId: "boat", allowedTags: ["forge-boat"], namePrefixes: ["fg-boat-"] },
      ),
    ).toBe(false);
  });
});

describe("Default lookup() backed by inventory() + forge.attempt", () => {
  test("resolves allocate (filtered + fallback full list + absent + incomplete)", async () => {
    const key = deriveAttemptKey("op_create", 0);
    const seenQueries: InventoryQuery[] = [];
    let resources: Resource[] = [
      makeResource({
        id: "sbx-99",
        name: "renamed-by-provider",
        metadata: { [SW_META_MANAGED]: "true", [SW_META_ATTEMPT]: key },
      }),
    ];
    let complete = true;

    const inst: Pick<ComputeInstance, "list"> = {
      async list(_cx, query): Promise<InventoryPage> {
        seenQueries.push(query);
        const filtered =
          query.names.length > 0
            ? resources.filter((r) => query.names.includes(r.name))
            : resources;
        return {
          resources: filtered,
          coverage: [{ scope: "inventory", status: complete ? "checked" : "unavailable", complete }],
        };
      },
    };

    // Filtered query for "req-name" returns empty -> falls back to full list -> matches forge.attempt
    const found = await defaultLookupByAttempt(inst, makeLookupCtx(key), {
      verb: "allocate",
      request: { name: "req-name", spec: {} },
    });
    expect(seenQueries).toEqual([{ names: ["req-name"] }, { names: [] }]);
    expect(found.kind).toBe("completed");
    if (found.kind === "completed" && found.done.kind === "allocated") {
      expect(found.done.receipt.resource.id).toBe("sbx-99");
      expect(found.done.receipt.repeated).toBe(true);
    }

    // Different attempt key in complete inventory -> absent (attempt_record)
    const missing = await defaultLookupByAttempt(inst, makeLookupCtx("other-key"), {
      verb: "allocate",
      request: { name: "req-name", spec: {} },
    });
    expect(missing.kind).toBe("absent");
    if (missing.kind === "absent") {
      expect(missing.basis).toBe("attempt_record");
    }

    // Incomplete inventory -> unknown (never false absent)
    resources = [];
    complete = false;
    const unk = await defaultLookupByAttempt(inst, makeLookupCtx("other-key"), {
      verb: "allocate",
      request: { name: "req-name", spec: {} },
    });
    expect(unk.kind).toBe("unknown");
  });

  test("resolves delete, start, and stop states via inventory", async () => {
    const key = deriveAttemptKey("op_life", 0);
    let current: Resource[] = [makeResource({ id: "m-1", name: "m-1", generation: 2, state: State.stopped() })];

    const inst: Pick<ComputeInstance, "list"> = {
      async list(): Promise<InventoryPage> {
        return {
          resources: current,
          coverage: [{ scope: "inventory", status: "checked", complete: true }],
        };
      },
    };

    // delete while still listed (stopped) -> absent (converging_state)
    const delStillThere = await defaultLookupByAttempt(inst, makeLookupCtx(key), {
      verb: "delete",
      request: { id: "m-1", generation: 2 },
    });
    expect(delStillThere.kind).toBe("absent");
    if (delStillThere.kind === "absent") expect(delStillThere.basis).toBe("converging_state");

    // delete while moving -> pending
    current = [makeResource({ id: "m-1", name: "m-1", generation: 2, state: State.moving("deleting") })];
    const delMoving = await defaultLookupByAttempt(inst, makeLookupCtx(key), {
      verb: "delete",
      request: { id: "m-1", generation: 2 },
    });
    expect(delMoving.kind).toBe("pending");

    // delete when absent from complete inventory -> completed
    current = [];
    const delDone = await defaultLookupByAttempt(inst, makeLookupCtx(key), {
      verb: "delete",
      request: { id: "m-1", generation: 2 },
    });
    expect(delDone.kind).toBe("completed");
    if (delDone.kind === "completed" && delDone.done.kind === "allocated") {
      expect(delDone.done.receipt.action).toBe("delete");
    }

    // start when running -> completed; when stopped -> absent (converging_state); when moving -> pending
    current = [makeResource({ id: "m-1", name: "m-1", generation: 3, state: State.running() })];
    const startDone = await defaultLookupByAttempt(inst, makeLookupCtx(key), {
      verb: "start",
      request: { resource: "m-1" },
    });
    expect(startDone.kind).toBe("completed");

    const stopNotYet = await defaultLookupByAttempt(inst, makeLookupCtx(key), {
      verb: "stop",
      request: { resource: "m-1" },
    });
    expect(stopNotYet.kind).toBe("absent");
    if (stopNotYet.kind === "absent") expect(stopNotYet.basis).toBe("converging_state");

    current = [makeResource({ id: "m-1", name: "m-1", generation: 3, state: State.stopped() })];
    const stopDone = await defaultLookupByAttempt(inst, makeLookupCtx(key), {
      verb: "stop",
      request: { resource: "m-1" },
    });
    expect(stopDone.kind).toBe("completed");
  });

  test("Protocol2Server automatically uses defaultLookupByAttempt when instance.lookup is omitted", async () => {
    const store = new Map<string, Resource>();
    const app = defineComputeProvider({
      kind: "stateless",
      verbs: ["inventory", "allocate", "delete", "start", "stop"],
      configSchema: { type: "object" },
      describe: {
        constraints: {
          architectures: ["amd64"],
          isolation: "container",
          persistence: "persistent",
          allocation: "allocate",
        },
      },
      configure(): ComputeInstance {
        return {
          async list(_cx, query) {
            const all = [...store.values()];
            return {
              resources: query.names.length > 0 ? all.filter((r) => query.names.includes(r.name)) : all,
              coverage: [{ scope: "inventory", status: "checked", complete: true }],
            };
          },
          async allocate(cx, req) {
            const r = makeResource({
              id: req.name ?? "auto",
              name: req.name ?? "auto",
              metadata: { ...cx.metadata },
            });
            store.set(r.name, r);
            return { action: "create", resource: r, repeated: false, native: {} };
          },
        };
      },
    });

    const rpc = createRpcHarness();
    const serverDone = app.serve(rpc.clientToServer, rpc.serverToClient);

    rpc.send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await rpc.waitForId(1);
    rpc.send({ id: 2, method: "instance.configure", params: { instance: "s1", configuration: {} } });
    await rpc.waitForId(2);

    const key1 = deriveAttemptKey("op_s1", 0);
    rpc.send({
      id: 3,
      method: "allocator.apply",
      params: {
        instance: "s1",
        op: {
          attempt: { operation: "op_s1", restart: 0, fence: 1 },
          key: key1,
          daemon: { id: "d1" },
          capability: "machine.create.v1",
        },
        request: { create: { name: "auto-box", spec: {} } },
      },
    });
    await rpc.waitForId(3);

    // Lookup existing attempt -> completed
    rpc.send({
      id: 4,
      method: "lookup",
      params: {
        instance: "s1",
        at: {
          attempt: { operation: "op_s1", restart: 0, fence: 1 },
          key: key1,
          daemon: { id: "d1" },
          capability: "machine.create.v1",
        },
        verb: "allocate",
        request: { create: { name: "auto-box", spec: {} } },
      },
    });
    const foundRes = (await rpc.waitForId(4)).result as { kind: string; receipt?: { summary: string } };
    expect(foundRes.kind).toBe("completed");
    expect(foundRes.receipt?.summary).toBe("create auto-box");

    // Lookup missing attempt -> absent
    const key2 = deriveAttemptKey("op_s2", 0);
    rpc.send({
      id: 5,
      method: "lookup",
      params: {
        instance: "s1",
        at: {
          attempt: { operation: "op_s2", restart: 0, fence: 1 },
          key: key2,
          daemon: { id: "d1" },
          capability: "machine.create.v1",
        },
        verb: "allocate",
        request: { create: { name: "missing-box", spec: {} } },
      },
    });
    const absentRes = (await rpc.waitForId(5)).result as { kind: string; basis: string };
    expect(absentRes.kind).toBe("absent");
    expect(absentRes.basis).toBe("attempt_record");

    rpc.clientToServer.end();
    await serverDone;
  });
});

describe("accountIdentity hashing and watch() lifecycle", () => {
  test("deriveAccountScope produces deterministic 64-char hex sha256 without leaking raw input", () => {
    const rawId = "acct_very_distinct_token_998877";
    const scope1 = deriveAccountScope("boat", rawId);
    const scope2 = deriveAccountScope("boat", rawId);
    const want = createHash("sha256").update(`boat:${rawId}`, "utf8").digest("hex");

    expect(scope1).toBe(want);
    expect(scope1).toBe(scope2);
    expect(scope1).toMatch(/^[0-9a-f]{64}$/);
    expect(scope1).not.toContain(rawId);
    expect(scope1).not.toContain("boat");
    expect(deriveAccountScope("exe", rawId)).not.toBe(scope1);
    expect(() => deriveAccountScope("", rawId)).toThrow();
    expect(() => deriveAccountScope("boat", "   ")).toThrow();
  });

  test("Protocol2Server streams watch() notifications and aborts cleanly on shutdown", async () => {
    let aborted = false;
    let emitFn: ((event: WatchEvent) => void) | undefined;

    const app = defineComputeProvider({
      kind: "watcher",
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
      configure(): ComputeInstance {
        return {
          async list() {
            return {
              resources: [],
              coverage: [{ scope: "inventory", status: "checked", complete: true }],
            };
          },
          async watch(cx, emit) {
            emitFn = emit;
            emit({
              kind: "upsert",
              resource: makeResource({ id: "w-1", name: "watched-box" }),
              observedAt: "2026-11-26T18:00:00Z",
            });
            await new Promise<void>((resolve) => {
              cx.signal.addEventListener("abort", () => {
                aborted = true;
                resolve();
              });
            });
          },
        };
      },
    });

    const rpc = createRpcHarness();
    const serverDone = app.serve(rpc.clientToServer, rpc.serverToClient);

    rpc.send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await rpc.waitForId(1);
    rpc.send({ id: 2, method: "instance.configure", params: { instance: "w1", configuration: {} } });
    await rpc.waitForId(2);

    const notice = await rpc.waitForNotice("inventory.watch");
    const params = notice.params as {
      instance: string;
      kind: string;
      resource?: { name: string };
      observed_at?: string;
    };
    expect(params.instance).toBe("w1");
    expect(params.kind).toBe("upsert");
    expect(params.resource?.name).toBe("watched-box");
    expect(params.observed_at).toBe("2026-11-26T18:00:00Z");
    expect(emitFn).toBeDefined();

    rpc.clientToServer.end();
    await serverDone;
    expect(aborted).toBe(true);
  });
});

describe("ETag / If-None-Match 304 Not Modified and inventory wire fields", () => {
  test("fetchWithEtag sends If-None-Match and returns notModified on HTTP 304", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-ts-etag-"));
    const sockPath = join(dir, "broker.sock");
    const seenIfNoneMatch: Array<string | undefined> = [];

    const server = http.createServer((req, res) => {
      const inm = req.headers["if-none-match"];
      seenIfNoneMatch.push(typeof inm === "string" ? inm : undefined);
      if (inm === '"rev-1"') {
        res.writeHead(304, { etag: '"rev-1"' });
        res.end();
        return;
      }
      if (inm === '"rev-no-header"') {
        res.writeHead(304);
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json", etag: '"rev-1"' });
      res.end(JSON.stringify({ items: ["a"] }));
    });

    await new Promise<void>((resolve) => server.listen(sockPath, resolve));
    try {
      const net = new Net(
        [
          {
            kind: "https",
            name: "cloud",
            base: "https://cloud.internal",
            account: "TOKEN",
            credential: { kind: "bearer" },
          },
        ],
        {},
        () => sockPath,
      );

      const first = await fetchWithEtag(net, "cloud", { method: "GET", path: "/v1/sandboxes" });
      expect(first.notModified).toBe(false);
      expect(first.status).toBe(200);
      expect(first.etag).toBe('"rev-1"');
      expect(first.response.json()).toEqual({ items: ["a"] });

      const second = await net.httpWithEtag("cloud", {
        method: "GET",
        path: "/v1/sandboxes",
        ifNoneMatch: first.etag,
      });
      expect(second.notModified).toBe(true);
      expect(second.status).toBe(304);
      expect(second.etag).toBe('"rev-1"');

      // 304 without response ETag preserves sent tag
      const third = await fetchWithEtag(net, "cloud", {
        method: "GET",
        path: "/v1/sandboxes",
        ifNoneMatch: '"rev-no-header"',
      });
      expect(third.notModified).toBe(true);
      expect(third.etag).toBe('"rev-no-header"');

      expect(seenIfNoneMatch).toEqual([undefined, '"rev-1"', '"rev-no-header"']);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("inventoryPageToWire and Protocol2Server wire if_none_match, etag, and not_modified", async () => {
    const plainWire = inventoryPageToWire({
      resources: [],
      coverage: [{ scope: "inventory", status: "checked", complete: true }],
    });
    expect("etag" in plainWire).toBe(false);
    expect("not_modified" in plainWire).toBe(false);

    const cachedWire = inventoryPageToWire({
      resources: [],
      coverage: [{ scope: "inventory", status: "checked", complete: true }],
      etag: '"etag-42"',
      not_modified: true,
    });
    expect(cachedWire.etag).toBe('"etag-42"');
    expect(cachedWire.not_modified).toBe(true);

    const app = defineComputeProvider({
      kind: "etag-prov",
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
      configure(): ComputeInstance {
        return {
          async list(_cx, query): Promise<InventoryPage> {
            if (query.if_none_match === '"v9"') {
              return {
                resources: [],
                coverage: [{ scope: "inventory", status: "checked", complete: true }],
                etag: '"v9"',
                not_modified: true,
              };
            }
            return {
              resources: [makeResource({ name: "live-box" })],
              coverage: [{ scope: "inventory", status: "checked", complete: true }],
              etag: '"v9"',
            };
          },
        };
      },
    });

    const rpc = createRpcHarness();
    const serverDone = app.serve(rpc.clientToServer, rpc.serverToClient);
    rpc.send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await rpc.waitForId(1);
    rpc.send({ id: 2, method: "instance.configure", params: { instance: "e1", configuration: {} } });
    await rpc.waitForId(2);

    rpc.send({ id: 3, method: "inventory.observe", params: { instance: "e1", query: { names: [] } } });
    const first = (await rpc.waitForId(3)).result as { etag?: string; not_modified?: boolean; resources: unknown[] };
    expect(first.etag).toBe('"v9"');
    expect(first.not_modified).toBeUndefined();
    expect(first.resources.length).toBe(1);

    rpc.send({
      id: 4,
      method: "inventory.observe",
      params: { instance: "e1", query: { names: [], if_none_match: '"v9"' } },
    });
    const second = (await rpc.waitForId(4)).result as { etag?: string; not_modified?: boolean; resources: unknown[] };
    expect(second.etag).toBe('"v9"');
    expect(second.not_modified).toBe(true);
    expect(second.resources.length).toBe(0);

    rpc.clientToServer.end();
    await serverDone;
  });
});

describe("Shared provider utilities", () => {
  test("shellQuote escapes single quotes and preserves metacharacters literally", () => {
    expect(shellQuote("")).toBe("''");
    expect(shellQuote("simple")).toBe("'simple'");
    expect(shellQuote("it's a $HOME; $(rm -rf /)")).toBe("'it'\\''s a $HOME; $(rm -rf /)'");
  });

  test("sleepAbortable completes normally and rejects on pre-aborted or mid-sleep abort", async () => {
    await sleepAbortable(1);

    const pre = new AbortController();
    pre.abort(new Error("already-stopped"));
    await expect(sleepAbortable(50, pre.signal)).rejects.toThrow("already-stopped");

    const mid = new AbortController();
    const p = sleepAbortable(5000, mid.signal);
    setTimeout(() => mid.abort(new Error("cancelled-mid")), 10);
    await expect(p).rejects.toThrow("cancelled-mid");
  });

  test("scopeCapture / unscopeCapture / unscopeCaptureOrRefuse isolate instances cleanly", () => {
    const scoped = scopeCapture("boat-dev", "snap-123");
    expect(scoped).toBe("boat-dev::snap-123");
    expect(unscopeCapture("boat-dev", scoped)).toBe("snap-123");
    expect(unscopeCapture("other-inst", scoped)).toBeUndefined();
    expect(unscopeCapture("boat-dev", "legacy-snap")).toBe("legacy-snap");
    expect(unscopeCapture("boat-dev", "")).toBeUndefined();
    expect(unscopeCapture("boat-dev", "boat-dev::")).toBeUndefined();

    expect(unscopeCaptureOrRefuse("boat-dev", scoped, "restore")).toBe("snap-123");
    try {
      unscopeCaptureOrRefuse("other-inst", scoped, "retire");
      expect.unreachable("should throw Refusal");
    } catch (err) {
      expect(err).toBeInstanceOf(Refusal);
      expect((err as Refusal).reason).toBe(Reason.SW_PROVIDER_TARGET_ABSENT);
      expect((err as Refusal).action).toBe("retire");
    }
  });

  test("formatBenchmarkNote and readBenchmarkNote handle override, fallback kind, and malformed lines", () => {
    expect(
      formatBenchmarkNote({
        timestamp: "2026-11-26T10:00:00Z",
        bootP50Ms: 1460,
        execRttP50Ms: 85.4,
        coldLoadMs: 2100,
        warmLoadMs: 320,
        httpProtocol: "h2",
      }),
    ).toBe("bench 2026-11-26: boot 1.5s, exec 85ms, h2 cold 2.10s / warm 0.32s");
    expect(formatBenchmarkNote({})).toBeUndefined();

    const dir = mkdtempSync(join(tmpdir(), "forge-ts-bench-"));
    try {
      const overrideFile = join(dir, "custom.jsonl");
      writeFileSync(
        overrideFile,
        [
          JSON.stringify({ timestamp: "2026-11-20T00:00:00Z", bootP50Ms: 2000 }),
          JSON.stringify({ timestamp: "2026-11-25T12:00:00Z", bootP50Ms: 1200, execRttP50Ms: 90 }),
          "{not valid json",
        ].join("\n"),
        "utf8",
      );
      expect(readBenchmarkNote("boat-dev", overrideFile)).toBe(
        "bench 2026-11-25: boot 1.2s, exec 90ms",
      );

      // Kind fallback when instance file is absent
      writeFileSync(
        join(dir, "exe.jsonl"),
        JSON.stringify({ timestamp: "2026-11-24T00:00:00Z", execRttP50Ms: 140 }) + "\n",
        "utf8",
      );
      expect(readBenchmarkNote("exe-custom", { kind: "exe", baseDir: dir })).toBe(
        "bench 2026-11-24: exec 140ms",
      );

      // Missing files return undefined gracefully
      expect(readBenchmarkNote("none", { kind: "missing", baseDir: dir })).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fetchOperationState supports native /operations endpoints, inventory-only, and hybrid fallback", async () => {
    const key = deriveAttemptKey("op_preflight", 0);
    const makeHttpMock = (status: number, body: unknown): Pick<Net, "http"> => ({
      async http() {
        const bytes = new Uint8Array(Buffer.from(JSON.stringify(body), "utf8"));
        return {
          status,
          headers: [["content-type", "application/json"]],
          body: bytes,
          header: () => "application/json",
          text: () => JSON.stringify(body),
          json: <T>() => body as T,
        };
      },
    });

    // 1. Native HTTP 200
    const hit = await fetchOperationState<{ status: string }>(key, {
      http: { net: makeHttpMock(200, { status: "done" }), destination: "cloud", path: `/operations/${key}` },
    });
    expect(hit).toEqual({ found: true, source: "endpoint", operation: { status: "done" } });

    // 2. Native HTTP 404 with revision
    const miss = await fetchOperationState(key, {
      http: { net: makeHttpMock(404, { revision: 7 }), destination: "cloud", path: `/operations/${key}` },
    });
    expect(miss).toEqual({ found: false, source: "endpoint", revision: 7 });

    // 3. Native HTTP 401 -> Refusal(SW_PROVIDER_CREDENTIALS_EXPIRED)
    await expect(
      fetchOperationState(key, {
        http: { net: makeHttpMock(401, { error: "bad token" }), destination: "cloud", path: `/operations/${key}` },
      }),
    ).rejects.toThrow(Refusal);

    // 4. Inventory-only pre-flight lookup
    const invInst: Pick<ComputeInstance, "list"> = {
      async list() {
        return {
          resources: [makeResource({ id: "inv-1", name: "box-inv", metadata: { [SW_META_ATTEMPT]: key } })],
          coverage: [{ scope: "inventory", status: "checked", complete: true }],
        };
      },
    };
    const invHit = await fetchOperationState(key, {
      inventory: { instance: invInst, instanceId: "stateless", name: "box-inv" },
    });
    expect(invHit.found).toBe(true);
    if (invHit.found && invHit.source === "inventory") {
      expect(invHit.resource.id).toBe("inv-1");
    }

    // 5. Hybrid: HTTP 404 falls back to inventory when fallbackToInventory=true
    const hybridHit = await fetchOperationState(key, {
      http: { net: makeHttpMock(404, { revision: 3 }), destination: "cloud", path: `/operations/${key}` },
      inventory: { instance: invInst, instanceId: "hybrid" },
      fallbackToInventory: true,
    });
    expect(hybridHit.found).toBe(true);
    expect(hybridHit.source).toBe("inventory");
  });
});
