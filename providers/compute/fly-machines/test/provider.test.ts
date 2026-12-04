import { expect, test } from "bun:test";
import {
  NetError, OutcomeUnknown, Reason,
  type HttpRequestOptions, type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { createFlyMachinesProvider } from "../src/provider.ts";
import { APP, IDS, mockFly, TOKEN, VERSION } from "./mock-fly.ts";

const clock = { now: () => new Date(), isManual: () => false };
const signal = new AbortController().signal;
const cx = { key: "attempt", attempt: { operation: "op", restart: 0, fence: 1 }, daemon: {}, capability: "test", signal };
const read = { instance: "test", clock, signal };
const [FIRST, SECOND, FOREIGN] = IDS as [string, string, string];

function fixture() {
  const api = mockFly();
  let loseWrite = false;
  const net = {
    async http(_destination: string, req: HttpRequestOptions) {
      const headers = new Headers(req.headers);
      headers.set("authorization", `Bearer ${TOKEN}`);
      const response = await api.fetch(new Request(`https://api.machines.dev${req.path}`, {
        method: req.method, headers, body: JSON.stringify(req.json),
      }));
      if (loseWrite && req.method === "POST" && /\/(start|stop)$/.test(req.path)) {
        loseWrite = false;
        throw new NetError("timeout", "fixture", "lost reply", 5000, true);
      }
      const body = await response.text();
      return {
        status: response.status,
        headers: [...response.headers.entries()],
        body: new TextEncoder().encode(body),
        text: () => body,
        json: () => JSON.parse(body),
        header: (name: string) => response.headers.get(name) ?? undefined,
      };
    },
  } as unknown as Net;
  return {
    api,
    provider: () => createFlyMachinesProvider().spec.configure(
      { app: APP, machines: [FIRST, SECOND].map((id) => ({ id, version: VERSION })) },
      { instance: read.instance, clock, net },
    ),
    loseNextReply() { loseWrite = true; },
  };
}

test("enrols explicit IDs and refuses foreign and stale targets before a write", async () => {
  const { api, provider } = fixture();
  const instance = await provider();
  const page = await instance.list(read, { names: [] });
  expect(page.resources.map(({ id, name }) => [id, name])).toEqual([[FIRST, FIRST], [SECOND, SECOND]]);
  const generation = page.resources[0]!.generation;
  const before = api.requests.length;
  await expect(instance.start(cx, { resource: FOREIGN })).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TARGET_ABSENT });
  expect(api.requests).toHaveLength(before);
  await expect(instance.start(cx, { resource: FIRST, generation: generation + 1 })).rejects.toMatchObject({
    reason: Reason.SW_PROVIDER_TARGET_CHANGED,
  });
  expect(api.requests.slice(before)).toEqual([`GET /v1/apps/${APP}/machines/${FIRST}`]);
});

test("a lease on a replacement version cannot start the changed Machine", async () => {
  const { api, provider } = fixture();
  api.replaceDuringAcquire("01H00000000000000000000001");
  const instance = await provider();
  await expect(instance.start(cx, { resource: FIRST })).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TARGET_CHANGED });
  expect(api.requests.filter((req) => req.endsWith("/start"))).toEqual([]);
  expect(api.machines.get(FIRST)?.state).toBe("stopped");
  expect(api.leases.size).toBe(0);
  expect(await instance.lookup(cx, { verb: "start", request: { resource: FIRST } })).toMatchObject({ kind: "unknown" });
});

test("a stop which could destroy a Machine is refused before a lease or stop", async () => {
  const { api, provider } = fixture();
  const machine = api.machines.get(FIRST)!;
  machine.config.auto_destroy = true;
  machine.state = "started";
  const instance = await provider();
  await expect(instance.stop(cx, { resource: FIRST })).rejects.toMatchObject({
    reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
  });
  expect(api.requests).toEqual([`GET /v1/apps/${APP}/machines/${FIRST}`]);
});

test("refuses lifecycle on a Machine whose root filesystem resets at startup", async () => {
  const { api, provider } = fixture();
  const machine = api.machines.get(FIRST)!;
  machine.config.rootfs.persist = "never";
  machine.state = "started";
  const instance = await provider();
  const page = await instance.list(read, { names: [FIRST] });
  expect(page.resources[0]?.actions).toEqual([]);
  await expect(instance.stop(cx, { resource: FIRST })).rejects.toMatchObject({
    reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
  });
  expect(api.requests.every((request) => request.startsWith("GET "))).toBe(true);
});

test("a process rebuilt after a lost lifecycle reply reconciles without replaying it", async () => {
  const { api, provider, loseNextReply } = fixture();
  const first = await provider();
  const target = { resource: FIRST };
  const generation = (await first.list(read, { names: [FIRST] })).resources[0]!.generation;
  loseNextReply();
  await expect(first.start(cx, target)).rejects.toBeInstanceOf(OutcomeUnknown);
  const restarted = await provider();
  expect(await restarted.lookup(cx, { verb: "start", request: { ...target, generation } })).toMatchObject({
    kind: "completed",
    done: { receipt: { changed: true, repeated: false, resource: { id: FIRST, generation: generation + 1, state: { kind: "running" } } } },
  });
  expect(await restarted.start(cx, target)).toMatchObject({ changed: false, repeated: true });
  expect(api.requests.filter((req) => req.endsWith("/start"))).toHaveLength(1);
  expect(api.machines.get(SECOND)?.state).toBe("stopped");
});

test("start and stop wait on instance_id and checkReady surfaces expired credentials", async () => {
  const { api, provider } = fixture();
  const instance = await provider();
  const started = await instance.start(cx, { resource: FIRST });
  expect(started).toMatchObject({ action: "start", changed: true, resource: { id: FIRST, state: { kind: "running" } } });
  const stopped = await instance.stop(cx, { resource: FIRST, generation: started.resource.generation });
  expect(stopped).toMatchObject({ action: "stop", changed: true, resource: { id: FIRST, state: { kind: "stopped" } } });
  expect(api.requests.filter((req) => req.endsWith("/wait"))).toHaveLength(2);

  const authNet = {
    async http() {
      return { status: 401, json: () => ({ error: "unauthorized" }) };
    },
  } as unknown as Net;
  const authProvider = await createFlyMachinesProvider().spec.configure(
    { app: APP, machines: [{ id: FIRST, version: VERSION }] },
    { instance: read.instance, clock, net: authNet },
  );
  const ready = await authProvider.checkReady("api");
  expect(ready.holds).toBe(false);
  expect(ready.detail).toContain("credentials");
});

test("recovery waits while the old state and an unexpired lease are both visible", async () => {
  const { api, provider } = fixture();
  const instance = await provider();
  const attempt = { verb: "start", request: { resource: FIRST } } as const;
  expect(await instance.lookup(cx, attempt)).toMatchObject({ kind: "absent", basis: "converging_state" });
  api.leases.set(FIRST, { nonce: "unused", version: VERSION, expires_at: Math.floor(Date.now() / 1000) + 60 });
  expect(await instance.lookup(cx, attempt)).toMatchObject({ kind: "pending" });
  expect(api.requests.every((request) => request.startsWith("GET "))).toBe(true);
});

test("economics() reports non-empty Fly Machines price tiers", async () => {
  const { provider } = fixture();
  const instance = await provider();
  const econ = await instance.economics();
  expect(econ.billing_model).toBe("payg");
  expect(econ.tiers.length).toBeGreaterThan(0);
  expect(econ.tiers.every((t) => t.memory_mib > 0 && t.running_usd_per_hour > 0)).toBe(true);
});
