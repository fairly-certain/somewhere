import { afterEach, describe, expect, test } from "bun:test";
import {
  buildForgeMetadata,
  SW_META_ATTEMPT,
  SW_META_INSTANCE,
  SW_META_MANAGED,
  formatEconomicsSummary,
  OutcomeUnknown,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { createInstaboxProvider, DEFAULT_INSTABOX_API_BASE, mapInstaboxState, nativeName, snapshotNameForKey } from "../src/provider.ts";
import { startMockInstabox, type RunningMock } from "./mock-instabox.ts";

const INSTANCE = "ib-test";
const clock = { now: () => new Date("2026-11-28T00:00:00Z"), isManual: () => true };
const readCx = () => ({ instance: INSTANCE, clock, signal: new AbortController().signal });
const cx = (key: string, metadata?: Record<string, string>) => ({
  attempt: { operation: key, restart: 0, fence: 1 },
  key,
  daemon: { id: "dmn_test" },
  capability: "test",
  signal: new AbortController().signal,
  ...(metadata ? { metadata } : {}),
});
const meta = (key: string) => buildForgeMetadata({ attemptKey: key, instanceId: INSTANCE, daemon: { id: "dmn_test" } });

function netFor(mock: RunningMock): Net {
  return {
    async http(dest: string, req: { method: string; path: string; json?: unknown; body?: Uint8Array; headers?: Record<string, string> }): Promise<HttpResponse> {
      expect(dest).toBe("instabox-api");
      const resp = await fetch(`${mock.base}${req.path}`, {
        method: req.method,
        headers: { "X-API-Key": mock.apiKey, ...(req.json !== undefined ? { "Content-Type": "application/json" } : {}), ...(req.headers ?? {}) },
        body: req.body ? Buffer.from(req.body) : (req.json !== undefined ? JSON.stringify(req.json) : undefined),
      });
      const buf = new Uint8Array(await resp.arrayBuffer());
      const hdrs: Array<[string, string]> = [];
      resp.headers.forEach((v, k) => hdrs.push([k, v]));
      return {
        status: resp.status,
        headers: hdrs,
        body: buf,
        text: () => Buffer.from(buf).toString("utf8"),
        json: <T>() => JSON.parse(Buffer.from(buf).toString("utf8")) as T,
        header: (name: string) => resp.headers.get(name) ?? undefined,
      } as unknown as HttpResponse;
    },
  } as unknown as Net;
}

let mock: RunningMock | undefined;
afterEach(() => {
  mock?.close();
  mock = undefined;
});

async function instance(config: Record<string, unknown> = {}, options = {}) {
  mock = startMockInstabox(options);
  const app = createInstaboxProvider({ apiBase: mock.base, operationPollMs: 0 });
  return app.spec.configure(config, { instance: INSTANCE, clock, net: netFor(mock) });
}

function writer() {
  const out: string[] = [];
  const err: string[] = [];
  const text = (c: Uint8Array | string) => (typeof c === "string" ? c : Buffer.from(c).toString("utf8"));
  return {
    out,
    err,
    w: { stdout: async (c: Uint8Array | string) => void out.push(text(c)), stderr: async (c: Uint8Array | string) => void err.push(text(c)), truncated: () => {} },
  };
}

describe("instabox provider", () => {
  test("declares one X-API-Key destination and the eight verbs", () => {
    const { manifest } = createInstaboxProvider().manifest();
    expect(manifest.bundle).toBe("sw-kind-instabox");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("instabox");
    expect(manifest.destinations).toEqual([
      { name: "instabox-api", base: DEFAULT_INSTABOX_API_BASE, account: "INSTABOX_API_KEY", credential: { header: "X-API-Key" } },
    ]);
  });

  test("maps states and names", () => {
    expect(mapInstaboxState("running")).toEqual({ kind: "running" });
    expect(mapInstaboxState("suspended")).toEqual({ kind: "stopped" });
    expect(mapInstaboxState("stopped")).toEqual({ kind: "stopped" });
    expect(mapInstaboxState("resuming").kind).toBe("moving");
    expect(mapInstaboxState("error", { message: "boom" }).kind).toBe("broken");
    expect(nativeName("int-9313")).toBe("int-9313");
    expect(nativeName("Has_Upper")).toBeUndefined();
    expect(snapshotNameForKey("a", "k")).toMatch(/^forge-[0-9a-f]{32}$/);
  });

  test("allocate polls the operation, stamps metadata, replays by key and lists only owned machines", async () => {
    const inst = await instance({}, { maxMachines: 3 });
    mock!.seed({ id: "m_foreign", name: "foreign", metadata: {} });
    const alloc = await inst.allocate!(cx("k-alloc", meta("k-alloc")) as never, { name: "box-one", spec: {} });
    expect(alloc.resource.state).toEqual({ kind: "running" });
    expect(alloc.resource.name).toBe("box-one");
    expect(alloc.resource.metadata).toMatchObject({ [SW_META_ATTEMPT]: "k-alloc", [SW_META_INSTANCE]: INSTANCE, [SW_META_MANAGED]: "true" });
    expect(mock!.machines.get(alloc.resource.id)?.name).toBe("box-one");

    const again = await inst.allocate!(cx("k-alloc", meta("k-alloc")) as never, { name: "box-one", spec: {} });
    expect(again.repeated).toBe(true);
    expect(again.resource.id).toBe(alloc.resource.id);

    const inv = await inst.list(readCx(), { names: [] });
    expect(inv.resources.map((r) => r.name)).toEqual(["box-one"]);

    const look = await inst.lookup!(cx("k-alloc") as never, { verb: "allocate", request: { name: "box-one", spec: {} } });
    expect(look.kind).toBe("completed");
  });

  test("allocate refuses before calling InstaBox when the Free one-machine cap is reached", async () => {
    const inst = await instance();
    mock!.seed({ id: "m_held", name: "held", state: "suspended" });
    await expect(inst.allocate!(cx("k-cap", meta("k-cap")) as never, { name: "second", spec: {} })).rejects.toThrow(/holds 1 of 1 allowed machines/);
    expect(mock!.machines.size).toBe(1);
  });

  test("run sends a cd-prefixed command, passes UTF-8 and binary stdin, and reports exit status", async () => {
    const inst = await instance();
    await inst.allocate!(cx("k-a", meta("k-a")) as never, { name: "runner", spec: {} });

    const a = writer();
    const ran = await inst.run!(cx("k-run") as never, { machine: "runner", argv: ["sh", "-c", "echo OUT; echo ERR >&2; exit 7"], dir: "home", timeoutMs: 15_000, timeoutRaw: "PT15S" }, a.w);
    expect(ran).toEqual({ kind: "exited", status: 7 });
    expect(a.out.join("")).toBe("OUT\n");
    expect(a.err.join("")).toBe("ERR\n");
    expect(mock!.execs.at(-1)?.cmd).toStartWith('cd "${HOME:-/data/home}" && ');

    const b = writer();
    await inst.run!(cx("k-stdin") as never, { machine: "runner", argv: ["cat"], dir: "home", stdin: new TextEncoder().encode("héllo"), timeoutMs: 5_000, timeoutRaw: "PT5S" }, b.w);
    expect(b.out.join("")).toBe("héllo");
    expect(mock!.execs.at(-1)?.stdin).toBe("héllo");

    const c = writer();
    const bin = new Uint8Array([0xff, 0x00, 0x41]);
    await inst.run!(cx("k-bin") as never, { machine: "runner", argv: ["od", "-An", "-tx1"], dir: "home", stdin: bin, timeoutMs: 5_000, timeoutRaw: "PT5S" }, c.w);
    expect(c.out.join("").trim().replace(/\s+/g, " ")).toBe("ff 00 41");
    expect(mock!.execs.at(-1)?.cmd).toStartWith("base64 -d | {");

    const long = writer();
    await inst.run!(cx("k-long") as never, { machine: "runner", argv: ["true"], dir: "home", timeoutMs: 3_600_000, timeoutRaw: "PT1H" }, long.w);
    expect(mock!.execs.at(-1)?.timeoutSeconds).toBe(600);
  });

  test("stop suspends, run then reports not running, start resumes", async () => {
    const inst = await instance();
    await inst.allocate!(cx("k-a", meta("k-a")) as never, { name: "pauser", spec: {} });
    const stopped = await inst.stop!(cx("k-stop") as never, { resource: "pauser" });
    expect(stopped.resource.state).toEqual({ kind: "stopped" });
    expect([...mock!.machines.values()][0]?.state).toBe("suspended");

    const w = writer();
    const ran = await inst.run!(cx("k-run") as never, { machine: "pauser", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" }, w.w);
    expect(ran.kind).toBe("not_running");

    const started = await inst.start!(cx("k-start") as never, { resource: "pauser" });
    expect(started.resource.state).toEqual({ kind: "running" });
    const again = await inst.start!(cx("k-start2") as never, { resource: "pauser" });
    expect(again.changed).toBe(false);
  });

  test("capture, restore in place, retire and delete with X-Confirm-Delete", async () => {
    const inst = await instance();
    const alloc = await inst.allocate!(cx("k-a", meta("k-a")) as never, { name: "snapper", spec: {} });
    await inst.stop!(cx("k-stop") as never, { resource: "snapper" });
    const cap = await inst.capture!(cx("k-cap") as never, { resource: "snapper" });
    expect([...mock!.machines.values()][0]?.state).toBe("stopped");
    expect(cap.capture).toMatch(/^ib-test::sn_/);
    const look = await inst.lookup!(cx("k-cap") as never, { verb: "capture", request: { resource: "snapper" } } as never);
    expect(look.kind).toBe("completed");

    const restored = await inst.restore!(cx("k-restore") as never, { capture: cap.capture, into: { in_place: { resource: "snapper", generation: 1 } } });
    expect(restored.resource.state).toEqual({ kind: "stopped" });

    await inst.retire!(cx("k-retire") as never, { capture: cap.capture, resource: "snapper" });
    expect(mock!.snapshots.size).toBe(0);

    await inst.delete!(cx("k-del") as never, { id: alloc.resource.id, generation: 1 });
    expect(mock!.machines.size).toBe(0);
    const delLook = await inst.lookup!(cx("k-del") as never, { verb: "delete", request: { id: alloc.resource.id, generation: 1 } } as never);
    expect(delLook.kind).toBe("completed");
  });

  test("preview publishes a private port and injects its bearer token", async () => {
    const inst = await instance({ expose_ports: [30000] });
    await inst.allocate!(cx("k-a", meta("k-a")) as never, { name: "web", spec: {} });
    const p = await inst.preview!(readCx(), "web", 30000);
    expect(p.url).toMatch(/^https:\/\/30000-\d+\.instabox\.test$/);
    expect(p.token_protected).toBe(true);
    expect(p.headers?.Authorization).toMatch(/^Bearer ibp_tok_/);
    const again = await inst.preview!(readCx(), "web", 30000);
    expect(again.headers).toEqual(p.headers);
  });

  test("economics reports the Free plan as a $0 pool with the live machine cap", async () => {
    const inst = await instance();
    const econ = await inst.economics!(readCx());
    expect(econ.billing_model).toBe("included_pool");
    expect(econ.tiers[0]).toMatchObject({ size: "4vcpu-8gb", running_usd_per_hour: 0 });
    expect(econ.quotas?.active_sandboxes).toEqual({ used: 0, limit: 1, remaining: 1 });
    expect(econ.quotas?.can_start).toBe(true);
    expect(formatEconomicsSummary(econ)).toContain("$0.000/h");
    const ready = await inst.checkReady!("api");
    expect(ready.holds).toBe(true);
    expect(await inst.accountIdentity!(readCx())).toEqual({ kind: "instabox", accountId: "org_mock" });
  });

  test("economics prices a paid workspace per vCPU and GiB and populates data_locality", async () => {
    const inst = await instance({}, { tier: "pro", maxMachines: 500 });
    const econ = await inst.economics!(readCx());
    expect(econ.billing_model).toBe("payg");
    expect(econ.tiers[0]?.running_usd_per_hour).toBe(0.034);
    expect(econ.data_locality).toEqual({ residency: "us", jurisdiction: "us_entity" });
  });

  test("list() returns structured unavailable coverage on 5xx, transport errors, truncated JSON, and unexpected 200 envelopes", async () => {
    const rawResp = (status: number, text: string): HttpResponse => ({
      status,
      headers: [],
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: () => undefined,
    });
    let mode = "500";
    const flakyNet = {
      async http(): Promise<HttpResponse> {
        if (mode === "throw") throw new Error("connection reset");
        if (mode === "500") return rawResp(500, '{"error":{"message":"backend outage"}}');
        if (mode === "truncated") return rawResp(200, '{"machines":[');
        return rawResp(200, '{"data":[]}');
      },
    } as unknown as Net;
    const app = createInstaboxProvider({ apiBase: DEFAULT_INSTABOX_API_BASE, operationPollMs: 0 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net: flakyNet });
    for (const m of ["throw", "500", "truncated", "bad-envelope"]) {
      mode = m;
      const page = await inst.list(readCx(), { names: [] });
      expect(page.resources).toEqual([]);
      expect(page.coverage).toMatchObject([{ scope: "inventory", status: "unavailable", complete: false }]);
      expect(page.coverage[0]?.detail).toBeTruthy();
    }
  });

  test("G08 & G07: 5xx and truncated 2xx/202 write and exec bodies throw OutcomeUnknown", async () => {
    const rawResp = (status: number, text: string): HttpResponse => ({
      status,
      headers: [],
      body: new TextEncoder().encode(text),
      text: () => text,
      json: <T>() => JSON.parse(text) as T,
      header: () => undefined,
    });
    const stoppedMachine = {
      id: "mc_stop",
      name: "m-stop",
      state: "stopped",
      metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-stop" },
    };
    const runningMachine = {
      id: "mc_run",
      name: "m-run",
      state: "running",
      metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-run" },
    };

    let faultMode: "500" | "503" | "truncated" = "500";
    const net = {
      async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
        if (req.method === "GET" && req.path.startsWith("/v1/machines")) {
          return rawResp(200, JSON.stringify({ machines: [stoppedMachine, runningMachine] }));
        }
        if (req.method === "GET" && req.path === "/v1/usage") {
          return rawResp(200, JSON.stringify({ machines: 2, limits: { maxMachines: 100 } }));
        }
        if (faultMode === "500") return rawResp(500, '{"error":{"message":"internal error"}}');
        if (faultMode === "503") return rawResp(503, '{"error":{"message":"service unavailable"}}');
        return rawResp(req.path.endsWith("/exec") ? 200 : 202, '{"id":"op_1","state":');
      },
    } as unknown as Net;

    const app = createInstaboxProvider({ apiBase: DEFAULT_INSTABOX_API_BASE, operationPollMs: 0 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net });

    for (const m of ["500", "503", "truncated"] as const) {
      faultMode = m;
      await expect(inst.allocate!({ ...cx(`k-alloc-${m}`), metadata: {} }, { name: "m-new", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.delete!(cx(`k-del-${m}`), { id: "mc_stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.start!(cx(`k-start-${m}`), { resource: "m-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.stop!(cx(`k-stop-${m}`), { resource: "m-run", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.capture!(cx(`k-cap-${m}`), { resource: "m-stop", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      await expect(inst.restore!(cx(`k-res-${m}`), { capture: `${INSTANCE}::sn_1`, into: { new: { name: "m-rest", spec: {} } } })).rejects.toBeInstanceOf(OutcomeUnknown);
      if (m !== "truncated") {
        await expect(inst.retire!(cx(`k-ret-${m}`), { capture: `${INSTANCE}::sn_1`, resource: "m-stop" })).rejects.toBeInstanceOf(OutcomeUnknown);
      }
      await expect(
        inst.run!(
          cx(`k-exec-${m}`),
          { machine: "m-run", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
        ),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
    }
  });

  test("G06: run() rejects missing/null/non-integer exitCode with OutcomeUnknown", async () => {
    const rawResp = (status: number, body: unknown): HttpResponse => {
      const text = JSON.stringify(body);
      return {
        status,
        headers: [],
        body: new TextEncoder().encode(text),
        text: () => text,
        json: <T>() => JSON.parse(text) as T,
        header: () => undefined,
      };
    };
    const runningMachine = {
      id: "mc_run",
      name: "m-run",
      state: "running",
      metadata: { [SW_META_INSTANCE]: INSTANCE, "sw.name": "m-run" },
    };
    const app = createInstaboxProvider({ apiBase: DEFAULT_INSTABOX_API_BASE, operationPollMs: 0 });
    for (const badBody of [
      { stdout: "", stderr: "", timedOut: false, truncated: false },
      { stdout: "", stderr: "", exitCode: null, timedOut: false, truncated: false },
      { stdout: "", stderr: "", exitCode: "0", timedOut: false, truncated: false },
      { stdout: "", stderr: "", exitCode: 1.5, timedOut: false, truncated: false },
    ]) {
      const net = {
        async http(_dest: string, req: { method: string; path: string }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/v1/machines")) {
            return rawResp(200, { machines: [runningMachine] });
          }
          return rawResp(200, badBody);
        },
      } as unknown as Net;
      const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net });
      await expect(
        inst.run!(
          cx("k-bad-exit"),
          { machine: "m-run", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          { stdout: async () => {}, stderr: async () => {}, truncated: () => {} },
        ),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
    }
  });
});
