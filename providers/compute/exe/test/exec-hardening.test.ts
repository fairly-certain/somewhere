import { describe, expect, test } from "bun:test";
import { createExeProvider } from "../src/provider.ts";
import { startMockExeServer } from "./mock-exe.ts";
import {
  OutcomeUnknown,
  Reason,
  SW_PROVIDER_RATE_LIMITED,
  type AllocateContext,
  type HttpResponse,
  type Net,
  type ReadContext,
  type RunOutputWriter,
  type SetupContext,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

const TEST_CLOCK = { now: () => new Date("2026-11-25T22:00:00Z"), isManual: () => true };

const tick = (ms = 0) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function makeSetupCtx(instance: string, net: Net): SetupContext {
  return { instance, clock: TEST_CLOCK, net };
}

function makeReadCtx(instance: string): ReadContext {
  return { instance, clock: TEST_CLOCK, signal: new AbortController().signal };
}

function makeEffectCtx(key: string): AllocateContext {
  return {
    attempt: { operation: "op_test", restart: 0, fence: 0 },
    key,
    daemon: { id: "dmn_test" },
    capability: "test.v1",
    signal: new AbortController().signal,
    metadata: {},
  };
}

function makeFakeHttpResponse(status: number, bodyText: string): HttpResponse {
  const buf = new Uint8Array(Buffer.from(bodyText, "utf8"));
  return {
    status,
    headers: [],
    body: buf,
    text: () => bodyText,
    json: <T>() => JSON.parse(bodyText) as T,
    header: () => undefined,
  };
}

const sink: RunOutputWriter = { stdout: async () => {}, stderr: async () => {}, truncated: () => {} };

const RUNNING_VM = { vm_name: "box-a", status: "running", generation: 1, comment: "fg|v1|exe|att-1|box-a", tags: [] as string[], region: "fra" };
const PAUSED_VM = { vm_name: "box-a", status: "paused", generation: 1, comment: "fg|v1|exe|att-1|box-a", tags: [] as string[], region: "fra" };

/** Decodes the `ssh <vm> 'echo <b64> | base64 -d | sh'` body back into the guest shell script. */
function decodeSshScript(body: string): string | null {
  const m = /^ssh (\S+) 'echo ([A-Za-z0-9+/=]+) \| base64 -d \| sh'$/.exec(body.trim());
  return m ? Buffer.from(m[2]!, "base64").toString("utf8") : null;
}

function sshMarker(script: string): string {
  const m = /<<FG_EXIT_([A-Za-z0-9_-]+):/.exec(script);
  return m?.[1] ?? "exec";
}

/** Builds a framed exe.dev SSH response (exit status + stdout/stderr) matching a decoded script. */
function framedResponse(script: string, exitCode: number, stdout = "", stderr = ""): string {
  const marker = sshMarker(script);
  const out = Buffer.from(stdout).toString("base64");
  const err = Buffer.from(stderr).toString("base64");
  return (
    `<<FG_OUT_S_${marker}>>${out}<<FG_OUT_E_${marker}>>` +
    `<<FG_ERR_S_${marker}>>${err}<<FG_ERR_E_${marker}>>` +
    `<<FG_EXIT_${marker}:${exitCode}>>`
  );
}

interface SshOverride {
  status: number;
  body: string;
}

interface FakeExeNet {
  net: Net;
  commands: string[];
  sshActive: number;
  sshPeak: number;
  sshPeakByVm: Map<string, number>;
  releaseSsh: () => void;
  setHoldSsh: (hold: boolean) => void;
  setSshHandler: (fn: (vmName: string, script: string) => SshOverride) => void;
}

/**
 * A fake `Net` emulating the exe.dev control plane (`ls`, `resume`, `pause`,
 * `new`) plus a controllable `ssh` leaf for the exec concurrency guard and
 * readiness probes. Guest exec concurrency is observable via the counters, and
 * `ssh` responses can be gated or overridden per call.
 */
function makeFakeExeNet(seed: Array<Record<string, unknown>>, opts?: { holdSsh?: boolean }): FakeExeNet {
  const vms = seed.map((v) => ({ ...v }));
  const commands: string[] = [];
  const sshGates: Array<() => void> = [];
  let holdSsh = opts?.holdSsh ?? false;
  let sshActive = 0;
  let sshPeak = 0;
  const sshActiveByVm = new Map<string, number>();
  const sshPeakByVm = new Map<string, number>();
  let sshHandler: (vmName: string, script: string) => SshOverride = (_vmName, script) => ({
    status: 200,
    body: framedResponse(script, 0),
  });

  const net = {
    async http(
      _dest: string,
      req: { method: string; path: string; body?: string | Uint8Array | AsyncIterable<Uint8Array> },
    ): Promise<HttpResponse> {
      const body = typeof req.body === "string" ? req.body : "";
      const path = req.path ?? "";
      if (path.startsWith("/v1/operations/")) return makeFakeHttpResponse(404, JSON.stringify({ revision: 1 }));
      commands.push(body.trim());
      const tokens = body.trim().split(/\s+/);
      const cmd = tokens[0] ?? "";

      if (cmd === "ls") return makeFakeHttpResponse(200, JSON.stringify({ vms }));

      if (cmd === "resume" || cmd === "pause") {
        const name = tokens[1] ?? "";
        const vm = vms.find((v) => v.vm_name === name) as Record<string, unknown> | undefined;
        const status = cmd === "resume" ? "running" : "paused";
        if (vm) {
          vm.status = status;
          vm.generation = (typeof vm.generation === "number" ? vm.generation : 1) + 1;
        }
        return makeFakeHttpResponse(200, JSON.stringify({ status, vm_name: name, generation: vm?.generation ?? 1, vm }));
      }

      if (cmd === "new") {
        let name = "";
        for (const t of tokens) if (t.startsWith("--name=")) name = t.slice("--name=".length);
        const vm: Record<string, unknown> = { vm_name: name, status: "paused", generation: 1, comment: "", tags: [], region: "fra" };
        vms.push(vm);
        return makeFakeHttpResponse(200, JSON.stringify(vm));
      }

      if (cmd === "ssh") {
        const vmName = tokens[1] ?? "";
        const script = decodeSshScript(body) ?? "";
        sshActive++;
        sshPeak = Math.max(sshPeak, sshActive);
        const active = (sshActiveByVm.get(vmName) ?? 0) + 1;
        sshActiveByVm.set(vmName, active);
        sshPeakByVm.set(vmName, Math.max(sshPeakByVm.get(vmName) ?? 0, active));
        try {
          if (holdSsh) await new Promise<void>((resolve) => sshGates.push(resolve));
          const override = sshHandler(vmName, script);
          return makeFakeHttpResponse(override.status, override.body);
        } finally {
          sshActiveByVm.set(vmName, (sshActiveByVm.get(vmName) ?? 1) - 1);
          sshActive--;
        }
      }

      return makeFakeHttpResponse(200, "{}");
    },
  } as unknown as Net;

  return {
    net,
    commands,
    get sshActive() {
      return sshActive;
    },
    get sshPeak() {
      return sshPeak;
    },
    sshPeakByVm,
    releaseSsh: () => {
      holdSsh = false;
      for (const g of sshGates.splice(0)) g();
    },
    setHoldSsh: (hold: boolean) => {
      holdSsh = hold;
    },
    setSshHandler: (fn: (vmName: string, script: string) => SshOverride) => {
      sshHandler = fn;
    },
  };
}

describe("exe exec hardening", () => {
  describe("concurrency limiting", () => {
    test("caps per-VM in-flight guest execs and releases permits once the leaf completes", async () => {
      const fake = makeFakeExeNet([{ ...RUNNING_VM }], { holdSsh: true });
      const app = createExeProvider({ maxConcurrentExecPerSandbox: 1, maxConcurrentExecGlobal: 10, execSemaphoreWaitMs: 5_000 });
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

      const runs = ["conc-1", "conc-2", "conc-3"].map((k) =>
        inst.run!(makeEffectCtx(k), { machine: "box-a", argv: ["true"], dir: "home", env: {}, timeoutMs: 5_000, timeoutRaw: "PT5S" }, sink),
      );
      await tick(50);
      // Only one exec reaches the leaf; the others queue on the per-VM permit.
      expect(fake.sshActive).toBe(1);
      fake.releaseSsh();
      await Promise.all(runs);
      expect(fake.sshPeak).toBe(1);
    });

    test("caps global in-flight guest execs across the instance", async () => {
      const fake = makeFakeExeNet(
        [
          { ...RUNNING_VM },
          { ...RUNNING_VM, vm_name: "box-b", comment: "fg|v1|exe|att-2|box-b" },
        ],
        { holdSsh: true },
      );
      const app = createExeProvider({ maxConcurrentExecPerSandbox: 10, maxConcurrentExecGlobal: 1, execSemaphoreWaitMs: 5_000 });
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

      const a = inst.run!(makeEffectCtx("glob-1"), { machine: "box-a", argv: ["true"], dir: "home", env: {}, timeoutMs: 5_000, timeoutRaw: "PT5S" }, sink);
      await tick(50);
      expect(fake.sshActive).toBe(1);
      const b = inst.run!(makeEffectCtx("glob-2"), { machine: "box-b", argv: ["true"], dir: "home", env: {}, timeoutMs: 5_000, timeoutRaw: "PT5S" }, sink);
      await tick(50);
      // box-b's exec queues on the global permit while box-a holds it.
      expect(fake.sshActive).toBe(1);
      fake.releaseSsh();
      await Promise.all([a, b]);
      expect(fake.sshPeak).toBe(1);
    });

    test("saturation refuses with SW_PROVIDER_RATE_LIMITED instead of hanging", async () => {
      const fake = makeFakeExeNet([{ ...RUNNING_VM }], { holdSsh: true });
      const app = createExeProvider({ maxConcurrentExecPerSandbox: 1, maxConcurrentExecGlobal: 10, execSemaphoreWaitMs: 50 });
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

      const held = inst.run!(makeEffectCtx("sat-1"), { machine: "box-a", argv: ["true"], dir: "home", env: {}, timeoutMs: 5_000, timeoutRaw: "PT5S" }, sink);
      await tick(50);
      await expect(
        inst.run!(makeEffectCtx("sat-2"), { machine: "box-a", argv: ["true"], dir: "home", env: {}, timeoutMs: 5_000, timeoutRaw: "PT5S" }, sink),
      ).rejects.toMatchObject({ reason: SW_PROVIDER_RATE_LIMITED });
      fake.releaseSsh();
      await held;
    });

    test("releases the permit after an upstream HTTP 500 and after a thrown transport error", async () => {
      const fake = makeFakeExeNet([{ ...RUNNING_VM }]);
      const app = createExeProvider({ maxConcurrentExecPerSandbox: 1, maxConcurrentExecGlobal: 10, execSemaphoreWaitMs: 50 });
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

      fake.setSshHandler(() => ({ status: 500, body: "internal error" }));
      await expect(
        inst.run!(makeEffectCtx("rel-500"), { machine: "box-a", argv: ["true"], dir: "home", env: {}, timeoutMs: 5_000, timeoutRaw: "PT5S" }, sink),
      ).rejects.toBeInstanceOf(OutcomeUnknown);

      fake.setSshHandler(() => {
        throw new Error("connection reset");
      });
      await expect(
        inst.run!(makeEffectCtx("rel-throw"), { machine: "box-a", argv: ["true"], dir: "home", env: {}, timeoutMs: 5_000, timeoutRaw: "PT5S" }, sink),
      ).rejects.toBeInstanceOf(OutcomeUnknown);

      // Both failures must have returned their permits: a fresh run succeeds instead of saturating.
      fake.setSshHandler((_vmName, script) => ({ status: 200, body: framedResponse(script, 0) }));
      const ok = await inst.run!(makeEffectCtx("rel-ok"), { machine: "box-a", argv: ["true"], dir: "home", env: {}, timeoutMs: 5_000, timeoutRaw: "PT5S" }, sink);
      expect(ok.kind).toBe("exited");
      expect(fake.sshActive).toBe(0);
    });

    test("does not throttle control-plane commands with exec permits", async () => {
      const fake = makeFakeExeNet([{ ...RUNNING_VM }], { holdSsh: true });
      const app = createExeProvider({ maxConcurrentExecPerSandbox: 1, maxConcurrentExecGlobal: 1, execSemaphoreWaitMs: 5_000 });
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

      const held = inst.run!(makeEffectCtx("cp-1"), { machine: "box-a", argv: ["true"], dir: "home", env: {}, timeoutMs: 5_000, timeoutRaw: "PT5S" }, sink);
      await tick(50);
      expect(fake.sshActive).toBe(1);

      // `list` only issues `ls --json` (control plane): it must resolve while the exec permit is held.
      const page = await inst.list(makeReadCtx("exe"), { names: [] });
      expect(page.resources.map((r) => r.name)).toEqual(["box-a"]);

      fake.releaseSsh();
      await held;
    });
  });

  describe("readiness probing", () => {
    test("start reports running only after a /bin/true probe exits 0", async () => {
      const fake = makeFakeExeNet([{ ...PAUSED_VM }], { holdSsh: true });
      const app = createExeProvider({ guestExecReadyTimeoutMs: 5_000, guestExecReadyPollMs: 10 });
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

      let resolved = false;
      const started = inst.start!(makeEffectCtx("probe-1"), { resource: "box-a", generation: 1 }).then((r) => {
        resolved = true;
        return r;
      });
      await tick(50);
      // The resume succeeded but the readiness probe is still gated: not yet running.
      expect(resolved).toBe(false);
      expect(fake.sshActive).toBe(1);
      const probeScripts = fake.commands.filter((c) => c.startsWith("ssh ")).map((c) => decodeSshScript(c)).filter((s): s is string => s !== null);
      expect(probeScripts.some((s) => s.includes("/bin/true"))).toBe(true);

      fake.releaseSsh();
      const result = await started;
      expect(result.resource.state.kind).toBe("running");
    });

    test("retries a probe that fails until it exits 0", async () => {
      const fake = makeFakeExeNet([{ ...PAUSED_VM }]);
      const app = createExeProvider({ guestExecReadyTimeoutMs: 5_000, guestExecReadyPollMs: 1 });
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

      let probes = 0;
      fake.setSshHandler((_vmName, script) => {
        probes++;
        return { status: 200, body: framedResponse(script, probes < 3 ? 1 : 0) };
      });

      const result = await inst.start!(makeEffectCtx("probe-retry"), { resource: "box-a", generation: 1 });
      expect(result.resource.state.kind).toBe("running");
      expect(probes).toBe(3);
    });

    test("a probe that never succeeds ends in OutcomeUnknown within the budget", async () => {
      const fake = makeFakeExeNet([{ ...PAUSED_VM }]);
      const app = createExeProvider({ guestExecReadyTimeoutMs: 80, guestExecReadyPollMs: 5 });
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

      fake.setSshHandler((_vmName, script) => ({ status: 200, body: framedResponse(script, 1, "", "agent not listening") }));

      const started = Date.now();
      await expect(inst.start!(makeEffectCtx("probe-fail"), { resource: "box-a", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
      expect(Date.now() - started).toBeLessThan(2_000);
    });

    test("sends no probe for a non-running allocate result", async () => {
      const fake = makeFakeExeNet([]);
      const app = createExeProvider({ guestExecReadyTimeoutMs: 1_000, guestExecReadyPollMs: 1 });
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

      const alloc = await inst.allocate!(makeEffectCtx("alloc-no-probe"), { name: "box-a", spec: {} });
      expect(alloc.resource.state.kind).toBe("stopped");
      expect(fake.commands.some((c) => c.startsWith("ssh "))).toBe(false);
    });
  });

  describe("timeout and error handling", () => {
    test("keeps the guest timeout wrapper for bounded runs", async () => {
      const token = "exe1.timeout-token";
      const mock = startMockExeServer({ token, region: "fra" });
      try {
        const app = createExeProvider({ base: mock.baseUrl });
        const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", makeNet(mock.baseUrl, token)));
        const alloc = await inst.allocate!(makeEffectCtx("t-alloc"), { name: "box-a", spec: {} });
        await inst.start!(makeEffectCtx("t-start"), { resource: "box-a", generation: alloc.resource.generation });

        await inst.run!(
          makeEffectCtx("t-run"),
          { machine: "box-a", argv: ["true"], dir: "home", env: {}, timeoutMs: 5_000, timeoutRaw: "PT5S" },
          sink,
        );
        const runScripts = mock.commands.map((c) => decodeSshScript(c)).filter((s): s is string => s !== null);
        expect(runScripts.some((s) => s.includes("timeout -k 2"))).toBe(true);
      } finally {
        mock.stop();
      }
    });

    test("a staged-stdin integrity mismatch refuses with SW_PROVIDER_FAILED and cleans up", async () => {
      const token = "exe1.corrupt-stdin-token";
      const mock = startMockExeServer({ token, region: "fra" });
      try {
        const app = createExeProvider({ base: mock.baseUrl });
        const baseNet = makeNet(mock.baseUrl, token);
        const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", baseNet));
        const alloc = await inst.allocate!(makeEffectCtx("c-alloc"), { name: "box-a", spec: {} });
        await inst.start!(makeEffectCtx("c-start"), { resource: "box-a", generation: alloc.resource.generation });

        // Corrupt the second staged chunk (p000001) so the verified assembly mismatches.
        const corruptingNet = {
          async http(dest: string, req: { method: string; path: string; body?: string | Uint8Array | AsyncIterable<Uint8Array> }) {
            if (req.method === "POST" && req.path === "/exec" && typeof req.body === "string" && req.body.includes(".d/p000001'")) {
              const corrupted = req.body.replace(/(printf %s )[A-Za-z0-9+/=]+( \| base64 -d > )/, "$1YQ==$2");
              return baseNet.http(dest, { ...req, body: corrupted });
            }
            return baseNet.http(dest, req);
          },
        } as unknown as Net;
        const corruptInst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", corruptingNet));

        const payload = Buffer.alloc(45 * 1024 * 3 + 10);
        for (let i = 0; i < payload.length; i++) payload[i] = (i * 7) & 0xff;
        await expect(
          corruptInst.run!(
            makeEffectCtx("c-run-corrupt"),
            { machine: "box-a", argv: ["cat"], dir: "home", env: {}, stdin: payload, timeoutMs: 30_000, timeoutRaw: "PT30S" },
            sink,
          ),
        ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_FAILED });

        // The staged files are gone.
        const check: Buffer[] = [];
        await inst.run!(
          makeEffectCtx("c-run-check"),
          { machine: "box-a", argv: ["sh", "-c", "ls /tmp/fgexe-in-c-run-corrupt* 2>/dev/null || echo clean"], dir: "home", env: {}, timeoutMs: 10_000, timeoutRaw: "PT10S" },
          { async stdout(c) { check.push(Buffer.from(c)); }, async stderr() {}, truncated() {} },
        );
        expect(Buffer.concat(check).toString("utf8").trim()).toBe("clean");
      } finally {
        mock.stop();
      }
    });

    test("upstream 401 still maps to SW_PROVIDER_CREDENTIALS_EXPIRED", async () => {
      const net = {
        async http(): Promise<HttpResponse> {
          return makeFakeHttpResponse(401, "unauthorized");
        },
      } as unknown as Net;
      const app = createExeProvider();
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", net));
      await expect(inst.list(makeReadCtx("exe"), { names: [] })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
      });
    });
  });
});

// `makeNet` mirrors the exe.test.ts helper so the mock server tests stay self-contained.
function makeNet(baseUrl: string, token: string): Net {
  return {
    async http(_dest: string, req: { method: string; path: string; headers?: Array<[string, string]> | Record<string, string>; json?: unknown; body?: string | Uint8Array | AsyncIterable<Uint8Array>; signal?: AbortSignal }): Promise<HttpResponse> {
      const headers = new Headers(req.headers ?? {});
      headers.set("Authorization", `Bearer ${token}`);
      let body: ConstructorParameters<typeof Response>[0] | undefined;
      if (req.json !== undefined) {
        headers.set("Content-Type", "application/json");
        body = JSON.stringify(req.json);
      } else if (typeof req.body === "string") {
        body = req.body;
      } else if (req.body instanceof Uint8Array) {
        body = Buffer.from(req.body);
      }
      const res = await fetch(`${baseUrl}${req.path}`, {
        method: req.method,
        headers,
        body: body as RequestInit["body"],
        signal: req.signal,
      });
      const buf = new Uint8Array(await res.arrayBuffer());
      const hdrs: Array<[string, string]> = [];
      res.headers.forEach((v, k) => hdrs.push([k, v]));
      return {
        status: res.status,
        headers: hdrs,
        body: buf,
        text() {
          return Buffer.from(buf).toString("utf8");
        },
        json<T>() {
          return JSON.parse(Buffer.from(buf).toString("utf8")) as T;
        },
        header(name: string) {
          return res.headers.get(name) ?? undefined;
        },
      };
    },
  } as unknown as Net;
}

/** A scripted exe.dev `Net`: `ls` lists `vms`, the operations ledger is empty, the rest goes to `on`. */
function scriptedNet(
  vms: Array<Record<string, unknown>>,
  on: (cmd: string, body: string) => HttpResponse | undefined | Promise<HttpResponse | undefined>,
): { net: Net; commands: string[] } {
  const commands: string[] = [];
  const net = {
    async http(_dest: string, req: { path?: string; body?: string | Uint8Array }): Promise<HttpResponse> {
      if ((req.path ?? "").startsWith("/v1/operations/")) return makeFakeHttpResponse(404, JSON.stringify({ revision: 1 }));
      const body = typeof req.body === "string" ? req.body.trim() : "";
      commands.push(body);
      const cmd = body.split(/\s+/)[0] ?? "";
      if (cmd === "ls") return makeFakeHttpResponse(200, JSON.stringify({ vms }));
      return (await on(cmd, body)) ?? makeFakeHttpResponse(200, "{}");
    },
  } as unknown as Net;
  return { net, commands };
}

/** Decoded guest scripts of the `/bin/true` readiness probes among the sent commands. */
function probesIn(commands: string[]): string[] {
  return commands.map((c) => decodeSshScript(c)).filter((s): s is string => s !== null && s.includes("/bin/true"));
}

/** Answers any framed guest script with exit 0. */
function sshOk(body: string): HttpResponse {
  return makeFakeHttpResponse(200, framedResponse(decodeSshScript(body) ?? "", 0));
}

describe("exe exec hardening: review regressions", () => {
  test("stop never probes, even when pause still answers running while it settles", async () => {
    const fake = scriptedNet([{ ...RUNNING_VM }], (cmd, body) => {
      if (cmd === "pause") return makeFakeHttpResponse(200, JSON.stringify({ status: "running", generation: 2 }));
      if (cmd === "ssh") return sshOk(body);
      return undefined;
    });
    const app = createExeProvider({ guestExecReadyTimeoutMs: 5_000, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));
    const started = Date.now();
    const stopped = await inst.stop!(makeEffectCtx("stop-settling"), { resource: "box-a", generation: 1 });
    expect(stopped.action).toBe("stop");
    expect(probesIn(fake.commands)).toEqual([]);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  test("a 403 on the readiness probe refuses at once with the actionable message", async () => {
    const fake = scriptedNet([{ ...PAUSED_VM }], (cmd) => {
      if (cmd === "resume") return makeFakeHttpResponse(200, JSON.stringify({ status: "running", generation: 2 }));
      if (cmd === "ssh") return makeFakeHttpResponse(403, JSON.stringify({ error: "token lacks ssh" }));
      return undefined;
    });
    const app = createExeProvider({ guestExecReadyTimeoutMs: 5_000, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));
    const started = Date.now();
    let failed: unknown;
    try {
      await inst.start!(makeEffectCtx("start-403"), { resource: "box-a", generation: 1 });
    } catch (err) {
      failed = err;
    }
    expect(failed).toMatchObject({ reason: Reason.SW_PROVIDER_FAILED });
    expect((failed as Error).message).toContain("exe.dev denied command");
    expect((failed as Error).message).toContain("ensure EXE_DEV_API_KEY permits");
    // One probe, not a budget's worth of them.
    expect(fake.commands.filter((c) => c.startsWith("ssh "))).toHaveLength(1);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  test("replay paths that re-read a running VM probe it: allocate by attempt key and start when already running", async () => {
    let ready = true;
    const fake = scriptedNet([{ ...RUNNING_VM }], (cmd, body) => {
      if (cmd === "ssh") return ready ? sshOk(body) : makeFakeHttpResponse(200, framedResponse(decodeSshScript(body) ?? "", 255, "", "ssh: connection refused"));
      return undefined;
    });
    const app = createExeProvider({ guestExecReadyTimeoutMs: 60, guestExecReadyPollMs: 5 });
    const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

    // RUNNING_VM's comment carries attempt key `att-1`.
    const again = await inst.allocate!(makeEffectCtx("att-1"), { name: "box-a", spec: {} });
    expect(again.repeated).toBe(true);
    expect(probesIn(fake.commands)).toHaveLength(1);
    expect(fake.commands.some((c) => c.startsWith("new "))).toBe(false);

    fake.commands.length = 0;
    const started = await inst.start!(makeEffectCtx("start-running"), { resource: "box-a", generation: 1 });
    expect(started.changed).toBe(false);
    expect(probesIn(fake.commands)).toHaveLength(1);
    expect(fake.commands.some((c) => c.startsWith("resume "))).toBe(false);

    // With the exec channel down, the retried allocate is an unknown outcome, never a second create.
    ready = false;
    fake.commands.length = 0;
    let failed: unknown;
    try {
      await inst.allocate!(makeEffectCtx("att-1"), { name: "box-a", spec: {} });
    } catch (err) {
      failed = err;
    }
    expect(failed).toBeInstanceOf(OutcomeUnknown);
    expect(fake.commands.some((c) => c.startsWith("new "))).toBe(false);
  });

  test("after one stdin chunk fails, no worker uploads another chunk and cleanup runs once they settle", async () => {
    let inFlight = 0;
    let inFlightAtCleanup = -1;
    const chunkParts: string[] = [];
    let releaseSiblings!: () => void;
    const siblingGate = new Promise<void>((resolve) => {
      releaseSiblings = resolve;
    });
    const fake = scriptedNet([{ ...RUNNING_VM }], async (cmd, body) => {
      if (cmd !== "ssh") return undefined;
      const part = /\.d\/(p\d+)'$/.exec(body)?.[1];
      if (part) {
        chunkParts.push(part);
        inFlight++;
        if (part === "p000000") {
          // The first chunk fails while its siblings are still uploading. They are released
          // by a timer, which cannot run before the failure has propagated through the
          // pending microtasks: the ordering does not depend on how long anything takes.
          setTimeout(releaseSiblings, 0);
        } else {
          await siblingGate;
        }
        inFlight--;
        return part === "p000000" ? makeFakeHttpResponse(400, JSON.stringify({ error: "disk full" })) : makeFakeHttpResponse(200, "");
      }
      const script = decodeSshScript(body) ?? "";
      if (script.startsWith("rm -rf") && !script.includes("mkdir")) inFlightAtCleanup = inFlight;
      return makeFakeHttpResponse(200, "");
    });
    const app = createExeProvider();
    const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", fake.net));

    // 20 chunks of 45 KiB against 8 staging workers: 12 chunks are still unclaimed when chunk 0 fails.
    const payload = Buffer.alloc(45 * 1024 * 20, 7);
    let failed: unknown;
    try {
      await inst.run!(
        makeEffectCtx("stage-fail"),
        { machine: "box-a", argv: ["cat"], dir: "home", env: {}, stdin: payload, timeoutMs: 30_000, timeoutRaw: "PT30S" },
        sink,
      );
    } catch (err) {
      failed = err;
    }
    expect(failed).toMatchObject({ reason: Reason.SW_PROVIDER_FAILED });
    expect((failed as Error).message).toContain("stdin chunk 0 failed (400)");
    // Give a runaway worker time to show itself.
    await tick(80);
    expect(chunkParts.sort()).toEqual(Array.from({ length: 8 }, (_, i) => `p${String(i).padStart(6, "0")}`));
    expect(inFlightAtCleanup).toBe(0);
  });
});
