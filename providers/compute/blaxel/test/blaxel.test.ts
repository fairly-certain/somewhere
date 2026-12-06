import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OutcomeUnknown,
  Reason,
  Refusal,
  SW_PROVIDER_RATE_LIMITED,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  BLAXEL_PREVIEW_TOKEN_HEADER,
  createBlaxelProvider,
  DEFAULT_BLAXEL_API_BASE,
  DEFAULT_BLAXEL_RUN_BASE,
  DEST_BLAXEL_API,
  DEST_BLAXEL_RUN,
  INLINE_STDIN_MAX_BYTES,
  mapBlaxelState,
  resolveBlaxelEndpoints,
} from "../src/provider.ts";
import { startMockBlaxel, type RunningMockBlaxel } from "./mock-blaxel.ts";

function makeBlaxelNet(mock: RunningMockBlaxel, overrideToken?: string): Net {
  return {
    async http(
      dest: string,
      req: {
        method: string;
        path: string;
        json?: unknown;
        headers?: Record<string, string> | Array<[string, string]>;
        signal?: AbortSignal;
      },
    ): Promise<HttpResponse> {
      const base = dest === DEST_BLAXEL_API ? mock.apiBase : mock.runBase;
      const extraHeaders: Record<string, string> = {};
      if (Array.isArray(req.headers)) {
        for (const [k, v] of req.headers) extraHeaders[k] = v;
      } else if (req.headers) {
        Object.assign(extraHeaders, req.headers);
      }
      const resp = await fetch(`${base}${req.path}`, {
        method: req.method,
        headers: {
          Authorization: `Bearer ${overrideToken ?? mock.token}`,
          ...(req.json !== undefined ? { "Content-Type": "application/json" } : {}),
          ...extraHeaders,
        },
        body: req.json !== undefined ? JSON.stringify(req.json) : undefined,
        signal: req.signal,
        tls: { rejectUnauthorized: false },
      } as RequestInit);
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
      };
    },
  } as unknown as Net;
}

function makeCx(key: string) {
  return {
    attempt: { operation: key, restart: 0, fence: 1 },
    key,
    daemon: { id: "daemon-1" },
    capability: "test",
    signal: new AbortController().signal,
    metadata: {},
  };
}

function makeReadCx(instance = "blaxel-test") {
  return {
    instance,
    clock: { now: () => new Date("2026-12-06T00:00:00Z"), isManual: () => true },
    signal: new AbortController().signal,
  };
}

function collectOutput(): { writer: RunOutputWriter; stdout: () => string; stderr: () => string } {
  const outChunks: Buffer[] = [];
  const errChunks: Buffer[] = [];
  return {
    writer: {
      stdout: async (chunk) => {
        outChunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
      },
      stderr: async (chunk) => {
        errChunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
      },
      truncated: () => {},
    },
    stdout: () => Buffer.concat(outChunks).toString("utf8"),
    stderr: () => Buffer.concat(errChunks).toString("utf8"),
  };
}

describe("provider-blaxel manifest, validation, and full @blaxel/core@0.3.42 lifecycle", () => {
  test("declares destinations, validates URLs, requires workspace, and maps exact Blaxel statuses", () => {
    const app = createBlaxelProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-blaxel");
    const provider = manifest.provider as Record<string, unknown>;
    expect(provider.kind).toBe("blaxel");
    expect(provider.verbs).toEqual([
      "inventory",
      "allocate",
      "start",
      "stop",
      "run",
      "capture",
      "restore",
      "delete",
    ]);
    expect(provider.ready).toEqual(["api"]);
    expect(manifest.destinations).toEqual([
      { name: DEST_BLAXEL_API, base: DEFAULT_BLAXEL_API_BASE, account: "BL_API_KEY", credential: "bearer" },
      { name: DEST_BLAXEL_RUN, base: DEFAULT_BLAXEL_RUN_BASE, account: "BL_API_KEY", credential: "bearer" },
    ]);

    // Base URL validation rejects non-loopback http, credentials, query strings, fragments
    expect(() => resolveBlaxelEndpoints({ apiBase: "http://api.blaxel.ai/v0" })).toThrow();
    expect(() => resolveBlaxelEndpoints({ apiBase: "https://user:pass@api.blaxel.ai/v0" })).toThrow();
    expect(() => resolveBlaxelEndpoints({ runBase: "https://run.blaxel.ai?foo=bar" })).toThrow();
    expect(() => resolveBlaxelEndpoints({ runBase: "https://run.blaxel.ai#frag" })).toThrow();
    expect(resolveBlaxelEndpoints({ apiBase: "http://127.0.0.1:8080/v0/" }).apiBase).toBe(
      "http://127.0.0.1:8080/v0",
    );

    // Status mapping: never map missing/unknown to running
    expect(mapBlaxelState("DEPLOYED").kind).toBe("running");
    expect(mapBlaxelState("ARCHIVED").kind).toBe("stopped");
    expect(mapBlaxelState("DEPLOYING").kind).toBe("moving");
    expect(mapBlaxelState("ARCHIVING").kind).toBe("moving");
    expect(mapBlaxelState("UNARCHIVING").kind).toBe("moving");
    expect(mapBlaxelState("FAILED").kind).toBe("broken");
    expect(mapBlaxelState("TERMINATED").kind).toBe("broken");
    expect(mapBlaxelState(undefined).kind).toBe("moving");
    expect(mapBlaxelState("").kind).toBe("moving");

    // Missing workspace refuses configuration
    const savedWs = process.env.BL_WORKSPACE;
    delete process.env.BL_WORKSPACE;
    try {
      expect(() =>
        app.spec.configure(
          {},
          { instance: "blaxel-no-ws", clock: makeReadCx().clock, net: {} as unknown as Net },
        ),
      ).toThrow(/workspace is required/i);
    } finally {
      if (savedWs !== undefined) process.env.BL_WORKSPACE = savedWs;
    }
  });

  test("allocate -> run -> archive/unarchive -> snapshot -> restore (in_place & fork) -> preview tokens -> retire -> delete", async () => {
    const dir = mkdtempSync(join(tmpdir(), "blaxel-unit-"));
    const mock = await startMockBlaxel(dir, 0, { workspace: "acme" });
    try {
      const app = createBlaxelProvider({
        apiBase: mock.apiBase,
        runBase: mock.runBase,
        guestExecReadyPollMs: 10,
        lifecyclePollMs: 10,
      });
      const inst = await app.spec.configure(
        { workspace: "acme", memory_mib: 4096, expose_ports: [8080] },
        { instance: "blaxel-test", clock: makeReadCx().clock, net: makeBlaxelNet(mock) },
      );

      const ready = await inst.checkReady!("api");
      expect(ready.holds).toBe(true);
      expect(ready.detail).toContain("workspace acme");

      // allocate -> ARCHIVED (stopped) per Allocator contract; start -> DEPLOYED (running)
      const alloc = await inst.allocate!(makeCx("k-alloc"), { name: "box-1", spec: {} });
      expect(alloc.action).toBe("create");
      expect(alloc.resource.name).toBe("box-1");
      expect(alloc.resource.state.kind).toBe("stopped");
      expect(alloc.resource.generation).toBeGreaterThanOrEqual(1);
      const initGen = alloc.resource.generation;

      // idempotent replay on allocate
      const replayAlloc = await inst.allocate!(makeCx("k-alloc"), { name: "box-1", spec: {} });
      expect(replayAlloc.repeated).toBe(true);
      expect(replayAlloc.resource.id).toBe(alloc.resource.id);
      expect(replayAlloc.resource.generation).toBe(initGen);

      // start (unarchive) -> DEPLOYED (running), no fake generation bump
      const booted = await inst.start!(makeCx("k-boot"), { resource: "box-1", generation: initGen });
      expect(booted.changed).toBe(true);
      expect(booted.resource.state.kind).toBe("running");
      expect(booted.resource.generation).toBe(initGen);

      // preview creates real Blaxel preview + token and reuses token on repeat call
      const preview1 = await inst.preview!(makeReadCx(), "box-1", 8080);
      expect(preview1.url).toBe("https://preview-8080-box-1-acme.blaxel.run");
      expect(preview1.token_protected).toBe(true);
      expect(preview1.headers?.[BLAXEL_PREVIEW_TOKEN_HEADER]).toMatch(/^blpt_/);
      const preview2 = await inst.preview!(makeReadCx(), "box-1", 8080);
      expect(preview2).toEqual(preview1);

      // run: split stdout/stderr + exit code + env + workspace header consistency
      const out1 = collectOutput();
      const ran1 = await inst.run!(
        makeCx("k-run-1"),
        {
          machine: "box-1",
          argv: ["sh", "-c", "printf 'hello-%s\\n' \"$GREETING\"; printf 'hello-err\\n' >&2; exit 7"],
          dir: "home",
          env: { GREETING: "world" },
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out1.writer,
      );
      expect(ran1).toEqual({ kind: "exited", status: 7 });
      expect(out1.stdout()).toBe("hello-world\n");
      expect(out1.stderr()).toBe("hello-err\n");
      expect(mock.execLog.at(-1)?.headerWorkspace).toBe("acme");
      expect(mock.execLog.at(-1)?.workingDir).toBeUndefined();

      // run: binary inline stdin + under_home (no double workingDir prefixing)
      const binPayload = Uint8Array.from([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x42]);
      const expectedBinHash = createHash("sha256").update(binPayload).digest("hex");
      const out2 = collectOutput();
      const ran2 = await inst.run!(
        makeCx("k-run-2"),
        {
          machine: "box-1",
          argv: ["sh", "-c", "mkdir -p sub && cat > sub/bin.dat && (sha256sum sub/bin.dat 2>/dev/null || shasum -a 256 sub/bin.dat) | awk '{print $1}'"],
          dir: "home",
          stdin: binPayload,
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out2.writer,
      );
      expect(ran2).toEqual({ kind: "exited", status: 0 });
      expect(out2.stdout().trim()).toBe(expectedBinHash);

      const out3 = collectOutput();
      const ran3 = await inst.run!(
        makeCx("k-run-3"),
        {
          machine: "box-1",
          argv: ["sh", "-c", "ls bin.dat"],
          dir: { under_home: "sub" },
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out3.writer,
      );
      expect(ran3).toEqual({ kind: "exited", status: 0 });
      expect(out3.stdout().trim()).toBe("bin.dat");

      // run: large stdin > INLINE_STDIN_MAX_BYTES uses stageStdinVerified
      const bigPayload = Buffer.alloc(INLINE_STDIN_MAX_BYTES + 4096);
      for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = (i * 31) & 0xff;
      const expectedBigHash = createHash("sha256").update(bigPayload).digest("hex");
      const out4 = collectOutput();
      const ran4 = await inst.run!(
        makeCx("k-run-big"),
        {
          machine: "box-1",
          argv: ["sh", "-c", "(sha256sum 2>/dev/null || shasum -a 256) | awk '{print $1}'"],
          dir: "home",
          stdin: bigPayload,
          timeoutMs: 20_000,
          timeoutRaw: "PT20S",
        },
        out4.writer,
      );
      expect(ran4).toEqual({ kind: "exited", status: 0 });
      expect(out4.stdout().trim()).toBe(expectedBigHash);

      // stop (archive) -> no fake generation bump; run returns not_running -> start (unarchive)
      const stopped = await inst.stop!(makeCx("k-stop"), { resource: "box-1", generation: initGen });
      expect(stopped.changed).toBe(true);
      expect(stopped.resource.state.kind).toBe("stopped");
      expect(stopped.resource.generation).toBe(initGen);

      const ranStopped = await inst.run!(
        makeCx("k-run-stopped"),
        { machine: "box-1", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collectOutput().writer,
      );
      expect(ranStopped.kind).toBe("not_running");

      const started = await inst.start!(makeCx("k-start"), { resource: "box-1", generation: initGen });
      expect(started.changed).toBe(true);
      expect(started.resource.state.kind).toBe("running");
      expect(started.resource.generation).toBe(initGen);

      // stop before capture
      await inst.stop!(makeCx("k-stop-cap"), { resource: "box-1", generation: initGen });

      // capture -> POST /snapshots
      const cap = await inst.capture!(makeCx("k-cap"), { resource: "box-1", generation: initGen });
      expect(cap.action).toBe("checkpoint");
      expect(cap.capture).toStartWith("blaxel-test::");

      // restore in_place -> native restore + PUT labels + archive (ends stopped!)
      const restoredInPlace = await inst.restore!(makeCx("k-res-inplace"), {
        capture: cap.capture,
        into: { in_place: { resource: "box-1", generation: initGen } },
      });
      expect(restoredInPlace.action).toBe("restore");
      expect(restoredInPlace.resource.id).toBe(alloc.resource.id);
      expect(restoredInPlace.resource.generation).toBe(initGen + 1);
      expect(restoredInPlace.resource.state.kind).toBe("stopped");
      expect(restoredInPlace.resource.metadata?.["sw.resource_id"]).toBe(alloc.resource.id);
      expect(restoredInPlace.resource.metadata?.["sw.generation"]).toBe(String(initGen + 1));

      // restore into new sandbox -> POST /snapshots/{id}/fork + PUT labels + archive (ends stopped!)
      const restoredNew = await inst.restore!(makeCx("k-res-new"), {
        capture: cap.capture,
        into: { new: { name: "box-clone", spec: {} } },
      });
      expect(restoredNew.resource.name).toBe("box-clone");
      expect(restoredNew.resource.state.kind).toBe("stopped");
      expect(restoredNew.resource.generation).toBeGreaterThan(restoredInPlace.resource.generation);

      // economics defaults to payg unless plan=free/included_pool
      const econ = await inst.economics!(makeReadCx());
      expect(econ.billing_model).toBe("payg");
      expect(econ.tiers.every((t) => t.stopped_usd_per_day === 0)).toBe(true);

      const freeInst = await app.spec.configure(
        { workspace: "acme", plan: "free" },
        { instance: "blaxel-free", clock: makeReadCx().clock, net: makeBlaxelNet(mock) },
      );
      expect((await freeInst.economics!(makeReadCx())).billing_model).toBe("included_pool");

      // retire & delete (both sandboxes are already stopped after restore!)
      const retired = await inst.retire!(makeCx("k-retire"), { capture: cap.capture, resource: "box-1" });
      expect(retired.action).toBe("retire");
      expect(mock.snapshots.size).toBe(0);

      const del1 = await inst.delete!(makeCx("k-del-1"), {
        id: restoredInPlace.resource.id,
        generation: restoredInPlace.resource.generation,
      });
      expect(del1.action).toBe("delete");
      const del2 = await inst.delete!(makeCx("k-del-2"), {
        id: restoredNew.resource.id,
        generation: restoredNew.resource.generation,
      });
      expect(del2.action).toBe("delete");
      expect(mock.sandboxes.size).toBe(0);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("refuses 401, invalid env keys, invalid under_home, never re-executes on OutcomeUnknown, and enforces concurrency", async () => {
    const dir = mkdtempSync(join(tmpdir(), "blaxel-err-"));
    const mock = await startMockBlaxel(dir, 0, { workspace: "default" });
    try {
      const app = createBlaxelProvider({
        apiBase: mock.apiBase,
        runBase: mock.runBase,
        maxConcurrentExecPerSandbox: 1,
        execSemaphoreWaitMs: 30,
        guestExecReadyPollMs: 10,
      });

      const badInst = await app.spec.configure(
        { workspace: "default" },
        { instance: "blaxel-bad", clock: makeReadCx().clock, net: makeBlaxelNet(mock, "wrong_key") },
      );
      await expect(badInst.list(makeReadCx("blaxel-bad"), { names: [] })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
      });

      const inst = await app.spec.configure(
        { workspace: "default" },
        { instance: "blaxel-ok", clock: makeReadCx().clock, net: makeBlaxelNet(mock) },
      );
      await inst.allocate!(makeCx("k-a"), { name: "box-err", spec: {} });
      await inst.start!(makeCx("k-a-start"), { resource: "box-err" });

      // Invalid POSIX env key refused before hitting upstream
      await expect(
        inst.run!(
          makeCx("k-bad-env"),
          {
            machine: "box-err",
            argv: ["true"],
            dir: "home",
            env: { "BAD-KEY": "1" },
            timeoutMs: 5_000,
            timeoutRaw: "PT5S",
          },
          collectOutput().writer,
        ),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

      // Invalid under_home path traversal refused before hitting upstream
      await expect(
        inst.run!(
          makeCx("k-bad-dir"),
          { machine: "box-err", argv: ["pwd"], dir: { under_home: "../etc" }, timeoutMs: 5_000, timeoutRaw: "PT5S" },
          collectOutput().writer,
        ),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED });

      // Warm runningCache, then inject 500 on /process -> must throw OutcomeUnknown WITHOUT re-executing!
      await inst.run!(
        makeCx("k-warm"),
        { machine: "box-err", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collectOutput().writer,
      );
      const countBefore = mock.server.requests.filter((r) => r.path.endsWith("/process")).length;
      mock.server.injectStatus(500, { error: "boom" }, { method: "POST", pathPrefix: "/run/" });
      await expect(
        inst.run!(
          makeCx("k-500"),
          { machine: "box-err", argv: ["echo", "once"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          collectOutput().writer,
        ),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
      const countAfter = mock.server.requests.filter((r) => r.path.endsWith("/process")).length;
      expect(countAfter - countBefore).toBe(1);

      // Missing exitCode fails closed
      mock.server.injectStatus(200, { status: "completed", stdout: "hi" }, { method: "POST", pathPrefix: "/run/" });
      await expect(
        inst.run!(
          makeCx("k-no-exit"),
          { machine: "box-err", argv: ["echo", "hi"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          collectOutput().writer,
        ),
      ).rejects.toThrow();

      // Concurrency saturation -> SW_PROVIDER_RATE_LIMITED
      const p1 = inst.run!(
        makeCx("k-slow-1"),
        { machine: "box-err", argv: ["sleep", "0.2"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collectOutput().writer,
      );
      await Bun.sleep(10);
      let rateErr: unknown;
      try {
        await inst.run!(
          makeCx("k-slow-2"),
          { machine: "box-err", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          collectOutput().writer,
        );
      } catch (err) {
        rateErr = err;
      }
      await p1;
      expect(rateErr).toBeInstanceOf(Refusal);
      expect((rateErr as Refusal).reason).toBe(SW_PROVIDER_RATE_LIMITED);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
