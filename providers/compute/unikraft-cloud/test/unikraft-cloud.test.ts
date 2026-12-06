import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OutcomeUnknown,
  Reason,
  Refusal,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  createUnikraftCloudProvider,
  DEFAULT_UNIKRAFT_API_BASE,
  DEFAULT_UNIKRAFT_METRO,
  DEST_UNIKRAFT_API,
  mapUnikraftState,
  resolveUnikraftEndpoint,
} from "../src/provider.ts";
import { startMockUnikraftCloud, type RunningMockUnikraft } from "./mock-unikraft-cloud.ts";

function makeUkcNet(mock: RunningMockUnikraft, overrideToken?: string): Net {
  return {
    async http(
      _dest: string,
      req: {
        method: string;
        path: string;
        json?: unknown;
        headers?: Record<string, string> | Array<[string, string]>;
        signal?: AbortSignal;
      },
    ): Promise<HttpResponse> {
      const extraHeaders: Record<string, string> = {};
      if (Array.isArray(req.headers)) {
        for (const [k, v] of req.headers) extraHeaders[k] = v;
      } else if (req.headers) {
        Object.assign(extraHeaders, req.headers);
      }
      const resp = await fetch(`${mock.baseUrl}${req.path}`, {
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

function makeReadCx(instance = "ukc-test") {
  return {
    instance,
    clock: { now: () => new Date("2026-12-06T00:00:00Z"), isManual: () => true },
    signal: new AbortController().signal,
  };
}

function collectOutput(): {
  writer: RunOutputWriter;
  stdout: () => string;
  stderr: () => string;
  stdoutBytes: () => Uint8Array;
  stderrBytes: () => Uint8Array;
} {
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
    stdoutBytes: () => new Uint8Array(Buffer.concat(outChunks)),
    stderrBytes: () => new Uint8Array(Buffer.concat(errChunks)),
  };
}

describe("provider-unikraft-cloud manifest, metro/URL validation, and @unikraft/cloud@0.3.0 lifecycle", () => {
  test("defaults to metro fra, strips trailing /v1, validates URLs, maps states, and derives jurisdiction per metro", async () => {
    expect(DEFAULT_UNIKRAFT_METRO).toBe("fra");
    expect(DEFAULT_UNIKRAFT_API_BASE).toBe("https://api.fra.unikraft.cloud");

    const app = createUnikraftCloudProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-unikraft-cloud");
    const provider = manifest.provider as Record<string, unknown>;
    expect(provider.kind).toBe("unikraft-cloud");
    expect(manifest.destinations).toEqual([
      { name: DEST_UNIKRAFT_API, base: DEFAULT_UNIKRAFT_API_BASE, account: "UKC_TOKEN", credential: "bearer" },
    ]);

    // Trailing /v1 stripped so routes never duplicate /v1/v1/...
    expect(resolveUnikraftEndpoint({ base: "https://api.dal.unikraft.cloud/v1/" })).toEqual({
      base: "https://api.dal.unikraft.cloud",
      manifestMetro: "dal",
    });
    expect(resolveUnikraftEndpoint({ base: "https://api.fra0.unikraft.cloud/v1" })).toEqual({
      base: "https://api.fra0.unikraft.cloud",
      manifestMetro: "fra0",
    });

    // Rejects invalid base URLs (non-loopback http, credentials, query, fragment)
    expect(() => resolveUnikraftEndpoint({ base: "http://api.fra.unikraft.cloud" })).toThrow();
    expect(() => resolveUnikraftEndpoint({ base: "https://user:pass@api.fra.unikraft.cloud" })).toThrow();
    expect(() => resolveUnikraftEndpoint({ base: "https://api.fra.unikraft.cloud?x=1" })).toThrow();
    expect(() => resolveUnikraftEndpoint({ base: "https://api.fra.unikraft.cloud#h" })).toThrow();

    // State mapping never coerces missing state to running
    expect(mapUnikraftState("running").kind).toBe("running");
    expect(mapUnikraftState("stopped").kind).toBe("stopped");
    expect(mapUnikraftState("standby").kind).toBe("stopped");
    expect(mapUnikraftState("starting").kind).toBe("moving");
    expect(mapUnikraftState("draining").kind).toBe("moving");
    expect(mapUnikraftState("stopping").kind).toBe("moving");
    expect(mapUnikraftState("suspending").kind).toBe("moving");
    expect(mapUnikraftState(undefined).kind).toBe("moving");

    // Metro mismatch refuses clearly
    const dummyNet = {} as unknown as Net;
    expect(() =>
      app.spec.configure(
        { metro: "dal" },
        { instance: "ukc-dal", clock: makeReadCx().clock, net: dummyNet },
      ),
    ).toThrow(/SW_UNIKRAFT_API_BASE=https:\/\/api\.dal\.unikraft\.cloud/);

    // Jurisdiction derived from metro: fra -> eu_sovereign, dal/sfo/was/sin -> us_entity
    const dalApp = createUnikraftCloudProvider({ base: "https://api.dal.unikraft.cloud" });
    const dalInst = await dalApp.spec.configure(
      { metro: "dal" },
      { instance: "ukc-dal", clock: makeReadCx().clock, net: dummyNet },
    );
    const dalEcon = await dalInst.economics!(makeReadCx("ukc-dal"));
    expect(dalEcon.billing_model).toBe("payg");
    expect(dalEcon.data_locality?.residency).toBe("us");
    expect(dalEcon.data_locality?.jurisdiction).toBe("us_entity");
  });

  test("allocate (with sandbox plugin) -> start -> plugin exec (fast-path, stdin, large binary, under_home) -> stop -> checkpoint -> safe restore (in_place & new) -> retire -> delete", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ukc-unit-"));
    const mock = await startMockUnikraftCloud(dir, 0, { metro: "fra" });
    try {
      const app = createUnikraftCloudProvider({
        base: mock.baseUrl,
        guestExecReadyPollMs: 10,
        lifecyclePollMs: 10,
      });
      const inst = await app.spec.configure(
        { metro: "fra", memory_mib: 2048, expose_ports: [8080] },
        { instance: "ukc-test", clock: makeReadCx().clock, net: makeUkcNet(mock) },
      );

      const ready = await inst.checkReady!("api");
      expect(ready.holds).toBe(true);
      expect(ready.detail).toContain("fra");

      // allocate attaches sandbox plugin, uses debian-slim:latest, scale_to_zero off, starts stopped
      const alloc = await inst.allocate!(makeCx("k-alloc"), { name: "micro-1", spec: {} });
      expect(alloc.action).toBe("create");
      expect(alloc.resource.name).toBe("micro-1");
      expect(alloc.resource.state.kind).toBe("stopped");
      const initGen = alloc.resource.generation;
      expect(mock.createPayloads[0]?.plugins).toEqual([{ name: "sandbox", image: "plugins/sandbox:latest" }]);
      expect(mock.createPayloads[0]?.image).toBe("debian-slim:latest");
      expect(mock.createPayloads[0]?.scale_to_zero).toEqual({ policy: "off" });

      // start via PUT /v1/instances/{uuid}/start (probes sandbox plugin)
      const started = await inst.start!(makeCx("k-boot"), { resource: "micro-1", generation: initGen });
      expect(started.changed).toBe(true);
      expect(started.resource.state.kind).toBe("running");
      expect(started.resource.generation).toBe(initGen);
      expect(started.resource.address).toBe("https://micro-1.fra.kraft.host");

      // preview uses service_group.domains[0].fqdn
      const preview = await inst.preview!(makeReadCx(), "micro-1", 8080);
      expect(preview.url).toBe("https://micro-1.fra.kraft.host");
      expect(preview.token_protected).toBe(false);

      // run without stdin (1-RTT blocking plugin exec with base64 logs + env)
      const out1 = collectOutput();
      const ran1 = await inst.run!(
        makeCx("k-run-1"),
        {
          machine: "micro-1",
          argv: ["sh", "-c", "printf 'ukc-%s\\n' \"$TAG\"; printf 'ukc-err\\n' >&2; exit 5"],
          dir: "home",
          env: { TAG: "plugin" },
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out1.writer,
      );
      expect(ran1).toEqual({ kind: "exited", status: 5 });
      expect(out1.stdout()).toBe("ukc-plugin\n");
      expect(out1.stderr()).toBe("ukc-err\n");

      // run with binary stdin via POST .../commands/{uuid}/stdin + wait_timeout + logs
      const binPayload = Uint8Array.from([0x00, 0xff, 0x10, 0xaa, 0xbb]);
      const expectedBinHash = createHash("sha256").update(binPayload).digest("hex");
      const out2 = collectOutput();
      const ran2 = await inst.run!(
        makeCx("k-run-2"),
        {
          machine: "micro-1",
          argv: ["sh", "-c", "mkdir -p work && cat > work/payload.bin && (sha256sum work/payload.bin 2>/dev/null || shasum -a 256 work/payload.bin) | awk '{print $1}'"],
          dir: "home",
          stdin: binPayload,
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out2.writer,
      );
      expect(ran2).toEqual({ kind: "exited", status: 0 });
      expect(out2.stdout().trim()).toBe(expectedBinHash);

      const outSub = collectOutput();
      const ranSub = await inst.run!(
        makeCx("k-run-sub"),
        {
          machine: "micro-1",
          argv: ["sh", "-c", "ls payload.bin"],
          dir: { under_home: "work" },
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        outSub.writer,
      );
      expect(ranSub).toEqual({ kind: "exited", status: 0 });
      expect(outSub.stdout().trim()).toBe("payload.bin");

      // run: large binary stdin (196 KiB) streamed cleanly via plugin /stdin chunks
      const bigPayload = Buffer.alloc(196 * 1024 + 37);
      for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = (i * 17) & 0xff;
      const expectedBigHash = createHash("sha256").update(bigPayload).digest("hex");
      const outBig = collectOutput();
      const ranBig = await inst.run!(
        makeCx("k-run-big"),
        {
          machine: "micro-1",
          argv: ["sh", "-c", "(sha256sum 2>/dev/null || shasum -a 256) | awk '{print $1}'"],
          dir: "home",
          stdin: bigPayload,
          timeoutMs: 20_000,
          timeoutRaw: "PT20S",
        },
        outBig.writer,
      );
      expect(ranBig).toEqual({ kind: "exited", status: 0 });
      expect(outBig.stdout().trim()).toBe(expectedBigHash);

      // stop via PUT /v1/instances/{uuid}/stop (no fake generation bump)
      const stopped = await inst.stop!(makeCx("k-stop"), { resource: "micro-1", generation: initGen });
      expect(stopped.changed).toBe(true);
      expect(stopped.resource.state.kind).toBe("stopped");
      expect(stopped.resource.generation).toBe(initGen);

      // capture via POST /v1/instances/checkpoints
      const cap = await inst.capture!(makeCx("k-cap"), { resource: "micro-1", generation: initGen });
      expect(cap.action).toBe("checkpoint");
      expect(cap.capture).toStartWith("ukc-test::");

      // restore in_place: creates replacement from checkpoint FIRST (without plugins), ends stopped, deletes old
      const restoredInPlace = await inst.restore!(makeCx("k-res-in"), {
        capture: cap.capture,
        into: { in_place: { resource: "micro-1", generation: initGen } },
      });
      expect(restoredInPlace.resource.id).toBe(alloc.resource.id);
      expect(restoredInPlace.resource.generation).toBe(initGen + 1);
      expect(restoredInPlace.resource.state.kind).toBe("stopped");
      expect(restoredInPlace.resource.metadata?.["sw.resource_id"]).toBe(alloc.resource.id);
      expect(restoredInPlace.resource.metadata?.["sw.generation"]).toBe(String(initGen + 1));

      // restore into new microVM: starts stopped, carries checkpoint without duplicate plugins
      const restoredNew = await inst.restore!(makeCx("k-res-new"), {
        capture: cap.capture,
        into: { new: { name: "micro-2", spec: {} } },
      });
      expect(restoredNew.resource.name).toBe("micro-2");
      expect(restoredNew.resource.state.kind).toBe("stopped");

      // economics: eu_sovereign for fra, payg by default
      const econ = await inst.economics!(makeReadCx());
      expect(econ.billing_model).toBe("payg");
      expect(econ.data_locality?.residency).toBe("eu");
      expect(econ.data_locality?.jurisdiction).toBe("eu_sovereign");

      // retire & delete (both instances already stopped after restore)
      await inst.retire!(makeCx("k-retire"), { capture: cap.capture, resource: "micro-1" });
      expect(mock.checkpoints.size).toBe(0);

      await inst.delete!(makeCx("k-del-1"), {
        id: restoredInPlace.resource.id,
        generation: restoredInPlace.resource.generation,
      });
      await inst.delete!(makeCx("k-del-2"), {
        id: restoredNew.resource.id,
        generation: restoredNew.resource.generation,
      });
      expect(mock.instances.size).toBe(0);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("refuses preview without service_group, enforces strict envelopes, never re-executes on OutcomeUnknown, and refuses 401", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ukc-err-"));
    const mock = await startMockUnikraftCloud(dir, 0, { metro: "fra" });
    try {
      const app = createUnikraftCloudProvider({
        base: mock.baseUrl,
        guestExecReadyPollMs: 10,
        lifecyclePollMs: 10,
      });
      const badInst = await app.spec.configure(
        { metro: "fra" },
        { instance: "ukc-bad", clock: makeReadCx().clock, net: makeUkcNet(mock, "bad_token") },
      );
      await expect(badInst.list(makeReadCx("ukc-bad"), { names: [] })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
      });

      // Configure WITHOUT expose_ports -> no service_group attached -> preview refuses cleanly
      const inst = await app.spec.configure(
        { metro: "fra" },
        { instance: "ukc-ok", clock: makeReadCx().clock, net: makeUkcNet(mock) },
      );
      const created = await inst.allocate!(makeCx("k-alloc"), { name: "micro-err", spec: {} });
      await inst.start!(makeCx("k-start"), { resource: "micro-err", generation: created.resource.generation });

      await expect(inst.preview!(makeReadCx("ukc-ok"), "micro-err", 8080)).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      });

      // Warm runningCache, then inject 500 on plugin /commands -> must throw OutcomeUnknown WITHOUT re-executing!
      await inst.run!(
        makeCx("k-warm"),
        { machine: "micro-err", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collectOutput().writer,
      );
      const countBefore = mock.server.requests.filter((r) => r.path.endsWith("/commands") && r.method === "POST").length;
      mock.server.injectStatus(500, { status: "error", message: "boom" }, { method: "POST", pathPrefix: "/v1/instances/" });
      await expect(
        inst.run!(
          makeCx("k-500"),
          { machine: "micro-err", argv: ["echo", "once"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          collectOutput().writer,
        ),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
      const countAfter = mock.server.requests.filter((r) => r.path.endsWith("/commands") && r.method === "POST").length;
      expect(countAfter - countBefore).toBe(1);

      // Strict envelope: per-item status="error" on checkpoint creation surfaces Refusal
      await inst.stop!(makeCx("k-stop-err"), { resource: "micro-err", generation: created.resource.generation });
      mock.server.injectStatus(
        200,
        { status: "success", data: { instances: [{ status: "error", message: "quota reached" }] } },
        { method: "POST", pathPrefix: "/v1/instances/checkpoints" },
      );
      let caught: unknown;
      try {
        await inst.capture!(makeCx("k-cap-err"), { resource: "micro-err", generation: created.resource.generation });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Refusal);
      expect((caught as Refusal).message).toContain("quota reached");

      // Safe restore: missing checkpoint refuses BEFORE deleting existing instance
      await expect(
        inst.restore!(makeCx("k-res-missing"), {
          capture: "ukc-ok::nonexistent-cp",
          into: { in_place: { resource: "micro-err", generation: created.resource.generation } },
        }),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TARGET_ABSENT });
      expect(mock.instances.size).toBe(1);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fork restore overrides sw.resource_id/generation/restore_attempt; binary exec & truncated inline logs; timeout kills command; safe in_place replay & capture/restore lookup", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ukc-hardening-"));
    const mock = await startMockUnikraftCloud(dir, 0, {
      metro: "fra",
      disableOperationsLedger: true,
      inlineLogCapBytes: 4,
    });
    try {
      const app = createUnikraftCloudProvider({
        base: mock.baseUrl,
        guestExecReadyPollMs: 10,
        lifecyclePollMs: 10,
        lifecycleSettleTimeoutMs: 500,
      });
      const inst = await app.spec.configure(
        { metro: "fra", memory_mib: 2048 },
        { instance: "ukc-hard", clock: makeReadCx().clock, net: makeUkcNet(mock) },
      );

      // 1. Allocate -> capture -> in_place restore -> capture again -> fork (new) restore
      // Verifies that checkpoint-inherited sw.resource_id & sw.restore_attempt from in_place are overridden!
      const src = await inst.allocate!(makeCx("k-src"), { name: "src-vm", spec: {} });
      const cap1 = await inst.capture!(makeCx("k-cap-1"), { resource: "src-vm", generation: src.resource.generation });
      const inPlace = await inst.restore!(makeCx("k-inplace-1"), {
        capture: cap1.capture,
        into: { in_place: { resource: "src-vm", generation: src.resource.generation } },
      });
      expect(inPlace.resource.id).toBe(src.resource.id);
      const cap2 = await inst.capture!(makeCx("k-cap-2"), {
        resource: "src-vm",
        generation: inPlace.resource.generation,
      });
      const forked = await inst.restore!(makeCx("k-fork-1"), {
        capture: cap2.capture,
        into: { new: { name: "fork-vm", spec: {} } },
      });
      expect(forked.resource.name).toBe("fork-vm");
      expect(forked.resource.id).not.toBe(src.resource.id);
      expect(forked.resource.generation).toBe(1);
      expect(forked.resource.metadata?.["sw.resource_id"]).toBe(forked.resource.id);
      expect(forked.resource.metadata?.["sw.generation"]).toBe("1");
      expect(forked.resource.metadata?.["sw.restore_attempt"]).toBe("k-fork-1");

      // 2. Binary-safe exec output (inline truncated -> full /logs fetch preserves non-UTF8 bytes verbatim)
      await inst.start!(makeCx("k-start-fork"), { resource: "fork-vm", generation: forked.resource.generation });
      const binOut = collectOutput();
      const binRes = await inst.run!(
        makeCx("k-bin-out"),
        {
          machine: "fork-vm",
          argv: ["sh", "-c", "printf '\\377\\000\\001\\376\\252\\273' ; printf '\\376\\000\\377' >&2"],
          dir: "home",
          timeoutMs: 10_000,
          timeoutRaw: "PT10S",
        },
        binOut.writer,
      );
      expect(binRes).toEqual({ kind: "exited", status: 0 });
      expect([...binOut.stdoutBytes()]).toEqual([0xff, 0x00, 0x01, 0xfe, 0xaa, 0xbb]);
      expect([...binOut.stderrBytes()]).toEqual([0xfe, 0x00, 0xff]);
      // Verify /logs was fetched because inlineLogCapBytes=4 < 6 bytes
      expect(mock.server.requests.some((r) => r.method === "GET" && r.path.endsWith("/logs"))).toBe(true);

      // 3. Timeout on wait_timeout kills & deletes command before throwing SW_PROVIDER_TIMEOUT
      const sigCountBefore = mock.signaledCommands.length;
      const delCountBefore = mock.deletedCommands.length;
      await expect(
        inst.run!(
          makeCx("k-timeout"),
          {
            machine: "fork-vm",
            argv: ["sh", "-c", "sleep 5"],
            dir: "home",
            stdin: new Uint8Array([0x0a]),
            timeoutMs: 120,
            timeoutRaw: "PT0.12S",
          },
          collectOutput().writer,
        ),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TIMEOUT });
      expect(mock.signaledCommands.length).toBeGreaterThan(sigCountBefore);
      expect(mock.deletedCommands.length).toBeGreaterThan(delCountBefore);

      // 4. capture lookup respects upstream checkpoint state (creating -> pending, failed -> unknown, ready -> completed)
      const expectedPendingName = [...mock.checkpoints.values()][0]!;
      const cpPendingUuid = "ukccp-state-test";
      const pendingKey = "k-cap-state-check";
      const expectedName = `sw-ukc-${createHash("sha256").update(`ukc-hard\0${pendingKey}`).digest("hex").slice(0, 24)}`;
      mock.checkpoints.set(cpPendingUuid, {
        ...expectedPendingName,
        uuid: cpPendingUuid,
        name: expectedName,
        state: "creating",
      });
      const pendingFound = await inst.lookup!(
        makeCx(pendingKey),
        { verb: "capture", request: { resource: "src-vm" } },
      );
      expect(pendingFound.kind).toBe("pending");

      mock.checkpoints.get(cpPendingUuid)!.state = "failed";
      const failedFound = await inst.lookup!(
        makeCx(pendingKey),
        { verb: "capture", request: { resource: "src-vm" } },
      );
      expect(failedFound.kind).toBe("unknown");

      mock.checkpoints.get(cpPendingUuid)!.state = "ready";
      const readyFound = await inst.lookup!(
        makeCx(pendingKey),
        { verb: "capture", request: { resource: "src-vm" } },
      );
      expect(readyFound.kind).toBe("completed");

      // 5. Safe in_place restore replay & lookup:
      // Seed an interrupted in_place restore where both original and replacement exist
      const brokenReplUuid = "ukc-broken-repl";
      const oldUuid = "ukc-old-orig";
      mock.seedInstance({
        status: "success",
        uuid: oldUuid,
        name: "victim-vm",
        state: "stopped",
        annotations: {
          "sw.managed": "true",
          "sw.instance": "ukc-hard",
          "sw.name": "victim-vm",
          "sw.resource_id": "res-victim",
          "sw.generation": "1",
        },
      });
      mock.seedInstance({
        status: "success",
        uuid: brokenReplUuid,
        name: "victim-vm-r-broken",
        state: "error",
        annotations: {
          "sw.managed": "true",
          "sw.instance": "ukc-hard",
          "sw.name": "victim-vm",
          "sw.resource_id": "res-victim",
          "sw.generation": "2",
          "sw.restore_attempt": "k-res-broken",
        },
      });
      const lookupBroken = await inst.lookup!(
        makeCx("k-res-broken"),
        { verb: "restore", request: { capture: cap1.capture, into: { in_place: { resource: "victim-vm", generation: 1 } } } },
      );
      expect(lookupBroken.kind).toBe("unknown");
      await expect(
        inst.restore!(makeCx("k-res-broken"), {
          capture: cap1.capture,
          into: { in_place: { resource: "victim-vm", generation: 1 } },
        }),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_FAILED });
      // Original VM MUST still exist!
      expect(mock.instances.has(oldUuid)).toBe(true);

      // Now mark replacement stopped while old duplicate still exists -> lookup returns pending
      mock.instances.get(brokenReplUuid)!.state = "stopped";
      const lookupDup = await inst.lookup!(
        makeCx("k-res-broken"),
        { verb: "restore", request: { capture: cap1.capture, into: { in_place: { resource: "victim-vm", generation: 1 } } } },
      );
      expect(lookupDup.kind).toBe("pending");

      // Inject 500 on DELETE of old VM -> replay MUST fail (not swallow delete error!)
      mock.server.injectStatus(500, { status: "error", message: "delete failed" }, { method: "DELETE", pathPrefix: `/v1/instances/${oldUuid}` });
      await expect(
        inst.restore!(makeCx("k-res-broken"), {
          capture: cap1.capture,
          into: { in_place: { resource: "victim-vm", generation: 1 } },
        }),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
      expect(mock.instances.has(oldUuid)).toBe(true);

      // Next replay succeeds in deleting old VM -> lookup now returns completed
      const replayOk = await inst.restore!(makeCx("k-res-broken"), {
        capture: cap1.capture,
        into: { in_place: { resource: "victim-vm", generation: 1 } },
      });
      expect(replayOk.repeated).toBe(true);
      expect(mock.instances.has(oldUuid)).toBe(false);
      const lookupDone = await inst.lookup!(
        makeCx("k-res-broken"),
        { verb: "restore", request: { capture: cap1.capture, into: { in_place: { resource: "victim-vm", generation: 1 } } } },
      );
      expect(lookupDone.kind).toBe("completed");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
