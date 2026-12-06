import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  Reason,
  Refusal,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  createUnikraftCloudProvider,
  DEFAULT_UNIKRAFT_API_BASE,
  DEST_UNIKRAFT_API,
  INLINE_STDIN_MAX_BYTES,
  resolveUnikraftEndpoint,
} from "../src/provider.ts";
import { startMockUnikraftCloud, type RunningMockUnikraft } from "./mock-unikraft-cloud.ts";

function makeUkcNet(mock: RunningMockUnikraft, overrideToken?: string): Net {
  return {
    async http(
      _dest: string,
      req: { method: string; path: string; json?: unknown; headers?: Record<string, string>; signal?: AbortSignal },
    ): Promise<HttpResponse> {
      const resp = await fetch(`${mock.baseUrl}${req.path}`, {
        method: req.method,
        headers: {
          Authorization: `Bearer ${overrideToken ?? mock.token}`,
          ...(req.json !== undefined ? { "Content-Type": "application/json" } : {}),
          ...(req.headers ?? {}),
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

describe("provider-unikraft-cloud manifest, metro validation, and full lifecycle", () => {
  test("declares unikraft-api bearer destination, all 8 verbs, and validates config.metro against broker destination", () => {
    const app = createUnikraftCloudProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-unikraft-cloud");
    const provider = manifest.provider as Record<string, unknown>;
    expect(provider.kind).toBe("unikraft-cloud");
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
      { name: DEST_UNIKRAFT_API, base: DEFAULT_UNIKRAFT_API_BASE, account: "UKC_TOKEN", credential: "bearer" },
    ]);

    // Metro mismatch against default fra0 destination refuses with clear SW_UNIKRAFT_API_BASE guidance
    const dummyNet = {} as unknown as Net;
    expect(() =>
      app.spec.configure(
        { metro: "iad0" },
        { instance: "ukc-iad", clock: makeReadCx().clock, net: dummyNet },
      ),
    ).toThrow(/SW_UNIKRAFT_API_BASE=https:\/\/api\.iad0\.unikraft\.cloud\/v1/);

    // Matching custom base via env works cleanly
    const resolved = resolveUnikraftEndpoint(undefined, {
      SW_UNIKRAFT_API_BASE: "https://api.iad0.unikraft.cloud/v1/",
    });
    expect(resolved).toEqual({
      base: "https://api.iad0.unikraft.cloud/v1",
      manifestMetro: "iad0",
    });
    const iadApp = createUnikraftCloudProvider({ base: resolved.base });
    expect(() =>
      iadApp.spec.configure(
        { metro: "iad0" },
        { instance: "ukc-iad", clock: makeReadCx().clock, net: dummyNet },
      ),
    ).not.toThrow();
  });

  test("allocate -> run (UTF-8, binary, staged >32KiB stdin, under_home) -> stop -> start -> capture -> restore (in_place & new) -> retire -> delete", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ukc-unit-"));
    const mock = await startMockUnikraftCloud(dir, 0, { metro: "fra0" });
    try {
      const app = createUnikraftCloudProvider({
        base: mock.baseUrl,
        guestExecReadyPollMs: 10,
      });
      const inst = await app.spec.configure(
        { metro: "fra0", memory_mib: 512, expose_ports: [8080] },
        { instance: "ukc-test", clock: makeReadCx().clock, net: makeUkcNet(mock) },
      );

      // checkReady
      const ready = await inst.checkReady!("api");
      expect(ready.holds).toBe(true);
      expect(ready.detail).toContain("fra0");

      // allocate
      const alloc = await inst.allocate!(makeCx("k-alloc"), { name: "micro-1", spec: {} });
      expect(alloc.action).toBe("create");
      expect(alloc.resource.name).toBe("micro-1");
      expect(alloc.resource.state.kind).toBe("running");
      expect(alloc.resource.generation).toBe(1);
      expect(alloc.resource.address).toBe("https://micro-1.fra0.kraft.host");

      // preview uses service_group.domains[0].fqdn
      const preview = await inst.preview!(makeReadCx(), "micro-1", 8080);
      expect(preview.url).toBe("https://micro-1.fra0.kraft.host");
      expect(preview.token_protected).toBe(false);

      // run: split stdout/stderr + non-zero exit code
      const out1 = collectOutput();
      const ran1 = await inst.run!(
        makeCx("k-run-1"),
        {
          machine: "micro-1",
          argv: ["sh", "-c", "printf 'ukc-out\\n'; printf 'ukc-err\\n' >&2; exit 5"],
          dir: "home",
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out1.writer,
      );
      expect(ran1).toEqual({ kind: "exited", status: 5 });
      expect(out1.stdout()).toBe("ukc-out\n");
      expect(out1.stderr()).toBe("ukc-err\n");

      // run: binary stdin + under_home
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

      // run: large stdin > INLINE_STDIN_MAX_BYTES uses stageStdinVerified
      const bigPayload = Buffer.alloc(INLINE_STDIN_MAX_BYTES + 2048);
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

      // stop (PUT /instances/stop) -> start (PUT /instances/start)
      const stopped = await inst.stop!(makeCx("k-stop"), { resource: "micro-1", generation: 1 });
      expect(stopped.changed).toBe(true);
      expect(stopped.resource.state.kind).toBe("stopped");
      expect(stopped.resource.generation).toBe(2);

      const started = await inst.start!(makeCx("k-start"), { resource: "micro-1", generation: 2 });
      expect(started.changed).toBe(true);
      expect(started.resource.state.kind).toBe("running");
      expect(started.resource.generation).toBe(3);

      // stop before capture & in-place restore (Protocol 2: capture and restore in_place require a stopped machine)
      const stoppedForCap = await inst.stop!(makeCx("k-stop-cap"), { resource: "micro-1", generation: 3 });
      expect(stoppedForCap.resource.state.kind).toBe("stopped");
      expect(stoppedForCap.resource.generation).toBe(4);

      // capture
      const cap = await inst.capture!(makeCx("k-cap"), { resource: "micro-1", generation: 4 });
      expect(cap.action).toBe("checkpoint");
      expect(cap.capture).toStartWith("ukc-test::");

      // restore in_place preserves sw.resource_id & bumps sw.generation
      const restoredInPlace = await inst.restore!(makeCx("k-res-in"), {
        capture: cap.capture,
        into: { in_place: { resource: "micro-1", generation: 4 } },
      });
      expect(restoredInPlace.resource.id).toBe(alloc.resource.id);
      expect(restoredInPlace.resource.generation).toBe(5);
      expect(restoredInPlace.resource.metadata?.["sw.resource_id"]).toBe(alloc.resource.id);
      expect(restoredInPlace.resource.metadata?.["sw.generation"]).toBe("5");

      // restore into new microVM
      const restoredNew = await inst.restore!(makeCx("k-res-new"), {
        capture: cap.capture,
        into: { new: { name: "micro-2", spec: {} } },
      });
      expect(restoredNew.resource.name).toBe("micro-2");
      expect(restoredNew.resource.state.kind).toBe("running");

      // economics
      const econ = await inst.economics!(makeReadCx());
      expect(econ.billing_model).toBe("included_pool");
      expect(econ.data_locality?.residency).toBe("eu");
      expect(econ.tiers.every((t) => t.stopped_usd_per_day === 0)).toBe(true);
      expect(econ.notes).toContain("Unikraft Cloud microVMs (<10ms cold/wake start, scale-to-zero)");

      // stop before delete (Protocol 2: delete starts from a stopped or broken machine)
      await inst.stop!(makeCx("k-stop-del-1"), { resource: "micro-1", generation: 5 });
      await inst.stop!(makeCx("k-stop-del-2"), { resource: "micro-2", generation: 1 });

      // retire & delete
      await inst.retire!(makeCx("k-retire"), { capture: cap.capture, resource: "micro-1" });
      expect(mock.snapshots.size).toBe(0);

      await inst.delete!(makeCx("k-del-1"), { id: restoredInPlace.resource.id, generation: 6 });
      await inst.delete!(makeCx("k-del-2"), { id: restoredNew.resource.id, generation: 2 });
      expect(mock.instances.size).toBe(0);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("handles 401 credentials, error envelopes, and missing exit_code cleanly", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ukc-err-"));
    const mock = await startMockUnikraftCloud(dir);
    try {
      const app = createUnikraftCloudProvider({ base: mock.baseUrl, guestExecReadyPollMs: 10 });
      const badInst = await app.spec.configure(
        {},
        { instance: "ukc-bad", clock: makeReadCx().clock, net: makeUkcNet(mock, "bad_token") },
      );
      await expect(badInst.list(makeReadCx("ukc-bad"), { names: [] })).rejects.toMatchObject({
        reason: Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
      });

      const inst = await app.spec.configure(
        {},
        { instance: "ukc-ok", clock: makeReadCx().clock, net: makeUkcNet(mock) },
      );
      await inst.allocate!(makeCx("k-alloc"), { name: "micro-err", spec: {} });

      // Missing exit_code fails closed
      mock.server.injectStatus(
        200,
        { status: "success", data: { stdout: "partial" } },
        { method: "POST", pathPrefix: "/v1/instances/" },
      );
      await expect(
        inst.run!(
          makeCx("k-no-exit"),
          { machine: "micro-err", argv: ["echo", "hi"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
          collectOutput().writer,
        ),
      ).rejects.toThrow();

      // Stop before capture so admitVerb("capture") admits it, then verify error envelope surfaces Refusal
      await inst.stop!(makeCx("k-stop-err"), { resource: "micro-err", generation: 1 });
      mock.server.injectStatus(
        200,
        { status: "error", message: "quota reached" },
        { method: "POST", pathPrefix: "/v1/instances/" },
      );
      let caught: unknown;
      try {
        await inst.capture!(makeCx("k-cap-err"), { resource: "micro-err", generation: 2 });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Refusal);
      expect((caught as Refusal).message).toContain("quota reached");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
