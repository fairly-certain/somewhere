import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  OutcomeUnknown,
  Reason,
  Refusal,
  SW_META_ATTEMPT,
  SW_META_INSTANCE,
  SW_META_LEASE_UNTIL,
  SW_META_MANAGED,
  SW_META_OWNER_DAEMON,
  SW_META_REAP_ACTION,
  SW_PROVIDER_RATE_LIMITED,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { createBoatProvider, savedSnapshotNameFor } from "../src/provider.ts";
import { startMockBoat } from "./mock-boat.ts";

function makeMockNet(
  baseUrl: string,
  token: string,
  intercept?: (opts: { method: string; path: string; headers?: Record<string, string>; json?: unknown }) => HttpResponse | undefined,
): Net {
  return {
    async http(_dest: string, opts: { method: string; path: string; headers?: Record<string, string>; json?: unknown }) {
      const canned = intercept?.(opts);
      if (canned) return canned;
      const resp = await fetch(`${baseUrl}${opts.path}`, {
        method: opts.method,
        headers: {
          Authorization: `Bearer ${token}`,
          ...(opts.json !== undefined ? { "Content-Type": "application/json" } : {}),
          ...(opts.headers ?? {}),
        },
        body: opts.json !== undefined ? JSON.stringify(opts.json) : undefined,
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

function mkJsonResp(status: number, body: unknown): HttpResponse {
  const text = JSON.stringify(body);
  return {
    status,
    headers: [],
    body: new TextEncoder().encode(text),
    text: () => text,
    json: <T = unknown>() => JSON.parse(text) as T,
    header: () => undefined,
  };
}

describe("provider-boat capture restore metadata, reap_action & lease_until", () => {
  test("restore into new merges metadata, reap_action, lease_until into labels and computes ttlSeconds", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-boat-restore-meta-"));
    const mock = await startMockBoat(dir, 0, { token: "boat-restore-token" });
    try {
      const base = mock.baseUrl;
      const app = createBoatProvider({ base });
      const fixedNow = new Date("2026-11-28T10:00:00Z");
      const realNet = {
        async http(_dest: string, opts: { method: string; path: string; headers?: Record<string, string>; json?: unknown }) {
          const resp = await fetch(`${base}${opts.path}`, {
            method: opts.method,
            headers: {
              Authorization: `Bearer ${mock.token}`,
              ...(opts.json !== undefined ? { "Content-Type": "application/json" } : {}),
              ...(opts.headers ?? {}),
            },
            body: opts.json !== undefined ? JSON.stringify(opts.json) : undefined,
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

      const inst = await app.spec.configure(
        { size: "small", ttl_seconds: 7200 },
        { instance: "boat-r6", clock: { now: () => fixedNow, isManual: () => true }, net: realNet },
      );

      // Allocate, stop, and capture a source sandbox.
      const alloc = await inst.allocate!(
        {
          attempt: { operation: "op-src", restart: 0, fence: 1 },
          key: "k-src",
          daemon: { id: "dmn_r6" },
          capability: "machine.create.v1",
          signal: new AbortController().signal,
          metadata: {},
        },
        { name: "src-box", spec: { memory_mib: 4096 } },
      );
      await inst.stop!(
        {
          attempt: { operation: "op-stop", restart: 0, fence: 1 },
          key: "k-stop",
          daemon: { id: "dmn_r6" },
          capability: "machine.stop.v1",
          signal: new AbortController().signal,
        },
        { resource: alloc.resource.name, generation: alloc.resource.generation },
      );
      const cap = await inst.capture!(
        {
          attempt: { operation: "op-cap", restart: 0, fence: 1 },
          key: "k-cap",
          daemon: { id: "dmn_r6" },
          capability: "machine.checkpoint.v1",
          signal: new AbortController().signal,
        },
        { resource: alloc.resource.name },
      );

      // Restore with explicit metadata, reap_action, and lease_until (30 minutes ahead = 1800s).
      const leaseUntil = "2026-11-28T10:30:00Z";
      const restored = await inst.restore!(
        {
          attempt: { operation: "op-rest-1", restart: 0, fence: 1 },
          key: "k-rest-1",
          daemon: { id: "dmn_r6" },
          capability: "machine.fork.v1",
          signal: new AbortController().signal,
        },
        {
          capture: cap.capture,
          into: {
            new: {
              name: "forked-box",
              spec: { memory_mib: 4096 },
              metadata: { "sw.context": "acme", team: "platform" },
              reap_action: "delete",
              lease_until: leaseUntil,
            },
          },
        },
      );

      const sb = mock.getSandbox("forked-box");
      expect(sb?.ttlSeconds).toBe(1800);
      expect(restored.resource.metadata).toMatchObject({
        [SW_META_MANAGED]: "true",
        [SW_META_INSTANCE]: "boat-r6",
        [SW_META_ATTEMPT]: "k-rest-1",
        "sw.context": "acme",
        team: "platform",
        [SW_META_REAP_ACTION]: "delete",
        [SW_META_LEASE_UNTIL]: leaseUntil,
      });

      // Restore without lease_until falls back to configured defaultTtlSeconds (7200s).
      await inst.restore!(
        {
          attempt: { operation: "op-rest-2", restart: 0, fence: 1 },
          key: "k-rest-2",
          daemon: { id: "dmn_r6" },
          capability: "machine.fork.v1",
          signal: new AbortController().signal,
        },
        {
          capture: cap.capture,
          into: {
            new: {
              name: "forked-default-ttl",
              spec: { memory_mib: 4096 },
            },
          },
        },
      );
      expect(mock.getSandbox("forked-default-ttl")?.ttlSeconds).toBe(7200);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("F2: captures stopped sandbox and restores N large sandboxes with exact POST /sandboxes payload", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-boat-f2-cap-"));
    const mock = await startMockBoat(dir, 0, { token: "boat-f2-token" });
    try {
      const fixedNow = new Date("2026-12-27T18:00:00Z");
      const app = createBoatProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { ttl_seconds: 7200 },
        { instance: "boat-f2", clock: { now: () => fixedNow, isManual: () => true }, net: makeMockNet(mock.baseUrl, mock.token) },
      );

      const alloc = await inst.allocate!(
        {
          attempt: { operation: "op-f2-src", restart: 0, fence: 1 },
          key: "k-f2-src",
          daemon: { id: "dmn_f2" },
          capability: "machine.create.v1",
          signal: new AbortController().signal,
          metadata: {},
        },
        { name: "f2-src", spec: { memory_mib: 16384 } },
      );
      await inst.stop!(
        {
          attempt: { operation: "op-f2-stop", restart: 0, fence: 1 },
          key: "k-f2-stop",
          daemon: { id: "dmn_f2" },
          capability: "machine.stop.v1",
          signal: new AbortController().signal,
        },
        { resource: alloc.resource.name, generation: alloc.resource.generation },
      );

      const cap = await inst.capture!(
        {
          attempt: { operation: "op-f2-cap", restart: 0, fence: 1 },
          key: "k-f2-cap",
          daemon: { id: "dmn_f2" },
          capability: "machine.checkpoint.v1",
          signal: new AbortController().signal,
        },
        { resource: alloc.resource.name },
      );
      expect(cap.capture).toBe(savedSnapshotNameFor("boat-f2", "k-f2-cap"));

      const leaseUntil = "2026-12-27T18:30:00Z";
      for (const idx of [1, 2]) {
        const restored = await inst.restore!(
          {
            attempt: { operation: `op-f2-r${idx}`, restart: 0, fence: 1 },
            key: `k-f2-r${idx}`,
            daemon: { id: "dmn_f2" },
            capability: "machine.fork.v1",
            signal: new AbortController().signal,
          },
          {
            capture: cap.capture,
            into: {
              new: {
                name: `f2-worker-${idx}`,
                spec: { memory_mib: 16384 },
                lease_until: leaseUntil,
                reap_action: "delete",
                metadata: {
                  "sw.context": "ci",
                  "sw.ttl_seconds": "1800",
                  "sw.ttl_mode": "explicit",
                },
              },
            },
          },
        );
        expect(restored.capture).toBe(cap.capture);
        expect(restored.resource.name).toBe(`f2-worker-${idx}`);
      }

      const restorePosts = mock
        .requests()
        .filter((r) => r.method === "POST" && r.path === "/sandboxes" && (r.key === "k-f2-r1" || r.key === "k-f2-r2"));
      expect(restorePosts).toHaveLength(2);
      expect(restorePosts[0]?.body).toEqual({
        name: "f2-worker-1",
        from: cap.capture,
        type: "large",
        ttlSeconds: 1800,
        labels: {
          [SW_META_MANAGED]: "true",
          [SW_META_INSTANCE]: "boat-f2",
          [SW_META_ATTEMPT]: "k-f2-r1",
          [SW_META_OWNER_DAEMON]: "dmn_f2",
          [SW_META_REAP_ACTION]: "delete",
          [SW_META_LEASE_UNTIL]: leaseUntil,
          "sw.context": "ci",
          "sw.ttl_seconds": "1800",
          "sw.ttl_mode": "explicit",
        },
      });
      expect(restorePosts[1]?.body).toEqual({
        name: "f2-worker-2",
        from: cap.capture,
        type: "large",
        ttlSeconds: 1800,
        labels: {
          [SW_META_MANAGED]: "true",
          [SW_META_INSTANCE]: "boat-f2",
          [SW_META_ATTEMPT]: "k-f2-r2",
          [SW_META_OWNER_DAEMON]: "dmn_f2",
          [SW_META_REAP_ACTION]: "delete",
          [SW_META_LEASE_UNTIL]: leaseUntil,
          "sw.context": "ci",
          "sw.ttl_seconds": "1800",
          "sw.ttl_mode": "explicit",
        },
      });
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("F2: boots from custom named Boat snapshot and rejects foreign forge-other snapshot with SW_PROVIDER_TARGET_ABSENT", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-boat-f2-custom-"));
    const mock = await startMockBoat(dir, 0, { token: "boat-custom-token" });
    try {
      mock.seedSavedSnapshot({ name: "blood-0.0.25-wasm", status: "ready", type: "large" });
      mock.seedSavedSnapshot({ name: "forge-other-0123456789abcdef", status: "ready", type: "large" });

      const fixedNow = new Date("2026-12-27T18:00:00Z");
      const app = createBoatProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { ttl_seconds: 3600 },
        { instance: "boat-f2", clock: { now: () => fixedNow, isManual: () => true }, net: makeMockNet(mock.baseUrl, mock.token) },
      );

      const restored = await inst.restore!(
        {
          attempt: { operation: "op-custom", restart: 0, fence: 1 },
          key: "k-custom",
          daemon: { id: "dmn_f2" },
          capability: "machine.fork.v1",
          signal: new AbortController().signal,
        },
        {
          capture: "blood-0.0.25-wasm",
          into: {
            new: {
              name: "blood-worker",
              spec: { memory_mib: 16384 },
            },
          },
        },
      );
      expect(restored.capture).toBe("blood-0.0.25-wasm");

      const post = mock.requests().find((r) => r.method === "POST" && r.path === "/sandboxes" && r.key === "k-custom");
      expect(post?.body).toMatchObject({
        name: "blood-worker",
        from: "blood-0.0.25-wasm",
        type: "large",
        ttlSeconds: 3600,
      });

      const reqCountBeforeForeign = mock.requests().length;
      let caughtForeign: unknown;
      try {
        await inst.restore!(
          {
            attempt: { operation: "op-foreign", restart: 0, fence: 1 },
            key: "k-foreign",
            daemon: { id: "dmn_f2" },
            capability: "machine.fork.v1",
            signal: new AbortController().signal,
          },
          {
            capture: "forge-other-0123456789abcdef",
            into: {
              new: {
                name: "foreign-worker",
                spec: { memory_mib: 8192 },
              },
            },
          },
        );
      } catch (err) {
        caughtForeign = err;
      }
      expect(caughtForeign).toBeInstanceOf(Refusal);
      expect((caughtForeign as Refusal).reason).toBe(Reason.SW_PROVIDER_TARGET_ABSENT);
      const foreignReqs = mock.requests().slice(reqCountBeforeForeign);
      expect(foreignReqs.every((r) => r.method === "GET" && r.path === "/operations/k-foreign")).toBe(true);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("F3: resolveTtlSeconds clamps past, huge, and invalid lease_until / ttlSeconds on allocate and restore", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-boat-f3-ttl-"));
    const mock = await startMockBoat(dir, 0, { token: "boat-ttl-token" });
    try {
      mock.seedSavedSnapshot({ name: "base-toolchain", status: "ready", type: "default" });

      const fixedNow = new Date("2026-12-27T18:00:00Z");
      const app = createBoatProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { ttl_seconds: 7200 },
        { instance: "boat-f3", clock: { now: () => fixedNow, isManual: () => true }, net: makeMockNet(mock.baseUrl, mock.token) },
      );

      // Past lease_until clamps to 60s.
      await inst.allocate!(
        {
          attempt: { operation: "op-past", restart: 0, fence: 1 },
          key: "k-past",
          daemon: {},
          capability: "machine.create.v1",
          signal: new AbortController().signal,
          metadata: {},
        },
        { name: "ttl-past", spec: { memory_mib: 4096 }, lease_until: "2026-12-27T17:00:00Z" },
      );
      expect(mock.getSandbox("ttl-past")?.ttlSeconds).toBe(60);

      // Very long lease_until (> 30 days) clamps to 2592000s.
      await inst.restore!(
        {
          attempt: { operation: "op-huge", restart: 0, fence: 1 },
          key: "k-huge",
          daemon: {},
          capability: "machine.fork.v1",
          signal: new AbortController().signal,
        },
        {
          capture: "base-toolchain",
          into: {
            new: {
              name: "ttl-huge",
              spec: { memory_mib: 8192 },
              lease_until: "2030-01-01T00:00:00Z",
            },
          },
        },
      );
      expect(mock.getSandbox("ttl-huge")?.ttlSeconds).toBe(2_592_000);

      // Invalid lease_until + NaN cx.ttlSeconds falls back cleanly to configured default (7200s).
      await inst.restore!(
        {
          attempt: { operation: "op-nan", restart: 0, fence: 1 },
          key: "k-nan",
          daemon: {},
          capability: "machine.fork.v1",
          signal: new AbortController().signal,
          ttlSeconds: Number.NaN,
        },
        {
          capture: "base-toolchain",
          into: {
            new: {
              name: "ttl-nan",
              spec: { memory_mib: 8192 },
              lease_until: "not-a-timestamp",
            },
          },
        },
      );
      expect(mock.getSandbox("ttl-nan")?.ttlSeconds).toBe(7200);

      // Huge cx.ttlSeconds clamps to 2592000s.
      await inst.allocate!(
        {
          attempt: { operation: "op-huge-cx", restart: 0, fence: 1 },
          key: "k-huge-cx",
          daemon: {},
          capability: "machine.create.v1",
          signal: new AbortController().signal,
          metadata: {},
          ttlSeconds: 99_999_999,
        },
        { name: "ttl-huge-cx", spec: { memory_mib: 4096 } },
      );
      expect(mock.getSandbox("ttl-huge-cx")?.ttlSeconds).toBe(2_592_000);
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("restore into new maps 429 to SW_PROVIDER_RATE_LIMITED (stripping paid upsell) and 402 to credit error", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-boat-restore-err-"));
    const mock = await startMockBoat(dir, 0, { token: "boat-err-token" });
    try {
      mock.seedSavedSnapshot({ name: "err-snap", status: "ready", type: "default" });

      let nextStatus: 429 | 402 = 429;
      const net = makeMockNet(mock.baseUrl, mock.token, (opts) => {
        if (opts.method === "POST" && opts.path === "/sandboxes") {
          if (nextStatus === 429) {
            return mkJsonResp(429, {
              error: "rate_limited",
              message:
                "You used all 12 sandbox starts included in the last minute.\nNew ones can start again within a minute.\n\nNeed more now? Buy extra starts.",
            });
          }
          return mkJsonResp(402, {
            error: "insufficient_credit",
            message: "insufficient allowance to restore sandbox",
          });
        }
        return undefined;
      });
      const app = createBoatProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { ttl_seconds: 7200 },
        { instance: "boat-err", clock: { now: () => new Date("2026-12-27T18:00:00Z"), isManual: () => true }, net },
      );

      let err429: unknown;
      try {
        await inst.restore!(
          {
            attempt: { operation: "op-429", restart: 0, fence: 1 },
            key: "k-429",
            daemon: {},
            capability: "machine.fork.v1",
            signal: new AbortController().signal,
          },
          { capture: "err-snap", into: { new: { name: "r-429", spec: { memory_mib: 8192 } } } },
        );
      } catch (err) {
        err429 = err;
      }
      expect(err429).toBeInstanceOf(Refusal);
      expect((err429 as Refusal).reason).toBe(SW_PROVIDER_RATE_LIMITED);
      expect((err429 as Refusal).action).toBe("restore");
      expect((err429 as Refusal).resource).toBe("r-429");
      expect((err429 as Refusal).message).toBe(
        "You used all 12 sandbox starts included in the last minute. New ones can start again within a minute.",
      );

      nextStatus = 402;
      let err402: unknown;
      try {
        await inst.restore!(
          {
            attempt: { operation: "op-402", restart: 0, fence: 1 },
            key: "k-402",
            daemon: {},
            capability: "machine.fork.v1",
            signal: new AbortController().signal,
          },
          { capture: "err-snap", into: { new: { name: "r-402", spec: { memory_mib: 8192 } } } },
        );
      } catch (err) {
        err402 = err;
      }
      expect(err402).toBeInstanceOf(Refusal);
      expect((err402 as Refusal).reason).toBe(Reason.SW_PROVIDER_FAILED);
      expect((err402 as Refusal).action).toBe("restore");
      expect((err402 as Refusal).resource).toBe("r-402");
      expect((err402 as Refusal).message).toBe("insufficient allowance to restore sandbox");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("M8: lookup() verifies live saved-snapshot state when capture operation ledger returned saving", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-boat-m8-lookup-"));
    const mock = await startMockBoat(dir, 0, { token: "boat-m8-token" });
    try {
      const snapName = savedSnapshotNameFor("boat-m8", "k-m8-cap");
      let liveSnap: { name: string; status: string; sourceSandboxId: string; error?: string } = {
        name: snapName,
        status: "saving",
        sourceSandboxId: "sb_src",
      };
      const net = makeMockNet(mock.baseUrl, mock.token, (opts) => {
        if (opts.method === "GET" && opts.path === "/operations/k-m8-cap") {
          return mkJsonResp(200, {
            key: "k-m8-cap",
            method: "POST",
            path: "/saved-snapshots",
            status: 202,
            response: {
              snapshot: { name: snapName, status: "saving", sourceSandboxId: "sb_src", sandbox_name: "src-m8" },
            },
          });
        }
        if (opts.method === "GET" && opts.path === `/saved-snapshots/${snapName}`) {
          return mkJsonResp(200, { snapshot: liveSnap });
        }
        return undefined;
      });
      const app = createBoatProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { ttl_seconds: 7200 },
        { instance: "boat-m8", clock: { now: () => new Date("2026-12-27T18:00:00Z"), isManual: () => true }, net },
      );

      const lookupCtx = {
        attempt: { operation: "op-m8", restart: 0, fence: 1 },
        key: "k-m8-cap",
        daemon: { id: "dmn_m8" },
        capability: "machine.checkpoint.v1",
        signal: new AbortController().signal,
      };
      const attempted = { verb: "capture" as const, request: { resource: "src-m8", generation: 1 } };

      // 1a. While live snapshot is still saving -> unknown.
      const stillSaving = await inst.lookup!(lookupCtx, attempted);
      expect(stillSaving.kind).toBe("unknown");

      // 1b. Once live snapshot transitions to ready -> completedCaptured with live snapshot.
      liveSnap = { name: snapName, status: "ready", sourceSandboxId: "sb_src" };
      const nowReady = await inst.lookup!(lookupCtx, attempted);
      expect(nowReady.kind).toBe("completed");
      if (nowReady.kind === "completed" && nowReady.done.kind === "captured") {
        expect(nowReady.done.receipt.action).toBe("checkpoint");
        expect(nowReady.done.receipt.capture).toBe(snapName);
        expect(nowReady.done.receipt.native).toMatchObject({ name: snapName, status: "ready" });
      } else {
        throw new Error(`expected completed captured result, got ${JSON.stringify(nowReady)}`);
      }

      // 2. When live snapshot transitions to failed -> absent (never completedCaptured).
      liveSnap = { name: snapName, status: "failed", sourceSandboxId: "sb_src", error: "disk full" };
      const failed = await inst.lookup!(lookupCtx, attempted);
      expect(failed.kind).toBe("absent");
      if (failed.kind === "absent") {
        expect(failed.proof).toContain("disk full");
      }
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("L1: malformed JSON from GET /saved-snapshots/:name during restore polling carries action === 'restore'", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-boat-l1-restore-"));
    const mock = await startMockBoat(dir, 0, { token: "boat-l1-token" });
    try {
      let getCount = 0;
      const net = makeMockNet(mock.baseUrl, mock.token, (opts) => {
        if (opts.method === "GET" && opts.path === "/saved-snapshots/saving-snap") {
          getCount += 1;
          if (getCount === 1) {
            return mkJsonResp(200, { snapshot: { name: "saving-snap", status: "saving" } });
          }
          const raw = "{not valid json";
          return {
            status: 200,
            headers: [["content-type", "application/json"]],
            body: new TextEncoder().encode(raw),
            text: () => raw,
            json: <T = unknown>() => JSON.parse(raw) as T,
            header: (name: string) => (name.toLowerCase() === "content-type" ? "application/json" : undefined),
          };
        }
        return undefined;
      });
      const app = createBoatProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { ttl_seconds: 7200 },
        { instance: "boat-l1", clock: { now: () => new Date("2026-12-27T18:00:00Z"), isManual: () => true }, net },
      );

      let caught: unknown;
      try {
        await inst.restore!(
          {
            attempt: { operation: "op-l1", restart: 0, fence: 1 },
            key: "k-l1",
            daemon: {},
            capability: "machine.fork.v1",
            signal: new AbortController().signal,
          },
          { capture: "saving-snap", into: { new: { name: "l1-worker", spec: { memory_mib: 8192 } } } },
        );
      } catch (err) {
        caught = err;
      }
      expect(getCount).toBe(2);
      expect(caught).toBeInstanceOf(OutcomeUnknown);
      expect((caught as OutcomeUnknown).action).toBe("restore");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("generation-pinned transition and capture default omitted upstream generation to 1", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-boat-gen-omit-"));
    const mock = await startMockBoat(dir, 0, { token: "boat-gen-omit-token" });
    try {
      mock.seedSandbox({
        id: "bx_gen_omit",
        name: "gen-omit-box",
        state: "running",
        labels: {
          [SW_META_MANAGED]: "true",
          [SW_META_INSTANCE]: "boat-gen",
        },
      });

      const omitGeneration = (sb: Record<string, unknown>) => {
        const { generation: _ignored, ...rest } = sb;
        return rest;
      };
      const net = makeMockNet(mock.baseUrl, mock.token, (opts) => {
        if (opts.method === "GET" && opts.path.startsWith("/sandboxes") && !opts.path.slice("/sandboxes".length).startsWith("/")) {
          const sb = mock.getSandbox("gen-omit-box");
          return mkJsonResp(200, {
            revision: 1,
            sandboxes: sb
              ? [
                  omitGeneration({
                    id: sb.id,
                    name: sb.name,
                    state: sb.state,
                    generation: sb.generation,
                    type: sb.type,
                    memory_mib: sb.memory_mib,
                    labels: { ...sb.labels },
                    created_at: sb.created_at,
                  }),
                ]
              : [],
          });
        }
        return undefined;
      });

      const app = createBoatProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { ttl_seconds: 7200 },
        { instance: "boat-gen", clock: { now: () => new Date("2026-12-27T18:00:00Z"), isManual: () => true }, net },
      );

      // Generation 2 must be refused with normalized generation 1 in the message.
      let wrongStopGen: unknown;
      try {
        await inst.stop!(
          {
            attempt: { operation: "op-stop-gen2", restart: 0, fence: 1 },
            key: "k-stop-gen2",
            daemon: { id: "dmn_gen" },
            capability: "machine.stop.v1",
            signal: new AbortController().signal,
          },
          { resource: "gen-omit-box", generation: 2 },
        );
      } catch (err) {
        wrongStopGen = err;
      }
      expect(wrongStopGen).toBeInstanceOf(Refusal);
      expect((wrongStopGen as Refusal).reason).toBe(Reason.SW_PROVIDER_TARGET_CHANGED);
      expect((wrongStopGen as Refusal).message).toContain("is at generation 1, not 2");

      // Generation 1 must succeed on the running sandbox whose payload omits generation.
      const stopped = await inst.stop!(
        {
          attempt: { operation: "op-stop-gen1", restart: 0, fence: 1 },
          key: "k-stop-gen1",
          daemon: { id: "dmn_gen" },
          capability: "machine.stop.v1",
          signal: new AbortController().signal,
        },
        { resource: "gen-omit-box", generation: 1 },
      );
      expect(stopped.action).toBe("stop");
      expect(stopped.resource.name).toBe("gen-omit-box");
      expect(stopped.resource.state.kind).toBe("stopped");

      // Capture also normalizes omitted generation to 1: refuse generation 2, allow generation 1.
      let wrongCapGen: unknown;
      try {
        await inst.capture!(
          {
            attempt: { operation: "op-cap-gen2", restart: 0, fence: 1 },
            key: "k-cap-gen2",
            daemon: { id: "dmn_gen" },
            capability: "machine.checkpoint.v1",
            signal: new AbortController().signal,
          },
          { resource: "gen-omit-box", generation: 2 },
        );
      } catch (err) {
        wrongCapGen = err;
      }
      expect(wrongCapGen).toBeInstanceOf(Refusal);
      expect((wrongCapGen as Refusal).reason).toBe(Reason.SW_PROVIDER_TARGET_CHANGED);
      expect((wrongCapGen as Refusal).message).toContain("is at generation 1, not 2");

      const cap = await inst.capture!(
        {
          attempt: { operation: "op-cap-gen1", restart: 0, fence: 1 },
          key: "k-cap-gen1",
          daemon: { id: "dmn_gen" },
          capability: "machine.checkpoint.v1",
          signal: new AbortController().signal,
        },
        { resource: "gen-omit-box", generation: 1 },
      );
      expect(cap.action).toBe("checkpoint");
      expect(cap.resource.name).toBe("gen-omit-box");
    } finally {
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
