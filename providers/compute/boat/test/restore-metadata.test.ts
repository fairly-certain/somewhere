import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  SW_META_ATTEMPT,
  SW_META_INSTANCE,
  SW_META_LEASE_UNTIL,
  SW_META_MANAGED,
  SW_META_REAP_ACTION,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { createBoatProvider } from "../src/provider.ts";
import { startMockBoat } from "./mock-boat.ts";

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
});
