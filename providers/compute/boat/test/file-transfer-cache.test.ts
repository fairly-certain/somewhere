/**
 * `BoatInstance.fileTransfer` reuses `this.recent` within `RECENT_LISTING_MS` (10s) so
 * multi-chunk uploads and downloads do not call `GET /sandboxes` before every single RPC,
 * while still falling back to a fresh listing on expiry, lifecycle writes, or 404.
 */
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  sha256HexBytes,
  SW_META_INSTANCE,
  type ComputeInstance,
  type EffectContext,
  type HttpResponse,
  type Net,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { createBoatProvider } from "../src/provider.ts";
import { startMockBoat, type RunningMockBoat } from "./mock-boat.ts";

const INSTANCE = "boat-ft-cache";
const clock = { now: () => new Date("2026-12-25T00:00:00Z"), isManual: () => false };
const labels = { [SW_META_INSTANCE]: INSTANCE };

interface Sent {
  method: string;
  path: string;
}

const listingsOf = (sent: Sent[]) => sent.filter((r) => r.method === "GET" && r.path.startsWith("/sandboxes?"));
const commandsOf = (sent: Sent[]) => sent.filter((r) => r.method === "POST" && r.path.endsWith("/commands"));

function fx(key: string): EffectContext {
  return {
    attempt: { operation: `op-${key}`, restart: 0, fence: 1 },
    key,
    daemon: { id: "dmn_test" },
    capability: "machine.transfer.v1",
    signal: new AbortController().signal,
  };
}

async function withRig(
  body: (rig: { mock: RunningMockBoat; inst: ComputeInstance; sent: Sent[] }) => Promise<void>,
): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "boat-ft-cache-"));
  const mock = await startMockBoat(dir, 0);
  try {
    const sent: Sent[] = [];
    const net = {
      async http(
        _dest: string,
        req: { method: string; path: string; headers?: Record<string, string>; json?: unknown },
      ): Promise<HttpResponse> {
        sent.push({ method: req.method, path: req.path });
        const resp = await fetch(`${mock.baseUrl}${req.path}`, {
          method: req.method,
          headers: {
            Authorization: `Bearer ${mock.token}`,
            "Content-Type": "application/json",
            ...(req.headers ?? {}),
          },
          body: req.json !== undefined ? JSON.stringify(req.json) : undefined,
          tls: { rejectUnauthorized: false },
        } as RequestInit);
        const text = await resp.text();
        return {
          status: resp.status,
          headers: [],
          body: new TextEncoder().encode(text),
          text: () => text,
          json: <T>() => JSON.parse(text) as T,
          header: (name: string) => resp.headers.get(name) ?? undefined,
        };
      },
    } as unknown as Net;
    const app = createBoatProvider({ base: mock.baseUrl, deleteSettlePollMs: 5 });
    const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net });
    await body({ mock, inst, sent });
  } finally {
    await mock.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("provider-boat fileTransfer generation cache", () => {
  test("multi-chunk upload, statFile, and multi-chunk download make only 1 GET /sandboxes listing", async () => {
    await withRig(async ({ mock, inst, sent }) => {
      mock.seedSandbox({ name: "ft-vm", state: "running", labels });
      const ft = inst.fileTransfer!;

      const part1 = Buffer.from("chunk-one-");
      const part2 = Buffer.from("chunk-two-");
      const part3 = Buffer.from("chunk-three!");
      const full = Buffer.concat([part1, part2, part3]);
      const fullSha = sha256HexBytes(full);

      const s1 = await ft.stageWriteRange(fx("ft-s1"), {
        machine: "ft-vm",
        stage_id: "st1",
        path: "payload.bin",
        offset: 0,
        data: part1,
      });
      expect(s1.kind).toBe("ok");

      const s2 = await ft.stageWriteRange(fx("ft-s2"), {
        machine: "ft-vm",
        stage_id: "st1",
        path: "payload.bin",
        offset: part1.byteLength,
        data: part2,
      });
      expect(s2.kind).toBe("ok");

      const s3 = await ft.stageWriteRange(fx("ft-s3"), {
        machine: "ft-vm",
        stage_id: "st1",
        path: "payload.bin",
        offset: part1.byteLength + part2.byteLength,
        data: part3,
      });
      expect(s3.kind).toBe("ok");

      const committed = await ft.commitStagedFile(fx("ft-commit"), {
        machine: "ft-vm",
        stage_id: "st1",
        path: "payload.bin",
        expected_size: full.byteLength,
        expected_sha256: fullSha,
        mode: 0o644,
      });
      expect(committed).toEqual({
        kind: "ok",
        value: { size: full.byteLength, sha256: fullSha, mode: 0o644 },
      });

      const st = await ft.statFile(fx("ft-stat"), { machine: "ft-vm", path: "payload.bin" });
      expect(st).toEqual({
        kind: "ok",
        value: { exists: true, kind: "regular", size: full.byteLength, sha256: fullSha, mode: 0o644 },
      });

      const d1 = await ft.downloadRange(fx("ft-d1"), { machine: "ft-vm", path: "payload.bin", offset: 0, length: part1.byteLength });
      const d2 = await ft.downloadRange(fx("ft-d2"), {
        machine: "ft-vm",
        path: "payload.bin",
        offset: part1.byteLength,
        length: part2.byteLength,
      });
      const d3 = await ft.downloadRange(fx("ft-d3"), {
        machine: "ft-vm",
        path: "payload.bin",
        offset: part1.byteLength + part2.byteLength,
        length: part3.byteLength,
      });
      expect(d1.kind).toBe("ok");
      expect(d2.kind).toBe("ok");
      expect(d3.kind).toBe("ok");
      if (d1.kind === "ok" && d2.kind === "ok" && d3.kind === "ok") {
        const reassembled = Buffer.concat([d1.value.data, d2.value.data, d3.value.data]);
        expect(reassembled).toEqual(full);
        expect(d3.value.eof).toBe(true);
      }

      // 3 stageWriteRange + 1 commit + 1 statFile + 3 downloadRange = 8 ops, 1 listing.
      expect(listingsOf(sent)).toHaveLength(1);
    });
  });

  test("falls back to a fresh GET /sandboxes listing after the 10s recent window expires", async () => {
    await withRig(async ({ mock, inst, sent }) => {
      mock.seedSandbox({ name: "ft-exp", state: "running", labels });
      const ft = inst.fileTransfer!;

      const origNow = performance.now.bind(performance);
      let skewMs = 0;
      performance.now = () => origNow() + skewMs;
      try {
        await ft.statFile(fx("ft-exp-1"), { machine: "ft-exp", path: "missing.bin" });
        expect(listingsOf(sent)).toHaveLength(1);

        // Still inside the 10s window -> cache hit.
        skewMs = 5_000;
        await ft.statFile(fx("ft-exp-2"), { machine: "ft-exp", path: "missing.bin" });
        expect(listingsOf(sent)).toHaveLength(1);

        // Past the 10s window -> fresh listing.
        skewMs = 11_000;
        await ft.statFile(fx("ft-exp-3"), { machine: "ft-exp", path: "missing.bin" });
        expect(listingsOf(sent)).toHaveLength(2);
      } finally {
        performance.now = origNow;
      }
    });
  });

  test("lifecycle stop invalidates recent cache so fileTransfer observes not_running", async () => {
    await withRig(async ({ mock, inst, sent }) => {
      mock.seedSandbox({ name: "ft-stop", state: "running", labels });
      const sb = mock.getSandbox("ft-stop")!;
      const ft = inst.fileTransfer!;

      const first = await ft.statFile(fx("ft-stop-1"), { machine: "ft-stop", path: "missing.bin" });
      expect(first.kind).toBe("ok");
      expect(listingsOf(sent)).toHaveLength(1);
      expect(commandsOf(sent)).toHaveLength(1);

      await inst.stop!(fx("ft-stop-op"), { resource: "ft-stop", generation: sb.generation });
      const listingsAfterStop = listingsOf(sent).length;

      const after = await ft.statFile(fx("ft-stop-2"), { machine: "ft-stop", path: "missing.bin" });
      expect(after).toEqual({ kind: "not_running", state: { kind: "stopped" } });
      expect(listingsOf(sent).length).toBe(listingsAfterStop + 1);
      // No guest command attempted for the stopped sandbox.
      expect(commandsOf(sent)).toHaveLength(1);
    });
  });

  test("404 on /commands invalidates recent cache so the next transfer relists", async () => {
    const dir = mkdtempSync(join(tmpdir(), "boat-ft-404-"));
    try {
      let listings = 0;
      let activeId = "bx_old";
      let activeGen = 1;
      let failNextCommandWith404 = false;

      const net = {
        async http(_dest: string, req: { method: string; path: string; json?: unknown }): Promise<HttpResponse> {
          if (req.method === "GET" && req.path.startsWith("/sandboxes?")) {
            listings++;
            const body = {
              revision: activeGen,
              sandboxes: [
                {
                  id: activeId,
                  name: "ft-404",
                  state: "running",
                  generation: activeGen,
                  type: "default",
                  memory_mib: 8192,
                  labels,
                },
              ],
            };
            const text = JSON.stringify(body);
            return {
              status: 200,
              headers: [],
              body: new TextEncoder().encode(text),
              text: () => text,
              json: <T>() => JSON.parse(text) as T,
              header: () => undefined,
            };
          }
          if (req.method === "POST" && req.path.endsWith("/commands")) {
            if (failNextCommandWith404 && req.path === "/sandboxes/bx_old/commands") {
              failNextCommandWith404 = false;
              activeId = "bx_new";
              activeGen = 2;
              const text = JSON.stringify({ error: "sandbox_absent", message: "gone" });
              return {
                status: 404,
                headers: [],
                body: new TextEncoder().encode(text),
                text: () => text,
                json: <T>() => JSON.parse(text) as T,
                header: () => undefined,
              };
            }
            const text = JSON.stringify({
              exitCode: 0,
              stdout: JSON.stringify({ exists: false, size: 0 }),
              stderr: "",
            });
            return {
              status: 200,
              headers: [],
              body: new TextEncoder().encode(text),
              text: () => text,
              json: <T>() => JSON.parse(text) as T,
              header: () => undefined,
            };
          }
          const text = JSON.stringify({ error: "not_found" });
          return {
            status: 404,
            headers: [],
            body: new TextEncoder().encode(text),
            text: () => text,
            json: <T>() => JSON.parse(text) as T,
            header: () => undefined,
          };
        },
      } as unknown as Net;

      const app = createBoatProvider({ base: "https://boat.dev/api/v1" });
      const inst = await app.spec.configure({}, { instance: INSTANCE, clock, net });
      const ft = inst.fileTransfer!;

      // Prime recent cache with bx_old:1.
      await ft.statFile(fx("ft-404-1"), { machine: "ft-404", path: "missing.bin" });
      expect(listings).toBe(1);

      // Next call hits bx_old, gets 404 (clearing `this.recent`), relists bx_new, and succeeds.
      failNextCommandWith404 = true;
      const res = await ft.statFile(fx("ft-404-2"), { machine: "ft-404", path: "missing.bin" });
      expect(res).toEqual({ kind: "ok", value: { exists: false, size: 0 } });
      expect(listings).toBe(2);

      // Subsequent call reuses the freshly cached bx_new:2 without relisting.
      await ft.statFile(fx("ft-404-3"), { machine: "ft-404", path: "missing.bin" });
      expect(listings).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
