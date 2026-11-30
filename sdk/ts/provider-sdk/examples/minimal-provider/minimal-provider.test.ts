import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { PassThrough } from "node:stream";
import {
  deriveAccountScope,
  deriveAttemptKey,
  SW_META_ACCOUNT_SCOPE,
  SW_META_ATTEMPT,
  SW_META_INSTANCE,
  SW_META_MANAGED,
  SW_META_OWNER_DAEMON,
  SW_META_REAP_ACTION,
  Protocol2Server,
} from "../../src/index.ts";
import { minimalProvider } from "./index.ts";

class RpcHarness {
  readonly toServer = new PassThrough();
  readonly fromServer = new PassThrough();
  private readonly server: Protocol2Server<Record<string, unknown>, ReturnType<typeof minimalProvider.spec.configure> extends infer R ? R : never>;
  private readonly runPromise: Promise<void>;
  private nextId = 1;
  private buffer = "";
  private readonly pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();

  constructor() {
    this.server = new Protocol2Server(minimalProvider.spec as never, this.toServer, this.fromServer);
    this.runPromise = this.server.run();
    this.fromServer.on("data", (chunk: Buffer | string) => {
      this.buffer += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      while (true) {
        const idx = this.buffer.indexOf("\n");
        if (idx === -1) break;
        const line = this.buffer.slice(0, idx);
        this.buffer = this.buffer.slice(idx + 1);
        if (!line) continue;
        const msg = JSON.parse(line) as { id?: number; result?: unknown; error?: { message: string } };
        if (typeof msg.id === "number") {
          const waiter = this.pending.get(msg.id);
          if (waiter) {
            this.pending.delete(msg.id);
            if (msg.error) waiter.reject(new Error(msg.error.message));
            else waiter.resolve(msg.result);
          }
        }
      }
    });
  }

  async call<T = Record<string, unknown>>(method: string, params: Record<string, unknown>): Promise<T> {
    const id = this.nextId++;
    return await new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      this.toServer.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }

  async close(): Promise<void> {
    this.toServer.end();
    await this.runPromise;
  }
}

describe("minimal ~100-line 3rd-party compute provider", () => {
  test("defines no custom lookup() and inherits SDK metadata, account_scope, and defaultLookupByAttempt", async () => {
    const rawInstance = await minimalProvider.spec.configure(
      { account_id: "acme-unit-test" },
      { instance: "check", clock: { now: () => new Date(), isManual: () => false }, net: {} as never },
    );
    expect(rawInstance.lookup).toBeUndefined();

    const rpc = new RpcHarness();
    try {
      await rpc.call("hello", { protocol: { min: 2, max: 2 } });
      await rpc.call("instance.configure", { instance: "min-1", configuration: { account_id: "acme-unit-test" } });

      // Account scope privacy: SDK automatically hashes accountIdentity into 64-char SHA-256.
      const econ1 = await rpc.call<{ account_scope?: string; server_ttl_exempt?: boolean; billing_model: string }>(
        "economics.observe",
        { instance: "min-1" },
      );
      const econ2 = await rpc.call<{ account_scope?: string }>("economics.observe", { instance: "min-1" });
      const wantScope = deriveAccountScope("minimal", "acme-unit-test");
      expect(econ1.billing_model).toBe("payg");
      expect(econ1.server_ttl_exempt).toBe(false);
      expect(econ1.account_scope).toBe(wantScope);
      expect(econ2.account_scope).toBe(wantScope);
      expect(econ1.account_scope).toMatch(/^[0-9a-f]{64}$/);

      // Allocate with TTL ceiling: SDK populates canonical forge.* metadata automatically.
      const attempt = { operation: "op_min_test_1", restart: 0, fence: 1 };
      const key = deriveAttemptKey(attempt.operation, attempt.restart);
      const daemon = { id: "dmn_min_test", earlier: [] };
      const alloc = await rpc.call<{ resource: { id: string; name: string; generation: number; metadata?: Record<string, string> }; native: { ttl_seconds: number | null } }>(
        "allocator.apply",
        {
          instance: "min-1",
          op: { attempt, key, daemon, capability: "test.alloc.v1" },
          request: { create: { name: "min-box", spec: {}, ttl_seconds: 600, reap_action: "stop" } },
        },
      );
      expect(alloc.native.ttl_seconds).toBe(600);
      expect(alloc.resource.metadata).toMatchObject({
        [SW_META_MANAGED]: "true",
        [SW_META_ATTEMPT]: key,
        [SW_META_INSTANCE]: "min-1",
        [SW_META_OWNER_DAEMON]: "dmn_min_test",
        [SW_META_REAP_ACTION]: "stop",
        [SW_META_ACCOUNT_SCOPE]: wantScope,
      });

      // Simulated client restart: reconfigure a fresh stateless instance and recover via SDK defaultLookupByAttempt.
      await rpc.call("instance.configure", { instance: "min-2", configuration: { account_id: "acme-unit-test" } });
      const found = await rpc.call<{ kind: string; receipt?: { output?: { resource?: { id: string } } } }>(
        "lookup",
        {
          instance: "min-2",
          at: { attempt, key, daemon, capability: "test.alloc.v1" },
          verb: "allocate",
          request: { create: { name: "min-box", spec: {} } },
        },
      );
      expect(found.kind).toBe("completed");
      expect(found.receipt?.output?.resource?.id).toBe(alloc.resource.id);

      // Start, run binary stdin checksum, stop, delete, verify delete lookup.
      const startAttempt = { operation: "op_min_start_1", restart: 0, fence: 1 };
      await rpc.call("lifecycle.transition", {
        instance: "min-2",
        op: { attempt: startAttempt, key: deriveAttemptKey(startAttempt.operation, 0), daemon, capability: "test.start.v1" },
        request: { resource: "min-box", action: "start" },
      });

      const payload = Buffer.from([0x00, 0x01, 0x7f, 0x80, 0xff, 0x41, 0x42]);
      const runAttempt = { operation: "op_min_run_1", restart: 0, fence: 1 };
      const ran = await rpc.call<{ ran?: { exit: number } }>("executor.run", {
        instance: "min-2",
        op: { attempt: runAttempt, key: deriveAttemptKey(runAttempt.operation, 0), daemon, capability: "test.run.v1" },
        request: { machine: "min-box", argv: ["sh", "-c", "wc -c"], dir: "home", timeout: "PT10S" },
        stdin: { inline: payload.toString("base64") },
      });
      expect(ran.ran?.exit).toBe(0);

      const stopAttempt = { operation: "op_min_stop_1", restart: 0, fence: 1 };
      const stopped = await rpc.call<{ resource: { id: string; generation: number } }>("lifecycle.transition", {
        instance: "min-2",
        op: { attempt: stopAttempt, key: deriveAttemptKey(stopAttempt.operation, 0), daemon, capability: "test.stop.v1" },
        request: { resource: "min-box", action: "stop" },
      });

      const delAttempt = { operation: "op_min_del_1", restart: 0, fence: 1 };
      const delKey = deriveAttemptKey(delAttempt.operation, 0);
      await rpc.call("allocator.apply", {
        instance: "min-2",
        op: { attempt: delAttempt, key: delKey, daemon, capability: "test.del.v1" },
        request: { delete: { id: stopped.resource.id, generation: stopped.resource.generation } },
      });
      const delLookup = await rpc.call<{ kind: string }>("lookup", {
        instance: "min-2",
        at: { attempt: delAttempt, key: delKey, daemon, capability: "test.del.v1" },
        verb: "delete",
        request: { delete: { id: stopped.resource.id, generation: stopped.resource.generation } },
      });
      expect(delLookup.kind).toBe("completed");
      expect(createHash("sha256").update("minimal:acme-unit-test").digest("hex")).toBe(wantScope);
    } finally {
      await rpc.close();
    }
  });
});
