import { describe, expect, test } from "bun:test";
import { PassThrough } from "node:stream";

import {
  defineComputeProvider,
  deriveAttemptKey,
  FoundResult,
  Protocol2Server,
  State,
} from "../src/index.ts";

describe("Protocol2Server capture restore metadata, reap_action & lease_until", () => {
  test("captures.apply restore into new forwards metadata, reap_action, lease_until and ttlSeconds", async () => {
    let seenCxMeta: Readonly<Record<string, string>> | undefined;
    let seenTtl: number | undefined;
    let seenReq: unknown;
    let seenLookup: unknown;
    const fixedNow = new Date("2026-11-28T10:00:00Z");

    const app = defineComputeProvider({
      kind: "restoremeta",
      verbs: ["inventory", "capture", "restore"],
      defaultTtlSeconds: 7200,
      configSchema: { type: "object" },
      describe: {
        constraints: {
          architectures: ["amd64"],
          isolation: "vm",
          persistence: "persistent",
          allocation: "allocate",
        },
      },
      configure: () => ({
        async list() {
          return { resources: [], coverage: [{ scope: "inventory", status: "checked", complete: true }] };
        },
        async restore(cx, req) {
          seenCxMeta = cx.metadata;
          seenTtl = cx.ttlSeconds;
          seenReq = req;
          return {
            action: "restore",
            capture: req.capture,
            resource: {
              id: "res_1",
              name: "new" in req.into ? req.into.new.name : req.into.in_place.resource,
              generation: 1,
              state: State.stopped(),
              platform: { os: "linux", arch: "amd64" },
              actions: ["start", "stop"],
              metadata: cx.metadata ? { ...cx.metadata } : undefined,
            },
            repeated: false,
            native: {},
          };
        },
        async lookup(_at, attempted) {
          seenLookup = attempted;
          return FoundResult.unknown("checked");
        },
      }),
    });

    const input = new PassThrough();
    const output = new PassThrough();
    const responses = new Map<number, Record<string, unknown>>();
    let buf = "";
    output.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      for (;;) {
        const nl = buf.indexOf("\n");
        if (nl < 0) break;
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (line) {
          const msg = JSON.parse(line) as Record<string, unknown>;
          if (typeof msg.id === "number") responses.set(msg.id, msg);
        }
      }
    });

    const server = new Protocol2Server(app.spec, input, output);
    const done = server.run();
    const send = (m: Record<string, unknown>) => input.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");
    const wait = async (id: number) => {
      for (let i = 0; i < 200; i++) {
        if (responses.has(id)) return responses.get(id)!;
        await Bun.sleep(5);
      }
      throw new Error(`timeout waiting for response ${id}`);
    };

    send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await wait(1);
    send({ id: 2, method: "instance.configure", params: { instance: "r1", configuration: {} } });
    await wait(2);

    const leaseUntil = new Date(Date.now() + 1800 * 1000).toISOString();
    const key = deriveAttemptKey("op_restore_1", 0);
    send({
      id: 3,
      method: "captures.apply",
      params: {
        instance: "r1",
        op: {
          attempt: { operation: "op_restore_1", restart: 0, fence: 1 },
          key,
          daemon: { id: "dmn_r1" },
          capability: "machine.fork.v1",
        },
        request: {
          restore: {
            capture: "snap-1",
            into: {
              new: {
                name: "forked-box",
                spec: { memory_mib: 4096 },
                metadata: { "sw.context": "acme", team: "core" },
                reap_action: "delete",
                lease_until: leaseUntil,
              },
            },
          },
        },
      },
    });
    const res = await wait(3);
    expect(res.error).toBeUndefined();
    expect(seenTtl).toBeGreaterThanOrEqual(1790);
    expect(seenTtl).toBeLessThanOrEqual(1810);
    expect(seenCxMeta).toMatchObject({
      "sw.managed": "true",
      "sw.instance": "r1",
      "sw.attempt": key,
      "sw.context": "acme",
      "sw.reap_action": "delete",
      "sw.lease_until": leaseUntil,
      team: "core",
    });
    expect(seenReq).toEqual({
      capture: "snap-1",
      into: {
        new: {
          name: "forked-box",
          spec: { memory_mib: 4096 },
          metadata: { "sw.context": "acme", team: "core" },
          reap_action: "delete",
          lease_until: leaseUntil,
        },
      },
    });

    send({
      id: 4,
      method: "lookup",
      params: {
        instance: "r1",
        at: {
          attempt: { operation: "op_restore_1", restart: 0, fence: 1 },
          key,
          daemon: { id: "dmn_r1" },
          capability: "machine.fork.v1",
        },
        verb: "restore",
        request: {
          restore: {
            capture: "snap-1",
            into: {
              new: {
                name: "forked-box",
                spec: { memory_mib: 4096 },
                metadata: { "sw.context": "acme" },
                reap_action: "delete",
                lease_until: leaseUntil,
              },
            },
          },
        },
      },
    });
    await wait(4);
    expect(seenLookup).toEqual({
      verb: "restore",
      request: {
        capture: "snap-1",
        into: {
          new: {
            name: "forked-box",
            spec: { memory_mib: 4096 },
            metadata: { "sw.context": "acme" },
            reap_action: "delete",
            lease_until: leaseUntil,
          },
        },
      },
    });

    input.end();
    await done;
  });
});
