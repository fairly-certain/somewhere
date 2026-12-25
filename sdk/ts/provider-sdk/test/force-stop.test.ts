import { describe, expect, test } from "bun:test";
import { PassThrough } from "node:stream";

import {
  defineComputeProvider,
  deriveAttemptKey,
  FoundResult,
  Protocol2Server,
  State,
  type Attempted,
  type Target,
} from "../src/index.ts";

describe("Protocol2Server force-stop wire contract", () => {
  test("instance.configure advertises force_stop, transition and lookup strictly forward force === true", async () => {
    const seenStops: Target[] = [];
    const seenLookups: Attempted[] = [];

    const app = defineComputeProvider({
      kind: "forcestoptest",
      verbs: ["inventory", "start", "stop"],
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
        supportsForceStop: true,
        async list() {
          return { resources: [], coverage: [{ scope: "inventory", status: "checked", complete: true }] };
        },
        async stop(_cx, target) {
          seenStops.push(target);
          return {
            action: "stop",
            resource: {
              id: "res_1",
              name: target.resource,
              generation: 2,
              state: State.stopped(),
              platform: { os: "linux", arch: "amd64" },
              actions: ["start", "stop"],
            },
            changed: true,
            repeated: false,
            native: {},
          };
        },
        async lookup(_at, attempted) {
          seenLookups.push(attempted);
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

    send({ id: 2, method: "instance.configure", params: { instance: "fs1", configuration: {} } });
    const cfgResp = await wait(2);
    expect(cfgResp.result).toEqual({ force_stop: true });

    const op = (id: string) => ({
      attempt: { operation: id, restart: 0, fence: 1 },
      key: deriveAttemptKey(id, 0),
      daemon: { id: "dmn_fs1" },
      capability: "machine.stop.v1",
    });

    // Strict true forwarded.
    send({
      id: 3,
      method: "lifecycle.transition",
      params: { instance: "fs1", op: op("op_1"), request: { resource: "m1", action: "stop", force: true } },
    });
    await wait(3);

    // Non-boolean truthy value ignored.
    send({
      id: 4,
      method: "lifecycle.transition",
      params: { instance: "fs1", op: op("op_2"), request: { resource: "m2", action: "stop", force: "true" } },
    });
    await wait(4);

    // lookup stop forwards strict true and ignores non-boolean truthy.
    send({
      id: 5,
      method: "lookup",
      params: {
        instance: "fs1",
        at: op("op_3"),
        verb: "stop",
        request: { resource: "m1", action: "stop", force: true },
      },
    });
    const l5 = await wait(5);
    expect(l5.error).toBeUndefined();

    send({
      id: 6,
      method: "lookup",
      params: {
        instance: "fs1",
        at: op("op_4"),
        verb: "stop",
        request: { resource: "m2", action: "stop", force: 1 },
      },
    });
    const l6 = await wait(6);
    expect(l6.error).toBeUndefined();

    input.end();
    await done;

    expect(seenStops).toEqual([
      { resource: "m1", generation: undefined, force: true },
      { resource: "m2", generation: undefined },
    ]);
    expect(seenLookups).toEqual([
      { verb: "stop", request: { resource: "m1", generation: undefined, force: true } },
      { verb: "stop", request: { resource: "m2", generation: undefined } },
    ]);
  });
});
