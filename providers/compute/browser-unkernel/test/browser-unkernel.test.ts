import { describe, expect, test } from "bun:test";
import { PassThrough } from "node:stream";
import { deriveAttemptKey } from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { createBrowserUnkernelProvider } from "../src/provider.ts";

interface MockRequest {
  instance: string;
  call: number;
  request: {
    socket: string;
    method: string;
    path: string;
    body?: string;
  };
}

function startHarness(
  handler: (req: MockRequest) => { status: number; body: unknown },
) {
  const app = createBrowserUnkernelProvider();
  const clientToServer = new PassThrough();
  const serverToClient = new PassThrough();
  const received: Array<Record<string, unknown>> = [];
  const seenCalls: MockRequest[] = [];
  let buf = "";

  serverToClient.on("data", (chunk: Buffer) => {
    buf += chunk.toString("utf8");
    while (buf.includes("\n")) {
      const idx = buf.indexOf("\n");
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      const msg = JSON.parse(line) as Record<string, unknown>;
      received.push(msg);
      if (msg.method === "deps.http" && typeof msg.id === "number") {
        const req = msg.params as unknown as MockRequest;
        seenCalls.push(req);
        const resp = handler(req);
        const b64 = Buffer.from(JSON.stringify(resp.body), "utf8").toString("base64");
        clientToServer.write(
          JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              answered: {
                status: resp.status,
                headers: [["content-type", "application/json"]],
                body: b64,
              },
            },
          }) + "\n",
        );
      }
    }
  });

  const done = app.serve(clientToServer, serverToClient);
  const send = (msg: Record<string, unknown>) => {
    clientToServer.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n");
  };
  const waitForId = async (id: number): Promise<Record<string, unknown>> => {
    for (let i = 0; i < 100; i++) {
      const found = received.find((m) => m.id === id && ("result" in m || "error" in m));
      if (found) return found;
      await Bun.sleep(5);
    }
    throw new Error(`timeout waiting for id ${id}`);
  };

  return { app, clientToServer, done, send, waitForId, received, seenCalls };
}

describe("browser-unkernel compute provider", () => {
  test("manifest declares enroll-only inventory + run over unix bridge destination", () => {
    const app = createBrowserUnkernelProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-browser-unkernel");
    const provider = manifest.provider as Record<string, unknown>;
    expect(provider.kind).toBe("browser-unkernel");
    expect(provider.verbs).toEqual(["inventory", "run"]);
    const constraints = provider.constraints as Record<string, unknown>;
    expect(constraints.allocation).toBe("enroll");
    expect(constraints.architectures).toEqual(["arm64"]);
  });

  test("lists running and paused browser tabs, executes commands on running tabs, and refuses hidden tabs", async () => {
    const spaces = [
      { id: "browser/tab-1", name: "tab-1", state: "running", visibility: "visible", distro: "alpine", boot_ms: 230 },
      { id: "browser/tab-2", name: "tab-2", state: "paused", visibility: "hidden", distro: "alpine", boot_ms: 260 },
    ];
    const h = startHarness((req) => {
      if (req.request.path === "/v1/health") {
        return { status: 200, body: { ok: true, spaces: spaces.length } };
      }
      if (req.request.path === "/v1/spaces") {
        return { status: 200, body: { spaces, count: spaces.length } };
      }
      if (req.request.path === "/v1/spaces/tab-1/exec") {
        const body = JSON.parse(Buffer.from(req.request.body ?? "", "base64").toString("utf8")) as {
          argv: string[];
          cwd: string;
        };
        return {
          status: 200,
          body: {
            exit_code: 0,
            stdout_b64: Buffer.from(`cwd=${body.cwd} ok\n`, "utf8").toString("base64"),
            stderr_b64: "",
          },
        };
      }
      return { status: 404, body: { error: "not_found" } };
    });

    h.send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await h.waitForId(1);
    h.send({ id: 2, method: "instance.configure", params: { instance: "browser", configuration: {} } });
    await h.waitForId(2);

    // 1. Inventory lists both running and paused tabs
    h.send({ id: 10, method: "inventory.observe", params: { instance: "browser", query: {} } });
    const inv = await h.waitForId(10);
    expect(inv.error).toBeUndefined();
    const resources = ((inv.result as Record<string, unknown>).resources as Array<Record<string, unknown>>);
    expect(resources.map((r) => [r.name, r.state])).toEqual([
      ["tab-1", "running"],
      ["tab-2", "hidden"],
    ]);

    // 2. Running tab executes command in /workspace/<under_home>
    const opKey = deriveAttemptKey("op_01TEST", 0);
    h.send({
      id: 11,
      method: "executor.run",
      params: {
        instance: "browser",
        op: {
          attempt: { operation: "op_01TEST", restart: 0, fence: 1 },
          key: opKey,
          daemon: { id: "dmn_01TEST" },
          capability: "workspace.run.v1",
        },
        request: {
          machine: "tab-1",
          argv: ["echo", "hi"],
          dir: { under_home: "sub" },
          timeout: "PT10S",
        },
      },
    });
    const runOk = await h.waitForId(11);
    expect(runOk.error).toBeUndefined();
    expect(runOk.result).toEqual({ ran: { exit: 0, truncated: false } });
    const outFrame = h.received.find((m) => m.method === "run.output");
    expect(outFrame).toBeDefined();
    expect(
      Buffer.from(((outFrame!.params as Record<string, unknown>).bytes as string), "base64").toString("utf8"),
    ).toBe("cwd=/workspace/sub ok\n");

    // 3. Backgrounded/hidden tab returns not_running without executing
    h.send({
      id: 12,
      method: "executor.run",
      params: {
        instance: "browser",
        op: {
          attempt: { operation: "op_01TEST", restart: 0, fence: 1 },
          key: opKey,
          daemon: { id: "dmn_01TEST" },
          capability: "workspace.run.v1",
        },
        request: {
          machine: "tab-2",
          argv: ["echo", "hi"],
          dir: "home",
          timeout: "PT10S",
        },
      },
    });
    const runPaused = await h.waitForId(12);
    expect(runPaused.error).toBeUndefined();
    expect(runPaused.result).toEqual({ not_running: { state: "hidden" } });

    // 4. Readiness and economics succeed
    h.send({ id: 13, method: "ready.check", params: { instance: "browser", step: "bridge" } });
    const ready = await h.waitForId(13);
    expect((ready.result as Record<string, unknown>).holds).toBe(true);

    h.send({ id: 14, method: "economics.observe", params: { instance: "browser" } });
    const econ = await h.waitForId(14);
    expect((econ.result as Record<string, unknown>).billing_model).toBe("local_free");

    h.clientToServer.end();
    await h.done;
  });

  test("never coerces signalled or null exit_code to Ran.exited(0)", async () => {
    const spaces = [
      { id: "browser/tab-1", name: "tab-1", state: "running", visibility: "visible", distro: "alpine", boot_ms: 200 },
    ];
    let execResponse: Record<string, unknown> = { exit_code: null, signal: 9, stdout_b64: "", stderr_b64: "" };
    const h = startHarness((req) => {
      if (req.request.path === "/v1/spaces") {
        return { status: 200, body: { spaces, count: spaces.length } };
      }
      if (req.request.path === "/v1/spaces/tab-1/exec") {
        return { status: 200, body: execResponse };
      }
      return { status: 404, body: { error: "not_found" } };
    });

    h.send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await h.waitForId(1);
    h.send({ id: 2, method: "instance.configure", params: { instance: "browser", configuration: {} } });
    await h.waitForId(2);

    const runWith = (id: number, key: string) => {
      h.send({
        id,
        method: "executor.run",
        params: {
          instance: "browser",
          op: {
            attempt: { operation: key, restart: 0, fence: 1 },
            key: deriveAttemptKey(key, 0),
            daemon: { id: "dmn_01TEST" },
            capability: "workspace.run.v1",
          },
          request: { machine: "tab-1", argv: ["sleep", "10"], dir: "home", timeout: "PT10S" },
        },
      });
      return h.waitForId(id);
    };

    // 1. Numeric signal (SIGKILL=9) with exit_code: null -> non-zero POSIX signalled status (137), never 0.
    execResponse = { exit_code: null, signal: 9, stdout_b64: "", stderr_b64: "" };
    const sigRes = await runWith(20, "op_SIGKILL");
    expect(sigRes.error).toBeUndefined();
    expect(sigRes.result).toEqual({ ran: { exit: 137, truncated: false } });

    // 2. Null exit_code with no signal -> OutcomeUnknown error (SW_OUTCOME_UNKNOWN), never exit 0.
    execResponse = { exit_code: null, signal: null, stdout_b64: "", stderr_b64: "" };
    const nullRes = await runWith(21, "op_NULL");
    expect(nullRes.error).toBeDefined();
    expect((nullRes.error as { data?: Record<string, unknown> } | undefined)?.data?.code).toBe("outcome_unknown");

    h.clientToServer.end();
    await h.done;
  });
});
