import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import {
  BundleProtocol2Transport,
  SomewhereClient,
  UnixSocketTransport,
  type BundleHostRpcSender,
  type SomewhereOperation,
  type SomewhereTransport,
} from "../src/index.ts";
import { setOwnField } from "../src/transport.ts";

function escapeJsonPointerToken(token: string): string {
  return token.replaceAll("~", "~0").replaceAll("/", "~1");
}

function createStdioJsonRpcClient(
  clientToHost: PassThrough,
  hostToClient: PassThrough,
): BundleHostRpcSender {
  let nextId = 1;
  let buffer = "";
  const pending = new Map<
    number,
    {
      resolve: (value: unknown) => void;
      reject: (err: unknown) => void;
      cleanup: () => void;
    }
  >();

  hostToClient.setEncoding("utf8");
  hostToClient.on("data", (chunk: string) => {
    buffer += chunk;
    for (;;) {
      const nl = buffer.indexOf("\n");
      if (nl === -1) break;
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line) as {
        jsonrpc: "2.0";
        id: number;
        result?: unknown;
        error?: { code: number; message: string; data?: Record<string, unknown> };
      };
      const entry = pending.get(msg.id);
      if (!entry) continue;
      pending.delete(msg.id);
      entry.cleanup();
      if (msg.error) {
        entry.reject(msg.error);
      } else {
        entry.resolve(msg.result);
      }
    }
  });

  return (method, params, signal) => {
    if (signal?.aborted) {
      return Promise.reject(Object.assign(new Error("aborted before send"), { name: "AbortError" }));
    }
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const onAbort = () => {
        const entry = pending.get(id);
        if (!entry) return;
        pending.delete(id);
        entry.cleanup();
        reject(Object.assign(new Error("request aborted"), { name: "AbortError" }));
      };
      const cleanup = () => {
        signal?.removeEventListener("abort", onAbort);
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      pending.set(id, { resolve, reject, cleanup });
      clientToHost.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  };
}

interface ParityScenarioState {
  inlineResult: Record<string, unknown>;
  spilledEnvelope: Record<string, unknown>;
  spilledDoc: Record<string, unknown>;
  waitPollsBeforeSucceed: number;
  evidenceFailMode: "none" | "stuck_continuation" | "error_500";
  evidenceDelayMs: number;
  submitSpilled?: boolean;
}

const HOST_VIEW_ALLOWED_KEYS = new Set([
  "call_token",
  "view",
  "operation",
  "rows",
  "bytes",
  "offset",
  "arguments",
  "context",
  "principal",
]);

const HOST_INVOKE_ALLOWED_KEYS = new Set([
  "call_token",
  "capability",
  "key",
  "arguments",
  "wait",
  "timeout_ms",
  "context",
  "principal",
]);

const RESERVED_ENVELOPE_KEYS = new Set([
  "state",
  "summary",
  "artifacts",
  "error",
  "last_entry",
  "sealed",
  "output_artifact",
  "diagnostic_artifact",
  "_output",
]);

function relocateEnvelopeOutput(
  envelope: Record<string, unknown>,
  doc: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...envelope };
  delete out.output_artifact;
  const relocated: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(doc)) {
    if (RESERVED_ENVELOPE_KEYS.has(k)) {
      setOwnField(relocated, k, v);
    } else {
      setOwnField(out, k, v);
    }
  }
  if (Object.keys(relocated).length > 0) {
    out._output = relocated;
  }
  return out;
}

interface ParityTelemetry {
  evidenceCalls: number;
  evidenceSelectors: string[];
  operationRequests: Array<{ id: string; hydrateMaxBytes?: string | null; topLevelOperation?: string }>;
  intentRequests: Array<{ hydrateMaxBytes?: string | null; params: Record<string, unknown> }>;
}

function makeContractHandlers(state: ParityScenarioState, telemetry: ParityTelemetry) {
  let opWaitCount = 0;

  function buildOperation(id: string, hydrateMaxBytes: string | null): { status: number; body: unknown } {
    if (id === "op_missing") {
      return {
        status: 404,
        body: {
          error: {
            code: "failed",
            reason: "SW_OPERATION_UNKNOWN",
            message: `no Operation ${id}`,
          },
        },
      };
    }
    if (id === "op_inline") {
      if (hydrateMaxBytes === null) {
        return {
          status: 200,
          body: {
            id,
            state: "succeeded",
            capability: "machine.exec.v1",
            result: { ...state.spilledEnvelope, output_artifact: "ev_inline_src" },
          },
        };
      }
      return {
        status: 200,
        body: {
          id,
          state: "succeeded",
          capability: "machine.exec.v1",
          result: relocateEnvelopeOutput(state.spilledEnvelope, state.inlineResult),
        },
      };
    }
    if (id === "op_spilled") {
      return {
        status: 200,
        body: {
          id,
          state: "succeeded",
          capability: "machine.exec.v1",
          result: { ...state.spilledEnvelope },
        },
      };
    }
    if (id === "op_wait") {
      opWaitCount += 1;
      const done = opWaitCount >= state.waitPollsBeforeSucceed;
      return {
        status: 200,
        body: {
          id,
          state: done ? "succeeded" : "running",
          capability: "machine.exec.v1",
          ...(done
            ? { result: relocateEnvelopeOutput(state.spilledEnvelope, state.inlineResult) }
            : {}),
        },
      };
    }
    return {
      status: 404,
      body: {
        error: {
          code: "failed",
          reason: "SW_OPERATION_UNKNOWN",
          message: `no Operation ${id}`,
        },
      },
    };
  }

  async function buildEvidence(
    ref: string,
    selector: string,
    offset: number,
  ): Promise<{ status: number; body: unknown }> {
    telemetry.evidenceCalls += 1;
    telemetry.evidenceSelectors.push(`${selector}${offset > 0 ? `+${offset}` : ""}`);
    if (state.evidenceDelayMs > 0) {
      await new Promise((r) => setTimeout(r, state.evidenceDelayMs));
    }
    if (state.evidenceFailMode === "error_500") {
      return {
        status: 500,
        body: {
          error: {
            code: "failed",
            reason: "SW_EVIDENCE_UNAVAILABLE",
            message: `evidence ${ref} unreadable`,
          },
        },
      };
    }

    if (selector === "/") {
      const rows = Object.entries(state.spilledDoc).map(([key, value]) => {
        const encoded = `/${escapeJsonPointerToken(key)}`;
        if (typeof value === "string" && Buffer.byteLength(value, "utf8") > 8192) {
          const preview = `${value.slice(0, 200)}\n... [truncated; ${value.length - 400} bytes omitted — read selector ${encoded} for chunked output] ...\n${value.slice(-200)}`;
          return { selector: encoded, value: preview };
        }
        return { selector: encoded, value };
      });
      return {
        status: 200,
        body: {
          cursor: "dmn_parity:1:20",
          coverage: [{ source: "evidence", complete: false }],
          omissions: {
            bytes: 8192,
            detail: `Inline evidence exceeded the 8192-byte budget; read sw://evidence/${ref} with narrower selectors.`,
          },
          rows,
        },
      };
    }

    const ptrParts = selector === "/" ? [] : selector.slice(1).split("/");
    let targetVal: unknown = state.spilledDoc;
    for (const rawTok of ptrParts) {
      const key = rawTok.replaceAll("~1", "/").replaceAll("~0", "~");
      if (Array.isArray(targetVal)) {
        targetVal = targetVal[Number(key)];
      } else if (targetVal && typeof targetVal === "object") {
        targetVal = Object.hasOwn(targetVal, key)
          ? Object.getOwnPropertyDescriptor(targetVal, key)?.value
          : undefined;
      } else {
        targetVal = undefined;
      }
    }

    if (Array.isArray(targetVal)) {
      const rows = targetVal.map((item, idx) => ({
        selector: `${selector === "/" ? "" : selector}/${idx}`,
        value: item,
      }));
      return { status: 200, body: { cursor: "dmn_parity:1:23", rows } };
    }
    if (targetVal && typeof targetVal === "object") {
      let anyTruncated = false;
      const rows = Object.entries(targetVal as Record<string, unknown>).map(([k, v]) => {
        const encoded = `${selector === "/" ? "" : selector}/${escapeJsonPointerToken(k)}`;
        if (typeof v === "string" && Buffer.byteLength(v, "utf8") > 8192) {
          anyTruncated = true;
          const preview = `${v.slice(0, 200)}\n... [truncated; ${v.length - 400} bytes omitted — read selector ${encoded} for chunked output] ...\n${v.slice(-200)}`;
          return { selector: encoded, value: preview };
        }
        return { selector: encoded, value: v };
      });
      return {
        status: 200,
        body: {
          cursor: "dmn_parity:1:23",
          ...(anyTruncated
            ? {
                coverage: [{ source: "evidence", complete: false }],
                omissions: {
                  bytes: 8192,
                  detail: `Inline evidence exceeded the 8192-byte budget; read sw://evidence/${ref} with narrower selectors.`,
                },
              }
            : {}),
          rows,
        },
      };
    }

    if (typeof targetVal === "string" && Buffer.byteLength(targetVal, "utf8") > 8192) {
      const mid = Math.floor(targetVal.length / 2);
      const continuation = "dmn_parity:1:21+1";
      if (state.evidenceFailMode === "stuck_continuation") {
        if (offset === 0) {
          return {
            status: 200,
            body: {
              cursor: "dmn_parity:1:21",
              rows: [{ selector, offset: 0, text: targetVal.slice(0, mid) }],
              omissions: {
                continuation,
                detail: `Parts of ${ref} past the budget; read on from the continuation.`,
              },
            },
          };
        }
        return {
          status: 200,
          body: {
            cursor: "dmn_parity:1:22",
            rows: [],
            omissions: {
              continuation,
              detail: `Parts of ${ref} past the budget; read on from the continuation.`,
            },
          },
        };
      }
      if (offset === 0) {
        return {
          status: 200,
          body: {
            cursor: "dmn_parity:1:21",
            rows: [{ selector, offset: 0, text: targetVal.slice(0, mid) }],
            omissions: {
              continuation,
              detail: `Parts of ${ref} past the budget; read on from the continuation.`,
            },
          },
        };
      }
      const byteOffset = Buffer.byteLength(targetVal.slice(0, mid), "utf8");
      return {
        status: 200,
        body: {
          cursor: "dmn_parity:1:22",
          rows: [{ selector, offset: byteOffset, text: targetVal.slice(mid) }],
        },
      };
    }

    return {
      status: 200,
      body: {
        cursor: "dmn_parity:1:23",
        rows: [{ selector, value: targetVal }],
      },
    };
  }

  return { buildOperation, buildEvidence };
}

interface TransportHarness {
  readonly name: "HttpTransport (Bun HTTP / Unix socket)" | "BundleProtocol2Transport (Duplex JSON-RPC stdio)";
  readonly kind: "unix-socket" | "bundle-protocol-2";
  readonly transport: SomewhereTransport;
  readonly client: SomewhereClient;
  close(): Promise<void>;
}

async function createHttpHarness(
  state: ParityScenarioState,
  telemetry: ParityTelemetry,
): Promise<TransportHarness> {
  const dir = mkdtempSync(join(tmpdir(), "sw-parity-http-"));
  const socketPath = join(dir, "swd.sock");
  const handlers = makeContractHandlers(state, telemetry);

  const server = Bun.serve({
    unix: socketPath,
    async fetch(req) {
      const url = new URL(req.url);
      const path = url.pathname;
      const json = (status: number, body: unknown) =>
        new Response(JSON.stringify(body), {
          status,
          headers: { "content-type": "application/json" },
        });

      if (req.method === "GET" && path === "/v1/daemon") {
        return json(200, { arguments: { daemon: "dmn_parity_1" } });
      }
      if (req.method === "GET" && path === "/v1/views/registry") {
        return json(200, {
          cursor: "dmn_parity_1:1:1",
          rows: [{ capability: "machine.exec.v1", schema_in: "sha256:exec123" }],
        });
      }
      if (req.method === "POST" && path === "/v1/intents") {
        const body = (await req.json()) as Record<string, unknown>;
        const hyd = url.searchParams.get("hydrate_max_bytes");
        telemetry.intentRequests.push({ hydrateMaxBytes: hyd, params: body });
        if (hyd === null || state.submitSpilled) {
          return json(200, {
            id: "op_spilled",
            state: "succeeded",
            capability: String(body.capability ?? "machine.exec.v1"),
            result: { ...state.spilledEnvelope },
          });
        }
        return json(200, {
          id: "op_inline",
          state: "succeeded",
          capability: String(body.capability ?? "machine.exec.v1"),
          result: relocateEnvelopeOutput(state.spilledEnvelope, state.inlineResult),
        });
      }
      if (req.method === "GET" && path.startsWith("/v1/operations/")) {
        const id = decodeURIComponent(path.slice("/v1/operations/".length));
        const hyd = url.searchParams.get("hydrate_max_bytes");
        telemetry.operationRequests.push({ id, hydrateMaxBytes: hyd });
        const out = handlers.buildOperation(id, hyd);
        return json(out.status, out.body);
      }
      if (req.method === "GET" && path === "/v1/views/evidence") {
        const ref = url.searchParams.get("ref") ?? "";
        const selector = url.searchParams.get("selector") ?? "/";
        const cursor = url.searchParams.get("cursor") ?? "";
        const plusIdx = cursor.lastIndexOf("+");
        const parsedOffset =
          plusIdx !== -1 && /^\d+$/.test(cursor.slice(plusIdx + 1))
            ? Number(cursor.slice(plusIdx + 1))
            : /^\d+$/.test(cursor)
              ? Number(cursor)
              : Number(url.searchParams.get("offset") ?? "0");
        const out = await handlers.buildEvidence(ref, selector, Number.isFinite(parsedOffset) ? parsedOffset : 0);
        return json(out.status, out.body);
      }
      return json(404, { error: { code: "not_found", message: `unexpected ${req.method} ${path}` } });
    },
  });

  const transport = new UnixSocketTransport(socketPath);
  const client = new SomewhereClient({ transport });

  return {
    name: "HttpTransport (Bun HTTP / Unix socket)",
    kind: "unix-socket",
    transport,
    client,
    close: async () => {
      server.stop(true);
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

async function createProtocol2Harness(
  state: ParityScenarioState,
  telemetry: ParityTelemetry,
): Promise<TransportHarness> {
  const clientToHost = new PassThrough();
  const hostToClient = new PassThrough();
  const handlers = makeContractHandlers(state, telemetry);

  let hostBuf = "";
  clientToHost.setEncoding("utf8");
  clientToHost.on("data", (chunk: string) => {
    hostBuf += chunk;
    for (;;) {
      const nl = hostBuf.indexOf("\n");
      if (nl === -1) break;
      const line = hostBuf.slice(0, nl).trim();
      hostBuf = hostBuf.slice(nl + 1);
      if (!line) continue;
      void handleRpcLine(line);
    }
  });

  const sendResponse = (
    id: number,
    payload: { result?: unknown; error?: { code: number; message: string; data?: Record<string, unknown> } },
  ) => {
    if (!hostToClient.writableEnded) {
      hostToClient.write(`${JSON.stringify({ jsonrpc: "2.0", id, ...payload })}\n`);
    }
  };

  async function handleRpcLine(line: string): Promise<void> {
    const req = JSON.parse(line) as {
      jsonrpc: "2.0";
      id: number;
      method: string;
      params: Record<string, unknown>;
    };
    const { id, method, params } = req;

    if (method === "host.view") {
      for (const k of Object.keys(params)) {
        if (!HOST_VIEW_ALLOWED_KEYS.has(k)) {
          sendResponse(id, {
            error: {
              code: -32602,
              message: `invalid host.view params: unknown field \`${k}\``,
              data: { code: "failed", reason: "SW_ARGUMENTS_INVALID", message: `unknown field ${k}` },
            },
          });
          return;
        }
      }
      const view = String(params.view ?? "");
      if (view === "registry") {
        sendResponse(id, {
          result: {
            cursor: "dmn_parity_1:1:1",
            rows: [{ capability: "machine.exec.v1", schema_in: "sha256:exec123" }],
          },
        });
        return;
      }
      if (view === "operation") {
        const opId = typeof params.operation === "string" ? params.operation : "";
        const viewArgs = (params.arguments as Record<string, unknown> | undefined) ?? {};
        if (!opId || "operation" in viewArgs) {
          sendResponse(id, {
            error: {
              code: -32602,
              message: "host.view(operation) must supply top-level `operation`",
              data: { code: "failed", reason: "SW_ARGUMENTS_INVALID", message: "missing top-level operation" },
            },
          });
          return;
        }
        telemetry.operationRequests.push({ id: opId, topLevelOperation: opId });
        const out = handlers.buildOperation(opId, "p2");
        if (out.status === 404) {
          sendResponse(id, {
            error: {
              code: -32000,
              message: "unknown operation",
              data: {
                code: "failed",
                reason: "SW_OPERATION_UNKNOWN",
                message: `no Operation ${opId}`,
              },
            },
          });
          return;
        }
        sendResponse(id, {
          result: { view: "operation", cursor: "dmn_parity_1:1:4", rows: [out.body] },
        });
        return;
      }
      if (view === "evidence") {
        const args = (params.arguments as Record<string, string> | undefined) ?? {};
        const ref = args.ref ?? "";
        const selector = args.selector ?? "/";
        const offset = typeof params.offset === "number" ? params.offset : 0;
        const out = await handlers.buildEvidence(ref, selector, offset);
        if (out.status !== 200) {
          const errObj = (out.body as { error?: Record<string, unknown> }).error ?? {};
          sendResponse(id, {
            error: {
              code: -32000,
              message: String(errObj.message ?? "evidence error"),
              data: errObj,
            },
          });
          return;
        }
        sendResponse(id, { result: out.body });
        return;
      }
      sendResponse(id, {
        error: {
          code: -32601,
          message: `unknown view ${view}`,
          data: { code: "failed", reason: "SW_VIEW_UNKNOWN", message: `unknown view ${view}` },
        },
      });
      return;
    }

    if (method === "host.invoke") {
      for (const k of Object.keys(params)) {
        if (!HOST_INVOKE_ALLOWED_KEYS.has(k)) {
          sendResponse(id, {
            error: {
              code: -32602,
              message: `invalid host.invoke params: unknown field \`${k}\``,
              data: { code: "failed", reason: "SW_ARGUMENTS_INVALID", message: `unknown field ${k}` },
            },
          });
          return;
        }
      }
      telemetry.intentRequests.push({ params });
      // Speak `daemon/extensions/src/host_callbacks.rs` HostInvokeResponse wire shape.
      if (state.submitSpilled) {
        sendResponse(id, {
          result: {
            operation: "op_spilled",
            state: "succeeded",
            existing: false,
            summary: state.spilledEnvelope.summary,
            output: {},
          },
        });
        return;
      }
      sendResponse(id, {
        result: {
          operation: "op_inline",
          state: "succeeded",
          existing: false,
          summary: state.spilledEnvelope.summary,
          output: state.inlineResult,
        },
      });
      return;
    }

    sendResponse(id, { error: { code: -32601, message: `${method} is not served by this host` } });
  }

  const rpc = createStdioJsonRpcClient(clientToHost, hostToClient);
  const transport = new BundleProtocol2Transport({ rpc });
  const client = new SomewhereClient({ transport });

  return {
    name: "BundleProtocol2Transport (Duplex JSON-RPC stdio)",
    kind: "bundle-protocol-2",
    transport,
    client,
    close: async () => {
      clientToHost.end();
      hostToClient.end();
    },
  };
}

const TRANSPORTS = [
  { label: "HttpTransport", factory: createHttpHarness },
  { label: "BundleProtocol2Transport", factory: createProtocol2Harness },
] as const;

describe.each(TRANSPORTS)("@somewhere/client transport parity: $label", ({ factory }) => {
  function defaultScenario(): { state: ParityScenarioState; telemetry: ParityTelemetry } {
    const bigStdout = "X".repeat(6000) + "Y".repeat(6000);
    const bigSlashTilde = "P".repeat(5000) + "Q".repeat(5000);
    const bigTildeOne = "T".repeat(4500) + "U".repeat(4500);
    return {
      state: {
        inlineResult: {
          status: 0,
          stdout: "inline-stdout",
          stderr: "inline-stderr",
          state: "verb-state",
          summary: "verb-summary",
          artifacts: ["verb-art"],
          error: { message: "verb-error" },
          last_entry: "verb-entry",
          sealed: true,
          output_artifact: "verb-ptr",
          diagnostic_artifact: "verb-diag",
          _output: "verb-stash",
        },
        spilledEnvelope: {
          summary: "envelope-summary",
          artifacts: [{ reference: "ev_spilled_1" }],
          output_artifact: "ev_spilled_1",
          diagnostic_artifact: "ev_diag_1",
        },
        spilledDoc: {
          status: 0,
          stdout: bigStdout,
          stderr: "",
          "dir/file~1": bigSlashTilde,
          "~1tilde": bigTildeOne,
          outer: {
            "": "N".repeat(5000) + "M".repeat(5000),
            inner: 1,
          },
          nullable: null,
          ["__proto__"]: { tag: "proto-val", polluted: false },
          state: "spilled-verb-state",
          summary: "spilled-verb-summary",
          artifacts: ["spilled-user-art"],
          error: "spilled-verb-error",
          last_entry: "spilled-verb-entry",
          sealed: false,
          output_artifact: "spilled-verb-ptr",
          diagnostic_artifact: "spilled-verb-diag",
          _output: "spilled-verb-stash",
        },
        waitPollsBeforeSucceed: 3,
        evidenceFailMode: "none",
        evidenceDelayMs: 0,
      },
      telemetry: {
        evidenceCalls: 0,
        evidenceSelectors: [],
        operationRequests: [],
        intentRequests: [],
      },
    };
  }

  test("1. 1-RTT < 4 MiB server-hydrated operation (submitIntent + getOperation) with 0 evidence calls", async () => {
    const { state, telemetry } = defaultScenario();
    const harness = await factory(state, telemetry);
    try {
      const submitted: SomewhereOperation = await harness.client.submitIntent("machine.exec.v1", {
        machine: "m1",
        argv: ["echo", "hi"],
      });
      const fetched: SomewhereOperation = await harness.client.getOperation("op_inline");

      for (const op of [submitted, fetched]) {
        expect(op.id).toBe("op_inline");
        expect(op.state).toBe("succeeded");
        expect(op.result?.stdout).toBe("inline-stdout");
        expect(op.result?.stderr).toBe("inline-stderr");
        expect(op.result?.summary).toBe("envelope-summary");
        expect(op.result?.output_artifact).toBeUndefined();
        expect(op.result?._output).toEqual({
          state: "verb-state",
          summary: "verb-summary",
          artifacts: ["verb-art"],
          error: { message: "verb-error" },
          last_entry: "verb-entry",
          sealed: true,
          output_artifact: "verb-ptr",
          diagnostic_artifact: "verb-diag",
          _output: "verb-stash",
        });
      }
      expect(telemetry.evidenceCalls).toBe(0);
    } finally {
      await harness.close();
    }
  });

  test("2. > 8 KiB shortened evidence preview fallback follows /<encodedKey> across cursor pages & relocates _output", async () => {
    const { state, telemetry } = defaultScenario();
    const harness = await factory(state, telemetry);
    try {
      const op = await harness.client.getOperation("op_spilled");
      expect(op.result?.output_artifact).toBeUndefined();
      expect(op.result?.status).toBe(0);
      expect(op.result?.stdout).toBe(state.spilledDoc.stdout);
      expect(op.result?.stderr).toBe("");
      expect(op.result?.["dir/file~1"]).toBe(state.spilledDoc["dir/file~1"]);
      expect(op.result?.["~1tilde"]).toBe(state.spilledDoc["~1tilde"]);
      expect(op.result?.outer).toEqual(state.spilledDoc.outer);
      expect(op.result?.nullable).toBeNull();
      expect(Object.hasOwn(op.result!, "__proto__")).toBe(true);
      expect(Object.getOwnPropertyDescriptor(op.result!, "__proto__")?.value).toEqual({
        tag: "proto-val",
        polluted: false,
      });
      expect(({} as Record<string, unknown>).polluted).toBeUndefined();
      expect(op.result?.summary).toBe("envelope-summary");
      expect(op.result?.artifacts).toEqual([{ reference: "ev_spilled_1" }]);
      expect(op.result?.diagnostic_artifact).toBe("ev_diag_1");
      expect(op.result?._output).toEqual({
        state: "spilled-verb-state",
        summary: "spilled-verb-summary",
        artifacts: ["spilled-user-art"],
        error: "spilled-verb-error",
        last_entry: "spilled-verb-entry",
        sealed: false,
        output_artifact: "spilled-verb-ptr",
        diagnostic_artifact: "spilled-verb-diag",
        _output: "spilled-verb-stash",
      });
      expect(telemetry.evidenceSelectors).toContain("/");
      expect(telemetry.evidenceSelectors).toContain("/stdout");
      expect(telemetry.evidenceSelectors).toContain("/stdout+1");
      expect(telemetry.evidenceSelectors).toContain("/dir~1file~01");
      expect(telemetry.evidenceSelectors).toContain("/dir~1file~01+1");
      expect(telemetry.evidenceSelectors).toContain("/~01tilde");
      expect(telemetry.evidenceSelectors).toContain("/~01tilde+1");
      expect(telemetry.evidenceSelectors).toContain("/outer");
      expect(telemetry.evidenceSelectors).toContain("/outer/");
      expect(telemetry.evidenceSelectors).toContain("/outer/+1");
    } finally {
      await harness.close();
    }
  });

  test("3. Unresolved truncation & evidence read errors keep output_artifact intact (F33 safety)", async () => {
    const { state, telemetry } = defaultScenario();
    const harness = await factory(state, telemetry);
    try {
      state.evidenceFailMode = "stuck_continuation";
      const stuckOp = await harness.client.getOperation("op_spilled");
      expect(stuckOp.result?.output_artifact).toBe("ev_spilled_1");
      expect(stuckOp.result?.stdout).toBeUndefined();
      expect(stuckOp.result?.["dir/file~1"]).toBeUndefined();

      state.evidenceFailMode = "error_500";
      const errOp = await harness.client.getOperation("op_spilled");
      expect(errOp.result?.output_artifact).toBe("ev_spilled_1");
      expect(errOp.result?.stdout).toBeUndefined();
    } finally {
      await harness.close();
    }
  });

  test("4. rawResults: true omits hydrate_max_bytes and leaves output_artifact untouched with 0 evidence calls", async () => {
    const { state, telemetry } = defaultScenario();
    const harness = await factory(state, telemetry);
    try {
      const rawSpilled = await harness.client.getOperation("op_spilled", { rawResults: true });
      expect(rawSpilled.result?.output_artifact).toBe("ev_spilled_1");
      expect(rawSpilled.result?.diagnostic_artifact).toBe("ev_diag_1");
      expect(rawSpilled.result?.artifacts).toEqual([{ reference: "ev_spilled_1" }]);
      expect(rawSpilled.result?.stdout).toBeUndefined();
      expect(telemetry.evidenceCalls).toBe(0);

      if (harness.kind === "unix-socket") {
        expect(telemetry.operationRequests[0]?.hydrateMaxBytes).toBeNull();
        const rawInline = await harness.client.getOperation("op_inline", { rawResults: true });
        expect(rawInline.result?.output_artifact).toBe("ev_inline_src");
        expect(telemetry.operationRequests[1]?.hydrateMaxBytes).toBeNull();
      }

      state.submitSpilled = true;
      const rawSubmit = await harness.client.submitIntent(
        "machine.exec.v1",
        { machine: "m1", argv: ["true"] },
        { rawResults: true },
      );
      expect(rawSubmit.result?.output_artifact).toBe("ev_spilled_1");
      expect(rawSubmit.result?.diagnostic_artifact).toBe("ev_diag_1");
      expect(rawSubmit.result?.artifacts).toEqual([{ reference: "ev_spilled_1" }]);
      expect(rawSubmit.result?.stdout).toBeUndefined();
      if (harness.kind === "unix-socket") {
        expect(telemetry.intentRequests[0]?.hydrateMaxBytes).toBeNull();
      }
      expect(telemetry.evidenceCalls).toBe(0);

      // Default submitIntent (rawResults: false) also preserves and hydrates spilled output_artifact
      // after host.invoke via host.view("operation") + evidence fallback.
      const hydratedSubmit = await harness.client.submitIntent("machine.exec.v1", {
        machine: "m1",
        argv: ["true"],
      });
      expect(hydratedSubmit.result?.output_artifact).toBeUndefined();
      expect(hydratedSubmit.result?.stdout).toBe(state.spilledDoc.stdout);
      expect(hydratedSubmit.result?.diagnostic_artifact).toBe("ev_diag_1");
      expect(hydratedSubmit.result?.artifacts).toEqual([{ reference: "ev_spilled_1" }]);
      expect(telemetry.evidenceCalls).toBeGreaterThan(0);
    } finally {
      await harness.close();
    }
  });

  test("5. getOperation & waitOperation parity: top-level operation, rows[0] unwrapping, running->succeeded, SW_OPERATION_UNKNOWN", async () => {
    const { state, telemetry } = defaultScenario();
    const harness = await factory(state, telemetry);
    try {
      const seenStates: string[] = [];
      const waited = await harness.client.waitOperation("op_wait", {
        pollMs: 2,
        maxPollMs: 5,
        onProgress: (op) => seenStates.push(op.state),
      });
      expect(seenStates).toEqual(["running", "running", "succeeded"]);
      expect(waited.state).toBe("succeeded");
      expect(waited.result?.stdout).toBe("inline-stdout");
      expect(telemetry.operationRequests.length).toBe(3);
      if (harness.kind === "bundle-protocol-2") {
        expect(telemetry.operationRequests.every((r) => r.topLevelOperation === "op_wait")).toBe(
          true,
        );
      }

      await expect(harness.client.getOperation("op_missing")).rejects.toMatchObject({
        code: "SW_OPERATION_UNKNOWN",
      });
    } finally {
      await harness.close();
    }
  });

  test("6. AbortSignal cancellation mid-hydration immediately rejects with abort error", async () => {
    const { state, telemetry } = defaultScenario();
    state.evidenceDelayMs = 40;
    const harness = await factory(state, telemetry);
    try {
      const ac = new AbortController();
      const promise = harness.client.getOperation("op_spilled", { signal: ac.signal });
      setTimeout(() => ac.abort(), 10);
      await expect(promise).rejects.toMatchObject({ code: "SW_REQUEST_ABORTED" });
    } finally {
      await harness.close();
    }
  });
});

describe("BundleProtocol2Transport wire constraints", () => {
  test("rejects HTTP-only routes (GET /v1/daemon and POST /v1/operations/{id}/intents) with SW_TRANSPORT_UNSUPPORTED", async () => {
    const rpcCalls: Array<{ method: string; params: Record<string, unknown> }> = [];
    const transport = new BundleProtocol2Transport({
      rpc: async (method, params) => {
        rpcCalls.push({ method, params });
        return {};
      },
    });
    const client = new SomewhereClient({ transport });

    await expect(client.authority()).rejects.toMatchObject({ code: "SW_TRANSPORT_UNSUPPORTED" });
    await expect(
      transport.request({
        method: "POST",
        path: "/v1/operations/op_parent_1/intents",
        body: JSON.stringify({ capability: "machine.exec.v1", arguments: {} }),
      }),
    ).rejects.toMatchObject({ code: "SW_TRANSPORT_UNSUPPORTED" });
    expect(rpcCalls).toEqual([]);
  });

  test("decodes cursor+offset continuations and bare integer cursors into numeric offset without sending cursor", async () => {
    const seenParams: Array<Record<string, unknown>> = [];
    const transport = new BundleProtocol2Transport({
      rpc: async (_method, params) => {
        seenParams.push(params);
        return { cursor: "dmn_1:1:1", rows: [] };
      },
    });

    await transport.request({ method: "GET", path: "/v1/views/evidence?ref=ev_1&cursor=cur_1%2B2" });
    await transport.request({ method: "GET", path: "/v1/views/evidence?ref=ev_1&cursor=5" });
    await transport.request({ method: "GET", path: "/v1/views/evidence?ref=ev_1&cursor=dmn_1%3A1%3A2" });

    expect(seenParams.every((p) => !("cursor" in p))).toBe(true);
    expect(seenParams[0]?.offset).toBe(2);
    expect(seenParams[1]?.offset).toBe(5);
    expect(seenParams[2]?.offset).toBeUndefined();
  });

  test("POST /v1/intents falls back to unwrapInvokeResponse only when host.view(operation) returns empty rows", async () => {
    const transport = new BundleProtocol2Transport({
      rpc: async (method) => {
        if (method === "host.invoke") {
          return {
            operation: "op_fallback_1",
            state: "succeeded",
            existing: false,
            summary: "ok-summary",
            output: { stdout: "from-invoke" },
          };
        }
        return { view: "operation", cursor: "dmn_1:1:9", rows: [] };
      },
    });

    const raw = await transport.request({
      method: "POST",
      path: "/v1/intents",
      body: JSON.stringify({ capability: "machine.exec.v1", arguments: {} }),
    });
    const op = JSON.parse(raw.body) as SomewhereOperation;
    expect(op.id).toBe("op_fallback_1");
    expect(op.state).toBe("succeeded");
    expect(op.result?.summary).toBe("ok-summary");
    expect(op.result?.stdout).toBe("from-invoke");
  });
});
