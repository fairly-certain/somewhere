/**
 * Forge bundle host protocol 2 NDJSON JSON-RPC 2.0 server over stdin/stdout (or custom
 * Readable/Writable streams for in-process testing).
 *
 * Matches `daemon/bundle/src/frame.rs`, `daemon/bundle/src/wire.rs`, and
 * `daemon/bundle/src/serve.rs` byte-for-byte.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import type { Readable, Writable } from "node:stream";
import { deriveAttemptKey, type JsonValue } from "./digest.ts";
import { Net, NetError, type HttpResponse, type WireTransferSpec } from "./broker.ts";
import {
  constraintsRefuse,
  protocolError,
  Reason,
  Refusal,
  RPC_FAILED,
  RPC_METHOD_NOT_FOUND,
  toRpcError,
  type RpcError,
} from "./errors.ts";
import {
  buildManifest,
  HOST_PROTOCOL,
  narrowConstraints,
  validateConfigSchema,
  type GeneratedBundle,
} from "./manifest.ts";
import {
  buildForgeMetadata,
  defaultLookupByAttempt,
  deriveAccountScope,
} from "./ownership.ts";
import {
  MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES,
} from "./file-transfer.ts";
import {
  allocationReceiptToWire,
  captureReceiptToWire,
  doneToKernelReceipt,
  inventoryPageToWire,
  machineStateWord,
  parseIsoDurationMs,
  resourceToWire,
  transitionReceiptToWire,
  type AllocateContext,
  type Attempt,
  type Attempted,
  type Clock,
  type ComputeInstance,
  type ComputeProviderSpec,
  type Constraints,
  type DaemonIdentity,
  type EffectContext,
  type FileTransferReply,
  type Found,
  type InventoryQuery,
  type LookupContext,
  type ReapAction,
  type RunDir,
  type RunOutputWriter,
  type RunRequest,
  type TransitionRequest,
  type WireAllocationRequest,
  type WireCaptureRequest,
} from "./types.ts";

export const MAX_FRAME = 4 * 1024 * 1024;
export const PART_BYTES = 1024 * 1024;

interface RpcMessage {
  jsonrpc: "2.0";
  id?: number;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: RpcError;
}

interface StdinPart {
  seq: number;
  bytes: Uint8Array;
  eof: boolean;
}

interface StdinQueueState {
  chunks: StdinPart[];
  bytes: number;
  cancelled: boolean;
  waiters: Array<() => void>;
}

interface CallStreamState {
  nextSeq: number;
  eofSeen: boolean;
  chunks: Buffer[];
  total: number;
  limit: number;
  inMemory: boolean;
  error?: Error;
}

const MAX_STREAMED_STDIN_BYTES = 64 * 1024 * 1024;

interface ConfiguredInstance {
  id: string;
  instance: ComputeInstance;
  constraints: Constraints;
  accountScope?: string;
  accountScopePending?: Promise<string | undefined>;
  watchController?: AbortController;
}

function positiveFiniteSeconds(val: unknown): number | undefined {
  return typeof val === "number" && Number.isFinite(val) && val > 0 ? val : undefined;
}

function parseStringMetadata(raw: unknown): Record<string, string> | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const out: Record<string, string> = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (k.length > 0 && typeof v === "string") {
      out[k] = v;
      count++;
    }
  }
  return count > 0 ? out : undefined;
}

function parseReapAction(raw: unknown): ReapAction | undefined {
  return raw === "stop" || raw === "delete" ? raw : undefined;
}

class HostClock implements Clock {
  private lastNow: Date = new Date();
  private manual = false;

  observe(wire: unknown): void {
    if (!wire || typeof wire !== "object") return;
    const obj = wire as Record<string, unknown>;
    if (typeof obj.now === "string") {
      const parsed = new Date(obj.now);
      if (!Number.isNaN(parsed.getTime())) {
        this.lastNow = parsed;
      }
    }
    if (typeof obj.manual === "boolean") {
      this.manual = obj.manual;
    }
  }

  now(): Date {
    return this.manual ? new Date(this.lastNow.getTime()) : new Date();
  }

  isManual(): boolean {
    return this.manual;
  }
}

function asObject(val: unknown, what: string): Record<string, unknown> {
  if (val === null || typeof val !== "object" || Array.isArray(val)) {
    throw protocolError(`${what} must be a JSON object`);
  }
  return val as Record<string, unknown>;
}

function requireString(obj: Record<string, unknown>, key: string): string {
  const v = obj[key];
  if (typeof v !== "string") {
    throw protocolError(`the request's ${key} must be a string`);
  }
  return v;
}

function encodeTransferReply<T, W>(reply: FileTransferReply<T>, map: (value: T) => W): Record<string, unknown> {
  if (reply.kind === "not_running") {
    return { NotRunning: machineStateWord(reply.state) };
  }
  return { Ok: map(reply.value) };
}

function requireNonNegativeInt(obj: Record<string, unknown>, key: string): number {
  const value = obj[key];
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw protocolError(`the request's ${key} must be a non-negative integer`);
  }
  return value;
}

function parseAttempt(raw: unknown): Attempt {
  const obj = asObject(raw, "attempt");
  const operation = requireString(obj, "operation");
  const restart = typeof obj.restart === "number" ? obj.restart : Number(obj.restart);
  const fence = typeof obj.fence === "number" ? obj.fence : Number(obj.fence);
  if (!Number.isInteger(restart) || !Number.isInteger(fence)) {
    throw protocolError("attempt restart and fence must be integers");
  }
  return { operation, restart, fence };
}

function parseOp(raw: unknown, signal: AbortSignal): EffectContext {
  const obj = asObject(raw, "op");
  const attempt = parseAttempt(obj.attempt);
  const key = requireString(obj, "key");
  const derived = deriveAttemptKey(attempt.operation, attempt.restart);
  if (key !== derived) {
    throw protocolError(`the key ${key} is not the attempt's ${derived}`);
  }
  const daemon = asObject(obj.daemon, "daemon") as DaemonIdentity;
  const capability = requireString(obj, "capability");
  let deadline: Date | undefined;
  if (typeof obj.deadline === "string") {
    const d = new Date(obj.deadline);
    if (!Number.isNaN(d.getTime())) deadline = d;
  }
  return { attempt, key, daemon, capability, deadline, signal };
}

function parseLookup(raw: unknown, signal: AbortSignal): LookupContext {
  const obj = asObject(raw, "at");
  const attempt = parseAttempt(obj.attempt);
  const key = requireString(obj, "key");
  const derived = deriveAttemptKey(attempt.operation, attempt.restart);
  if (key !== derived) {
    throw protocolError(`the key ${key} is not the attempt's ${derived}`);
  }
  const daemon = asObject(obj.daemon, "daemon") as DaemonIdentity;
  const capability = requireString(obj, "capability");
  return { attempt, key, daemon, capability, signal };
}

function parseRunRequest(raw: unknown, stdinBytes?: Uint8Array): RunRequest {
  const obj = asObject(raw, "request");
  const machine = requireString(obj, "machine");
  if (!Array.isArray(obj.argv) || !obj.argv.every((a) => typeof a === "string")) {
    throw protocolError("run request argv must be an array of strings");
  }
  let dir: RunDir = "home";
  if (obj.dir === "home") {
    dir = "home";
  } else if (obj.dir && typeof obj.dir === "object" && typeof (obj.dir as Record<string, unknown>).under_home === "string") {
    dir = { under_home: (obj.dir as Record<string, unknown>).under_home as string };
  }
  let stdin = stdinBytes;
  if (stdin === undefined && Array.isArray(obj.stdin)) {
    stdin = new Uint8Array(obj.stdin as number[]);
  }
  const timeoutRaw = typeof obj.timeout === "string" ? obj.timeout : "PT30S";
  return {
    machine,
    argv: obj.argv as string[],
    dir,
    stdin,
    env: obj.env && typeof obj.env === "object" ? (obj.env as Record<string, string>) : undefined,
    credentials: Boolean(obj.credentials),
    terminal: obj.terminal as RunRequest["terminal"],
    io: obj.io === "stream" ? "stream" : "batch",
    timeoutMs: parseIsoDurationMs(obj.timeout),
    timeoutRaw,
  };
}

function foundToWireDisposition(instanceId: string, attemptedVerb: string, found: Found): JsonValue {
  switch (found.kind) {
    case "completed": {
      const receipt = doneToKernelReceipt(found.done, instanceId);
      return {
        kind: "completed",
        receipt: receipt as unknown as JsonValue,
        observation: {
          lookup: attemptedVerb,
          found: "completed",
          native: receipt.native,
        },
      };
    }
    case "pending":
      return {
        kind: "pending",
        observation: { lookup: attemptedVerb, found: "pending" },
        retry_ms: Math.max(0, Math.round(found.retryMs)),
      };
    case "absent":
      if (attemptedVerb === "run") {
        // Matches sdk/rust/src/adapt.rs:495-498: a run never returns absent.
        return {
          kind: "unknown",
          observation: {
            lookup: attemptedVerb,
            found: "absent",
            proof: found.proof,
          },
        };
      }
      return {
        kind: "absent",
        observation: {
          lookup: attemptedVerb,
          found: "absent",
          proof: found.proof,
        },
        proof: found.proof,
        basis: found.basis,
      };
    case "unknown":
      return {
        kind: "unknown",
        observation: {
          lookup: attemptedVerb,
          found: "unknown",
          why: found.why,
        },
      };
  }
}

export class Protocol2Server<TConfig, TInstance extends ComputeInstance> {
  private readonly spec: ComputeProviderSpec<TConfig, TInstance>;
  private readonly generated: GeneratedBundle;
  private readonly input: Readable;
  private readonly output: Writable;
  private readonly clock = new HostClock();
  private readonly instances = new Map<string, ConfiguredInstance>();
  private readonly calls = new Map<number, AbortController>();
  private readonly stdinStreams = new Map<string, StdinQueueState>();
  private readonly callStreams = new Map<number, CallStreamState>();
  private readonly pendingOutbound = new Map<
    number,
    { resolve: (val: unknown) => void; reject: (err: Error) => void }
  >();
  private nextOutboundId = 1;
  private brokerSocket?: string;
  private closed = false;
  private writeChain: Promise<void> = Promise.resolve();
  private readonly activeCallId = new AsyncLocalStorage<number>();

  constructor(
    spec: ComputeProviderSpec<TConfig, TInstance>,
    input: Readable,
    output: Writable,
  ) {
    this.spec = spec;
    this.generated = buildManifest(spec);
    this.input = input;
    this.output = output;
  }

  /** Starts serving frames until the input closes or a protocol violation occurs. */
  async run(): Promise<void> {
    let buffer: Buffer = Buffer.alloc(0);

    return await new Promise<void>((resolve, reject) => {
      const cleanup = (err?: Error) => {
        if (this.closed) return;
        this.closed = true;
        for (const ctrl of this.calls.values()) {
          ctrl.abort();
        }
        this.calls.clear();
        for (const q of this.stdinStreams.values()) {
          q.cancelled = true;
          q.chunks = [];
          q.bytes = 0;
          const waiters = q.waiters.splice(0, q.waiters.length);
          for (const wake of waiters) wake();
        }
        this.callStreams.clear();
        for (const configured of this.instances.values()) {
          configured.watchController?.abort();
        }
        for (const pending of this.pendingOutbound.values()) {
          pending.reject(new NetError("io", "forged", "the protocol connection closed"));
        }
        this.pendingOutbound.clear();
        if (err) reject(err);
        else resolve();
      };

      this.input.on("data", (chunk: Buffer | string) => {
        if (this.closed) return;
        const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
        buffer = buffer.length === 0 ? buf : Buffer.concat([buffer, buf]);

        while (true) {
          const lf = buffer.indexOf(0x0a);
          if (lf === -1) {
            if (buffer.byteLength > MAX_FRAME) {
              cleanup(new Error(`frame exceeds ${MAX_FRAME} bytes`));
            }
            break;
          }
          if (lf + 1 > MAX_FRAME) {
            cleanup(new Error(`frame exceeds ${MAX_FRAME} bytes`));
            return;
          }
          const line = buffer.subarray(0, lf).toString("utf8");
          buffer = buffer.subarray(lf + 1);
          if (line.length === 0) {
            cleanup(new Error("empty frame"));
            return;
          }
          this.handleFrame(line);
        }
      });

      this.input.on("end", () => {
        if (buffer.byteLength > 0) {
          cleanup(new Error("truncated frame at EOF"));
        } else {
          void this.writeChain.catch(() => {}).finally(() => cleanup());
        }
      });

      this.input.on("error", (err) => {
        cleanup(err);
      });
    });
  }

  private sendFrame(frame: Record<string, unknown>): Promise<void> {
    if (this.closed) return Promise.resolve();
    const encoded = JSON.stringify({ jsonrpc: "2.0", ...frame }) + "\n";
    if (Buffer.byteLength(encoded, "utf8") > MAX_FRAME) {
      return Promise.reject(new Error(`outgoing frame exceeds ${MAX_FRAME} bytes`));
    }
    this.writeChain = this.writeChain
      .catch(() => {})
      .then(
        () =>
          new Promise<void>((resolve, reject) => {
            if (this.closed) {
              resolve();
              return;
            }
            this.output.write(encoded, "utf8", (err) => {
              if (err) reject(err);
              else resolve();
            });
          }),
      );
    return this.writeChain;
  }

  private answer(id: number, result?: unknown, error?: RpcError): Promise<void> {
    if (error !== undefined) {
      return this.sendFrame({ id, error });
    }
    return this.sendFrame({ id, result });
  }

  private notify(method: string, params: Record<string, unknown>): Promise<void> {
    return this.sendFrame({ method, params });
  }

  private async callHost(method: string, params: Record<string, unknown>): Promise<unknown> {
    return await this.callHostWithId(this.nextOutboundId++, method, params);
  }

  private async callHostWithId(
    id: number,
    method: string,
    params: Record<string, unknown>,
  ): Promise<unknown> {
    return await new Promise<unknown>((resolve, reject) => {
      this.pendingOutbound.set(id, { resolve, reject });
      void this.sendFrame({ id, method, params }).catch((err) => {
        this.pendingOutbound.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      });
    });
  }

  private handleFrame(line: string): void {
    let msg: RpcMessage;
    try {
      msg = JSON.parse(line) as RpcMessage;
    } catch {
      return;
    }
    if (msg.jsonrpc !== "2.0") return;

    // Response to an outbound request (e.g. deps.http / deps.http.part).
    if (msg.method === undefined && typeof msg.id === "number") {
      const pending = this.pendingOutbound.get(msg.id);
      if (!pending) return;
      this.pendingOutbound.delete(msg.id);
      if (msg.error) {
        pending.reject(new NetError("io", "forged", msg.error.message));
      } else {
        pending.resolve(msg.result);
      }
      return;
    }

    if (typeof msg.method !== "string") return;
    const params = (msg.params && typeof msg.params === "object" ? msg.params : {}) as Record<
      string,
      unknown
    >;

    // Notification (no id).
    if (typeof msg.id !== "number") {
      this.handleNotice(msg.method, params);
      return;
    }

    // Request with id.
    this.clock.observe(params.clock);
    const id = msg.id;

    if (msg.method === "hello") {
      try {
        const res = this.handleHello(params);
        void this.answer(id, res);
      } catch (err) {
        const rpcErr =
          err && typeof err === "object" && "code" in err && "message" in err
            ? (err as RpcError)
            : toRpcError(err);
        void this.answer(id, undefined, rpcErr);
      }
      return;
    }

    if (msg.method === "probe") {
      void this.answer(id, { ready: true });
      return;
    }

    if (msg.method === "instance.configure") {
      void this.handleConfigure(params)
        .then((res) => this.answer(id, res))
        .catch((err) => this.answer(id, undefined, toRpcError(err)));
      return;
    }

    const method = msg.method;
    const controller = new AbortController();
    this.calls.set(id, controller);
    void this.activeCallId
      .run(id, () => this.handleCall(id, method, params, controller.signal))
      .then((res) => {
        this.calls.delete(id);
        return this.answer(id, res);
      })
      .catch((err) => {
        this.calls.delete(id);
        if (err && typeof err === "object" && "code" in err && (err as RpcError).code === RPC_METHOD_NOT_FOUND) {
          return this.answer(id, undefined, err as RpcError);
        }
        return this.answer(id, undefined, toRpcError(err));
      });
  }

  private getOrCreateStdinQueue(stream: string): StdinQueueState {
    let q = this.stdinStreams.get(stream);
    if (!q) {
      q = { chunks: [], bytes: 0, cancelled: false, waiters: [] };
      this.stdinStreams.set(stream, q);
    }
    return q;
  }

  private wakeStdinQueue(q: StdinQueueState): void {
    const waiters = q.waiters.splice(0, q.waiters.length);
    for (const wake of waiters) wake();
  }

  private handleNotice(method: string, params: Record<string, unknown>): void {
    if (method === "cancel") {
      const callId = typeof params.call === "number" ? params.call : undefined;
      if (callId !== undefined) {
        const ctrl = this.calls.get(callId);
        if (ctrl) {
          this.calls.delete(callId);
          ctrl.abort();
        }
      }
      const stream = typeof params.stream === "string" ? params.stream : undefined;
      if (stream !== undefined) {
        const q = this.getOrCreateStdinQueue(stream);
        q.cancelled = true;
        q.chunks = [];
        q.bytes = 0;
        this.wakeStdinQueue(q);
      }
      return;
    }
    if (method === "stream.chunk") {
      const seq = typeof params.seq === "number" ? params.seq : undefined;
      if (seq === undefined) return;
      const bytesB64 = typeof params.bytes === "string" ? params.bytes : "";
      const eof = params.eof === true;
      const stream = typeof params.stream === "string" ? params.stream : undefined;
      if (stream !== undefined) {
        const q = this.getOrCreateStdinQueue(stream);
        if (q.cancelled) return;
        const buf = bytesB64.length > 0 ? Buffer.from(bytesB64, "base64") : Buffer.alloc(0);
        q.bytes += buf.byteLength;
        q.chunks.push({ seq, bytes: new Uint8Array(buf), eof });
        this.wakeStdinQueue(q);
        return;
      }
      const callId = typeof params.call === "number" ? params.call : undefined;
      if (callId !== undefined) {
        const state = this.callStreams.get(callId);
        if (!state || state.error) return;
        if (state.eofSeen) {
          state.error = new NetError("io", "forged", `deps.http stream chunk ${seq} arrived after EOF`);
          return;
        }
        if (seq !== state.nextSeq) {
          state.error = new NetError(
            "io",
            "forged",
            `deps.http stream chunk ${seq} came where ${state.nextSeq} was due`,
          );
          return;
        }
        state.nextSeq++;
        if (bytesB64.length > 0) {
          const buf = Buffer.from(bytesB64, "base64");
          state.total += buf.byteLength;
          if (state.inMemory && state.total > state.limit) {
            state.error = new NetError(
              "io",
              "forged",
              `the answer's body exceeded the ${state.limit}-byte limit`,
              undefined,
              true,
              "body_limit",
              state.limit,
            );
            return;
          }
          state.chunks.push(buf);
        }
        if (eof) {
          state.eofSeen = true;
        }
      }
      return;
    }
    if (method === "run.stdin") {
      const stream = typeof params.stream === "string" ? params.stream : undefined;
      const seq = typeof params.seq === "number" ? params.seq : undefined;
      const bytesB64 = typeof params.bytes === "string" ? params.bytes : undefined;
      if (stream !== undefined && seq !== undefined && bytesB64 !== undefined) {
        const q = this.getOrCreateStdinQueue(stream);
        if (q.cancelled) return;
        const buf = Buffer.from(bytesB64, "base64");
        q.bytes += buf.byteLength;
        q.chunks.push({ seq, bytes: new Uint8Array(buf), eof: false });
        this.wakeStdinQueue(q);
      }
    }
  }

  private handleHello(params: Record<string, unknown>): Record<string, unknown> {
    const protocol = (params.protocol && typeof params.protocol === "object"
      ? params.protocol
      : {}) as Record<string, unknown>;
    const min = typeof protocol.min === "number" ? protocol.min : 0;
    const max = typeof protocol.max === "number" ? protocol.max : 0;
    if (typeof params.broker === "string" && params.broker.length > 0) {
      this.brokerSocket = params.broker;
    }
    if (HOST_PROTOCOL < min || HOST_PROTOCOL > max) {
      throw {
        code: RPC_FAILED,
        message: `this provider speaks host protocol ${HOST_PROTOCOL} only`,
      } satisfies RpcError;
    }
    return {
      protocol: HOST_PROTOCOL,
      bundle: this.generated.digest,
      capabilities: [],
      provider: {
        kind: this.spec.kind,
        verbs: this.generated.verbs,
      },
    };
  }

  private async handleConfigure(params: Record<string, unknown>): Promise<Record<string, unknown>> {
    const id = requireString(params, "instance");
    const configuration = params.configuration === undefined ? null : params.configuration;
    const schemaProblem = validateConfigSchema(this.spec.configSchema, configuration);
    if (schemaProblem) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        `the ${id} instance's configuration: ${schemaProblem}`,
      );
    }
    let narrowed: Constraints;
    try {
      narrowed = narrowConstraints(
        this.spec.describe.constraints,
        this.spec.describe.narrowing,
        configuration,
      );
    } catch (err) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        `the ${id} instance's configuration: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    const net = new Net(
      this.spec.describe.destinations ?? [],
      configuration,
      () => this.brokerSocket,
      (req) => this.sendUnixHttp(id, req),
    );
    const instance = await this.spec.configure(configuration as TConfig, {
      instance: id,
      clock: this.clock,
      net,
    });
    const prev = this.instances.get(id);
    if (prev?.watchController) {
      prev.watchController.abort();
    }
    const configured: ConfiguredInstance = { id, instance, constraints: narrowed };
    if (instance.watch) {
      const watchController = new AbortController();
      configured.watchController = watchController;
      const watchFn = instance.watch.bind(instance);
      void Promise.resolve()
        .then(() =>
          watchFn(
            { instance: id, clock: this.clock, signal: watchController.signal },
            (event) => {
              if (this.closed || watchController.signal.aborted) return;
              const payload: Record<string, unknown> = {
                instance: id,
                kind: event.kind,
              };
              if (event.resource !== undefined) {
                payload.resource = resourceToWire(event.resource);
              }
              if (event.resourceId !== undefined) payload.resource_id = event.resourceId;
              if (event.name !== undefined) payload.name = event.name;
              if (event.observedAt !== undefined) payload.observed_at = event.observedAt;
              void this.notify("inventory.watch", payload);
            },
          ),
        )
        .catch(() => {
          // Watch streams may reject when aborted on shutdown or reconfigure.
        });
    }
    this.instances.set(id, configured);
    return {
      ...(instance.fileTransfer ? { file_transfer: instance.fileTransfer.capabilities() } : {}),
      ...(instance.supportsForceStop === true ? { force_stop: true } : {}),
    };
  }

  private async resolveAccountScope(
    configured: ConfiguredInstance,
    signal: AbortSignal,
  ): Promise<string | undefined> {
    if (configured.accountScope !== undefined) {
      return configured.accountScope;
    }
    const resolver = configured.instance.accountIdentity;
    if (!resolver) {
      return undefined;
    }
    if (configured.accountScopePending) {
      return await configured.accountScopePending;
    }
    const pending = Promise.resolve()
      .then(() =>
        resolver.call(configured.instance, {
          instance: configured.id,
          clock: this.clock,
          signal,
        }),
      )
      .then((identity) => {
        if (!identity || !identity.kind.trim() || !identity.accountId.trim()) {
          return undefined;
        }
        const scope = deriveAccountScope(identity.kind, identity.accountId);
        configured.accountScope = scope;
        return scope;
      });
    configured.accountScopePending = pending;
    try {
      return await pending;
    } finally {
      if (configured.accountScopePending === pending) {
        configured.accountScopePending = undefined;
      }
    }
  }

  private async sendUnixHttp(
    instanceId: string,
    req: {
      socket: string;
      method: string;
      path: string;
      headers: Array<[string, string]>;
      body?: Uint8Array;
      timeoutMs: number;
      limit: number;
      transfer: WireTransferSpec;
    },
  ): Promise<HttpResponse> {
    const wireReq: Record<string, unknown> = {
      socket: req.socket,
      method: req.method,
      path: req.path,
      headers: req.headers,
      timeout_ms: Math.round(req.timeoutMs),
      limit: req.limit,
      transfer: req.transfer,
    };
    if (req.body !== undefined) {
      wireReq.body = Buffer.from(req.body).toString("base64");
    }
    const callId = this.activeCallId.getStore();
    const inMemory = req.transfer === "in_memory";
    const reqId = this.nextOutboundId++;
    const streamState: CallStreamState = {
      nextSeq: 0,
      eofSeen: false,
      chunks: [],
      total: 0,
      limit: req.limit,
      inMemory,
    };
    this.callStreams.set(reqId, streamState);
    let raw: Record<string, unknown>;
    try {
      raw = (await this.callHostWithId(reqId, "deps.http", {
        instance: instanceId,
        ...(callId !== undefined ? { call: callId } : {}),
        request: wireReq,
      })) as Record<string, unknown>;
    } finally {
      this.callStreams.delete(reqId);
    }

    if ("unanswered" in raw && raw.unanswered && typeof raw.unanswered === "object") {
      const u = raw.unanswered as Record<string, unknown>;
      const kind = u.kind === "timeout" || u.kind === "spawn" ? u.kind : "io";
      const program = typeof u.program === "string" ? u.program : "deps.http";
      const message =
        typeof u.message === "string"
          ? u.message
          : kind === "timeout"
            ? `${program} timed out`
            : "unanswered";
      throw new NetError(kind, program, message, typeof u.timeout_ms === "number" ? u.timeout_ms : undefined);
    }

    const ans = asObject(raw.answered, "deps.http answer");
    const status = typeof ans.status === "number" ? ans.status : 0;
    const headers = Array.isArray(ans.headers) ? (ans.headers as Array<[string, string]>) : [];
    if (streamState.error) {
      throw streamState.error;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const hasInlineBody = typeof ans.body === "string" && ans.body.length > 0;
    const hasRestParts = typeof ans.rest === "string" && ans.rest.length > 0;
    if (hasInlineBody || hasRestParts) {
      if (hasInlineBody) {
        const first = Buffer.from(ans.body as string, "base64");
        total += first.byteLength;
        if (inMemory && total > req.limit) {
          throw new NetError(
            "io",
            "forged",
            `the answer's body exceeded the ${req.limit}-byte limit`,
            undefined,
            true,
            "body_limit",
            req.limit,
          );
        }
        chunks.push(first);
      }
      if (hasRestParts) {
        const rest = ans.rest as string;
        let partIndex = 1;
        while (true) {
          const part = asObject(
            await this.callHost("deps.http.part", { rest, part: partIndex }),
            "deps.http.part",
          );
          partIndex++;
          if (typeof part.body === "string" && part.body.length > 0) {
            const buf = Buffer.from(part.body, "base64");
            total += buf.byteLength;
            if (inMemory && total > req.limit) {
              throw new NetError(
                "io",
                "forged",
                `the answer's body exceeded the ${req.limit}-byte limit`,
                undefined,
                true,
                "body_limit",
                req.limit,
              );
            }
            chunks.push(buf);
          }
          if (part.last === true) break;
        }
      }
    } else {
      chunks.push(...streamState.chunks);
    }
    const body = new Uint8Array(Buffer.concat(chunks));
    return {
      status,
      headers,
      body,
      header(name: string): string | undefined {
        const lower = name.toLowerCase();
        for (const [k, v] of headers) {
          if (k.toLowerCase() === lower) return v;
        }
        return undefined;
      },
      text: () => Buffer.from(body).toString("utf8"),
      json: <T = unknown>() => JSON.parse(Buffer.from(body).toString("utf8")) as T,
    };
  }

  private getInstance(params: Record<string, unknown>): ConfiguredInstance {
    const id = requireString(params, "instance");
    const found = this.instances.get(id);
    if (!found) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        `the ${id} instance is not configured in this process`,
      );
    }
    return found;
  }

  private async collectStdin(stream: string, signal: AbortSignal): Promise<Uint8Array> {
    const q = this.getOrCreateStdinQueue(stream);
    const chunks: Buffer[] = [];
    let expectedSeq = 0;
    let totalBytes = 0;
    let eofSeen = false;
    try {
      while (true) {
        if (q.cancelled || signal.aborted) {
          throw protocolError(`the input stream ${stream} was cancelled`);
        }
        if (q.bytes > MAX_STREAMED_STDIN_BYTES) {
          throw protocolError(
            `the input stream ${stream} exceeded the ${MAX_STREAMED_STDIN_BYTES >> 20} MiB limit`,
          );
        }
        const part = q.chunks.shift();
        if (part !== undefined) {
          if (eofSeen) {
            throw protocolError(`the input stream ${stream}: chunk ${part.seq} arrived after EOF`);
          }
          if (part.seq !== expectedSeq) {
            throw protocolError(
              `the input stream ${stream}: chunk ${part.seq} came where ${expectedSeq} was due`,
            );
          }
          expectedSeq++;
          if (part.bytes.byteLength > 0) {
            totalBytes += part.bytes.byteLength;
            if (totalBytes > MAX_STREAMED_STDIN_BYTES) {
              throw protocolError(
                `the input stream ${stream} exceeded the ${MAX_STREAMED_STDIN_BYTES >> 20} MiB limit`,
              );
            }
            chunks.push(Buffer.from(part.bytes));
          }
          if (part.eof) {
            eofSeen = true;
            if (q.chunks.length > 0) {
              const extra = q.chunks.shift()!;
              throw protocolError(`the input stream ${stream}: chunk ${extra.seq} arrived after EOF`);
            }
            return new Uint8Array(Buffer.concat(chunks));
          }
          continue;
        }
        await new Promise<void>((resolve) => {
          const onAbort = () => {
            const idx = q.waiters.indexOf(wake);
            if (idx !== -1) q.waiters.splice(idx, 1);
            resolve();
          };
          const wake = () => {
            signal.removeEventListener("abort", onAbort);
            resolve();
          };
          q.waiters.push(wake);
          signal.addEventListener("abort", onAbort, { once: true });
        });
      }
    } finally {
      this.stdinStreams.delete(stream);
    }
  }

  private assembleStdin(raw: unknown): Uint8Array {
    const obj = asObject(raw, "stdin");
    if (typeof obj.inline === "string") {
      return new Uint8Array(Buffer.from(obj.inline, "base64"));
    }
    if (obj.streamed && typeof obj.streamed === "object") {
      const s = obj.streamed as Record<string, unknown>;
      const stream = requireString(s, "stream");
      const size = typeof s.bytes === "number" ? s.bytes : -1;
      const sha256 = requireString(s, "sha256");
      const parts = this.stdinStreams.get(stream)?.chunks ?? [];
      this.stdinStreams.delete(stream);
      parts.sort((a, b) => a.seq - b.seq);
      const chunks: Buffer[] = [];
      for (let i = 0; i < parts.length; i++) {
        if (parts[i]!.seq !== i) {
          throw protocolError(`the input ${stream} is missing its part ${i}; nothing ran`);
        }
        chunks.push(Buffer.from(parts[i]!.bytes));
      }
      const whole = Buffer.concat(chunks);
      const digest = createHash("sha256").update(whole).digest("hex");
      if (whole.byteLength !== size || digest !== sha256) {
        throw protocolError(
          `the input ${stream} came as ${whole.byteLength} bytes with the SHA-256 ${digest}, not ${size} with ${sha256}; nothing ran`,
        );
      }
      return new Uint8Array(whole);
    }
    throw protocolError("invalid stdin wire shape");
  }

  private async handleCall(
    id: number,
    method: string,
    params: Record<string, unknown>,
    signal: AbortSignal,
  ): Promise<unknown> {
    const configured = this.getInstance(params);
    const { instance, constraints } = configured;
    const verbs = new Set(this.generated.verbs);

    const missing = (what: string): Refusal =>
      new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `the ${configured.id} instance serves no ${what}`,
      );

    switch (method) {
      case "inventory.observe": {
        const rawQuery = (params.query && typeof params.query === "object"
          ? params.query
          : { names: [] }) as Record<string, unknown>;
        const query: InventoryQuery = {
          names: Array.isArray(rawQuery.names) ? (rawQuery.names as string[]) : [],
        };
        if (typeof rawQuery.if_none_match === "string" && rawQuery.if_none_match.length > 0) {
          query.if_none_match = rawQuery.if_none_match;
        }
        const page = await instance.list(
          { instance: configured.id, clock: this.clock, signal },
          query,
        );
        return inventoryPageToWire(page);
      }

      case "allocator.apply": {
        if (!verbs.has("allocate")) throw missing("allocator");
        const op = parseOp(params.op, signal);
        const req = asObject(params.request, "request") as unknown as WireAllocationRequest;
        if ("create" in req) {
          const broken = constraintsRefuse(constraints, req.create.spec ?? {});
          if (broken) {
            throw new Refusal(
              Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
              `${configured.id} cannot make requested spec`,
            )
              .withAction("create")
              .withConstraint(broken);
          }
          if (!instance.allocate) throw missing("allocator");
          const requestMetadata = parseStringMetadata(req.create.metadata);
          const reqTtl = positiveFiniteSeconds(req.create.ttl_seconds);
          const reapAction = parseReapAction(req.create.reap_action);
          const leaseUntil =
            typeof req.create.lease_until === "string" && req.create.lease_until.trim().length > 0
              ? req.create.lease_until.trim()
              : undefined;
          const accountScope = await this.resolveAccountScope(configured, signal);
          const metadata = buildForgeMetadata({
            attemptKey: op.key,
            instanceId: configured.id,
            daemon: op.daemon,
            accountScope,
            leaseUntil,
            reapAction,
            requestMetadata,
          });
          const ttlSeconds =
            reqTtl ??
            positiveFiniteSeconds(instance.defaultTtlSeconds) ??
            positiveFiniteSeconds(this.spec.defaultTtlSeconds);
          const allocateCtx: AllocateContext = {
            ...op,
            metadata,
            ...(ttlSeconds !== undefined ? { ttlSeconds } : {}),
          };
          const receipt = await instance.allocate(allocateCtx, {
            name: req.create.name,
            spec: req.create.spec ?? {},
            purpose: req.create.purpose,
            ...(requestMetadata !== undefined ? { metadata: requestMetadata } : {}),
            ...(reqTtl !== undefined ? { ttl_seconds: reqTtl } : {}),
            ...(reapAction !== undefined ? { reap_action: reapAction } : {}),
            ...(leaseUntil !== undefined ? { lease_until: leaseUntil } : {}),
          });
          return allocationReceiptToWire(receipt);
        }
        if ("delete" in req) {
          if (!instance.delete) throw missing("allocator");
          const receipt = await instance.delete(op, {
            id: req.delete.id,
            generation: req.delete.generation,
          });
          return allocationReceiptToWire(receipt);
        }
        throw protocolError("unknown allocation request variant");
      }

      case "lifecycle.transition": {
        if (!verbs.has("start")) throw missing("lifecycle");
        const op = parseOp(params.op, signal);
        const req = asObject(params.request, "request") as unknown as TransitionRequest;
        if (req.action === "start") {
          if (!instance.start) throw missing("lifecycle");
          const receipt = await instance.start(op, {
            resource: req.resource,
            generation: req.generation,
          });
          return transitionReceiptToWire(receipt);
        }
        if (req.action === "stop") {
          if (!instance.stop) throw missing("lifecycle");
          const receipt = await instance.stop(op, {
            resource: req.resource,
            generation: req.generation,
            ...(req.force === true ? { force: true } : {}),
          });
          return transitionReceiptToWire(receipt);
        }
        throw protocolError(`unknown lifecycle action ${String(req.action)}`);
      }

      case "lifecycle.adopt": {
        if (!verbs.has("start")) throw missing("lifecycle");
        const op = parseOp(params.op, signal);
        const resource = requireString(params, "resource");
        if (instance.adopt) {
          await instance.adopt(op, resource);
        }
        return {};
      }

      case "executor.run": {
        if (!verbs.has("run") || !instance.run) throw missing("executor");
        const op = parseOp(params.op, signal);
        let stdinBytes: Uint8Array | undefined;
        if (typeof params.stdin_stream === "string" && params.stdin_stream.length > 0) {
          const collected = await this.collectStdin(params.stdin_stream, signal);
          stdinBytes = collected.byteLength > 0 ? collected : undefined;
        } else if (params.stdin !== undefined && params.stdin !== null) {
          stdinBytes = this.assembleStdin(params.stdin);
        }
        const request = parseRunRequest(params.request, stdinBytes);

        let seq = 0;
        let truncated = false;
        let wroteOutput = false;
        const sendChunks = async (out: "stdout" | "stderr", data: Uint8Array | string) => {
          const bytes = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
          if (bytes.byteLength === 0) return;
          wroteOutput = true;
          for (let offset = 0; offset < bytes.byteLength; offset += PART_BYTES) {
            const slice = bytes.subarray(offset, Math.min(offset + PART_BYTES, bytes.byteLength));
            const part = {
              call: id,
              seq: seq++,
              out,
              bytes: slice.toString("base64"),
            };
            await this.notify("stream.chunk", part);
          }
        };
        const writer: RunOutputWriter = {
          stdout: (chunk) => sendChunks("stdout", chunk),
          stderr: (chunk) => sendChunks("stderr", chunk),
          truncated: () => {
            truncated = true;
          },
        };

        const ran = await instance.run(op, request, writer);
        if (ran.kind === "not_running") {
          if (wroteOutput) {
            throw new Refusal(
              Reason.SW_PROVIDER_FAILED,
              `the kind wrote output and then answered that the machine is ${machineStateWord(ran.state)}`,
            );
          }
          return { not_running: { state: machineStateWord(ran.state) } };
        }
        return { ran: { exit: ran.status, truncated } };
      }

      case "captures.apply": {
        if (!verbs.has("capture")) throw missing("captures");
        const op = parseOp(params.op, signal);
        const req = asObject(params.request, "request") as unknown as WireCaptureRequest;
        if ("capture" in req) {
          if (!instance.capture) throw missing("captures");
          const receipt = await instance.capture(op, {
            resource: req.capture.resource,
            generation: req.capture.generation,
          });
          return captureReceiptToWire(receipt);
        }
        if ("restore" in req) {
          if (!instance.restore) throw missing("captures");
          let restoreCtx: EffectContext = op;
          let into = req.restore.into;
          if ("new" in req.restore.into) {
            const target = req.restore.into.new;
            const broken = constraintsRefuse(constraints, target.spec ?? {});
            if (broken) {
              throw new Refusal(
                Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
                `${configured.id} cannot restore into requested spec`,
              )
                .withAction("restore")
                .withConstraint(broken);
            }
            const requestMetadata = parseStringMetadata(target.metadata);
            const reapAction = parseReapAction(target.reap_action);
            const leaseUntil =
              typeof target.lease_until === "string" && target.lease_until.trim().length > 0
                ? target.lease_until.trim()
                : undefined;
            const accountScope = await this.resolveAccountScope(configured, signal);
            const metadata = buildForgeMetadata({
              attemptKey: op.key,
              instanceId: configured.id,
              daemon: op.daemon,
              accountScope,
              leaseUntil,
              reapAction,
              requestMetadata,
            });
            const leaseTtl = leaseUntil
              ? (() => {
                  const parsed = Date.parse(leaseUntil);
                  if (!Number.isFinite(parsed)) return undefined;
                  return Math.max(1, Math.ceil((parsed - this.clock.now().getTime()) / 1000));
                })()
              : undefined;
            const ttlSeconds =
              leaseTtl ??
              positiveFiniteSeconds(instance.defaultTtlSeconds) ??
              positiveFiniteSeconds(this.spec.defaultTtlSeconds);
            restoreCtx = {
              ...op,
              metadata,
              ...(ttlSeconds !== undefined ? { ttlSeconds } : {}),
            };
            into = {
              new: {
                name: target.name,
                spec: target.spec ?? {},
                ...(requestMetadata !== undefined ? { metadata: requestMetadata } : {}),
                ...(reapAction !== undefined ? { reap_action: reapAction } : {}),
                ...(leaseUntil !== undefined ? { lease_until: leaseUntil } : {}),
              },
            };
          }
          const receipt = await instance.restore(restoreCtx, {
            capture: req.restore.capture,
            into,
          });
          return captureReceiptToWire(receipt);
        }
        if ("retire" in req) {
          if (!instance.retire) throw missing("captures");
          const receipt = await instance.retire(op, {
            capture: req.retire.capture,
            resource: req.retire.resource,
          });
          return captureReceiptToWire(receipt);
        }
        throw protocolError("unknown capture request variant");
      }

      case "captures.export": {
        if (!verbs.has("capture")) throw missing("captures");
        if (!instance.exportCapture) {
          throw new Refusal(
            Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
            "the kind moves no capture's bytes out of its instance or back in",
          ).withAction("export");
        }
        const op = parseOp(params.op, signal);
        const capture = (params.capture ?? null) as JsonValue;
        const into = requireString(params, "into");
        return await instance.exportCapture(op, capture, into);
      }

      case "captures.import": {
        if (!verbs.has("capture")) throw missing("captures");
        if (!instance.importCapture) {
          throw new Refusal(
            Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
            "the kind moves no capture's bytes out of its instance or back in",
          ).withAction("import");
        }
        const op = parseOp(params.op, signal);
        const from = requireString(params, "from");
        return await instance.importCapture(op, from);
      }

      case "lookup": {
        const at = parseLookup(params.at, signal);
        const verb = requireString(params, "verb");
        const req = asObject(params.request, "request");
        let attempted: Attempted;
        switch (verb) {
          case "allocate": {
            if (!verbs.has("allocate")) throw missing("allocator");
            const create = asObject(req.create, "create");
            const requestMetadata = parseStringMetadata(create.metadata);
            const reqTtl = positiveFiniteSeconds(create.ttl_seconds);
            const reapAction = parseReapAction(create.reap_action);
            const leaseUntil =
              typeof create.lease_until === "string" && create.lease_until.trim().length > 0
                ? create.lease_until.trim()
                : undefined;
            attempted = {
              verb: "allocate",
              request: {
                name: typeof create.name === "string" ? create.name : undefined,
                spec: (create.spec ?? {}) as Record<string, unknown>,
                purpose: typeof create.purpose === "string" ? create.purpose : undefined,
                ...(requestMetadata !== undefined ? { metadata: requestMetadata } : {}),
                ...(reqTtl !== undefined ? { ttl_seconds: reqTtl } : {}),
                ...(reapAction !== undefined ? { reap_action: reapAction } : {}),
                ...(leaseUntil !== undefined ? { lease_until: leaseUntil } : {}),
              },
            };
            break;
          }
          case "delete": {
            if (!verbs.has("allocate")) throw missing("allocator");
            const del = asObject(req.delete, "delete");
            attempted = {
              verb: "delete",
              request: {
                id: requireString(del, "id"),
                generation: Number(del.generation),
              },
            };
            break;
          }
          case "start": {
            if (!verbs.has("start")) throw missing("lifecycle");
            attempted = {
              verb: "start",
              request: {
                resource: requireString(req, "resource"),
                generation: typeof req.generation === "number" ? req.generation : undefined,
              },
            };
            break;
          }
          case "stop": {
            if (!verbs.has("start")) throw missing("lifecycle");
            attempted = {
              verb: "stop",
              request: {
                resource: requireString(req, "resource"),
                generation: typeof req.generation === "number" ? req.generation : undefined,
                ...(req.force === true ? { force: true } : {}),
              },
            };
            break;
          }
          case "run": {
            if (!verbs.has("run")) throw missing("executor");
            attempted = {
              verb: "run",
              request: parseRunRequest(req),
            };
            break;
          }
          case "capture": {
            if (!verbs.has("capture")) throw missing("captures");
            const cap = asObject(req.capture, "capture");
            attempted = {
              verb: "capture",
              request: {
                resource: requireString(cap, "resource"),
                generation: typeof cap.generation === "number" ? cap.generation : undefined,
              },
            };
            break;
          }
          case "restore": {
            if (!verbs.has("capture")) throw missing("captures");
            const rest = asObject(req.restore, "restore");
            const rawInto = asObject(rest.into, "into");
            let into:
              | {
                  new: {
                    name: string;
                    spec: Record<string, unknown>;
                    metadata?: Record<string, string>;
                    reap_action?: ReapAction;
                    lease_until?: string;
                  };
                }
              | { in_place: { resource: string; generation: number } };
            if ("new" in rawInto) {
              const target = asObject(rawInto.new, "new");
              const requestMetadata = parseStringMetadata(target.metadata);
              const reapAction = parseReapAction(target.reap_action);
              const leaseUntil =
                typeof target.lease_until === "string" && target.lease_until.trim().length > 0
                  ? target.lease_until.trim()
                  : undefined;
              into = {
                new: {
                  name: requireString(target, "name"),
                  spec: (target.spec ?? {}) as Record<string, unknown>,
                  ...(requestMetadata !== undefined ? { metadata: requestMetadata } : {}),
                  ...(reapAction !== undefined ? { reap_action: reapAction } : {}),
                  ...(leaseUntil !== undefined ? { lease_until: leaseUntil } : {}),
                },
              };
            } else {
              into = rawInto as unknown as { in_place: { resource: string; generation: number } };
            }
            attempted = {
              verb: "restore",
              request: {
                capture: requireString(rest, "capture"),
                into,
              },
            };
            break;
          }
          case "retire": {
            if (!verbs.has("capture")) throw missing("captures");
            const ret = asObject(req.retire, "retire");
            attempted = {
              verb: "retire",
              request: {
                capture: requireString(ret, "capture"),
                resource: requireString(ret, "resource"),
              },
            };
            break;
          }
          default:
            throw protocolError(`unknown lookup verb ${verb}`);
        }
        const found = instance.lookup
          ? await instance.lookup(at, attempted)
          : await defaultLookupByAttempt(instance, at, attempted, {
              instanceId: configured.id,
              clock: this.clock,
            });
        return foundToWireDisposition(configured.id, verb, found);
      }

      case "ready.check": {
        const steps = this.spec.describe.ready ?? [];
        if (steps.length === 0 || !instance.checkReady) {
          throw missing("readiness checklist");
        }
        const step = requireString(params, "step");
        if (!steps.includes(step)) {
          throw new Refusal(
            Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
            `the ${this.spec.kind} kind has no readiness step ${step}`,
          );
        }
        return await instance.checkReady(step);
      }

      case "economics.observe": {
        if (!this.spec.describe.economics || !instance.economics) {
          throw missing("economics");
        }
        const econ = await instance.economics({
          instance: configured.id,
          clock: this.clock,
          signal,
        });
        if (econ.account_scope === undefined) {
          const accountScope = await this.resolveAccountScope(configured, signal);
          if (accountScope !== undefined) {
            return { ...econ, account_scope: accountScope };
          }
        }
        return econ;
      }

      case "preview.resolve": {
        if (!instance.preview) {
          throw missing("preview");
        }
        const machine = requireString(params, "machine");
        const port = Number(params.port);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          throw protocolError(`preview.resolve requires integer port 1..65535`);
        }
        return await instance.preview(
          {
            instance: configured.id,
            clock: this.clock,
            signal,
          },
          machine,
          port,
        );
      }

      case "transfer.stat": {
        if (!instance.fileTransfer) throw missing("file_transfer");
        const op = parseOp(params.op, signal);
        const req = asObject(params.request, "request");
        const reply = await instance.fileTransfer.statFile(op, {
          machine: requireString(req, "machine"),
          path: requireString(req, "path"),
        });
        return encodeTransferReply(reply, (v) => ({
          exists: v.exists,
          kind: v.kind ?? null,
          size: v.size,
          sha256: v.sha256 ?? null,
          mode: v.mode ?? null,
        }));
      }

      case "transfer.download_range": {
        if (!instance.fileTransfer) throw missing("file_transfer");
        const op = parseOp(params.op, signal);
        const req = asObject(params.request, "request");
        const length = requireNonNegativeInt(req, "length");
        if (length > MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES) {
          throw new Refusal(
            Reason.SW_TRANSFER_UNSUPPORTED,
            `download_range length ${length} exceeds frame-safe ${MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES}-byte limit`,
          );
        }
        const reply = await instance.fileTransfer.downloadRange(op, {
          machine: requireString(req, "machine"),
          path: requireString(req, "path"),
          offset: requireNonNegativeInt(req, "offset"),
          length,
        });
        return encodeTransferReply(reply, (v) => ({
          data: Buffer.from(v.data).toString("base64"),
          offset: v.offset,
          total_size: v.total_size,
          eof: v.eof,
          chunk_sha256: v.chunk_sha256,
        }));
      }

      case "transfer.stage_write_range": {
        if (!instance.fileTransfer) throw missing("file_transfer");
        const op = parseOp(params.op, signal);
        const req = asObject(params.request, "request");
        const dataB64 = requireString(req, "data");
        const raw = new Uint8Array(Buffer.from(dataB64, "base64"));
        if (raw.byteLength > MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES) {
          throw new Refusal(
            Reason.SW_TRANSFER_UNSUPPORTED,
            `stage_write_range data ${raw.byteLength} exceeds frame-safe ${MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES}-byte limit`,
          );
        }
        const reply = await instance.fileTransfer.stageWriteRange(op, {
          machine: requireString(req, "machine"),
          stage_id: requireString(req, "stage_id"),
          path: requireString(req, "path"),
          offset: requireNonNegativeInt(req, "offset"),
          data: raw,
        });
        return encodeTransferReply(reply, (v) => ({
          bytes_written: v.bytes_written,
          chunk_sha256: v.chunk_sha256,
        }));
      }

      case "transfer.commit_staged": {
        if (!instance.fileTransfer) throw missing("file_transfer");
        const op = parseOp(params.op, signal);
        const req = asObject(params.request, "request");
        const reply = await instance.fileTransfer.commitStagedFile(op, {
          machine: requireString(req, "machine"),
          stage_id: requireString(req, "stage_id"),
          path: requireString(req, "path"),
          expected_size: requireNonNegativeInt(req, "expected_size"),
          expected_sha256: requireString(req, "expected_sha256"),
          mode: requireNonNegativeInt(req, "mode"),
        });
        return encodeTransferReply(reply, (v) => ({
          size: v.size,
          sha256: v.sha256,
          mode: v.mode,
        }));
      }

      case "transfer.abort_staged": {
        if (!instance.fileTransfer) throw missing("file_transfer");
        const op = parseOp(params.op, signal);
        const req = asObject(params.request, "request");
        const reply = await instance.fileTransfer.abortStagedFile(op, {
          machine: requireString(req, "machine"),
          stage_id: requireString(req, "stage_id"),
          path: requireString(req, "path"),
        });
        return encodeTransferReply(reply, () => null);
      }

      default:
        throw protocolError(`${method} is not a method this process serves`);
    }
  }
}
