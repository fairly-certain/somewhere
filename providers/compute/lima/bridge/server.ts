/**
 * Local Unix-socket bridge for the Somewhere Lima compute provider.
 *
 * Translates HTTP-over-Unix-socket requests from `providers/compute/lima/src/provider.ts`
 * into shell-free `limactl` invocations (`Bun.spawn([limactlBin, ...args])`) via an
 * injectable `LimaRunner` so tests can run deterministically on both Linux and macOS
 * without `limactl` installed.
 */
import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { createConnection } from "node:net";
import { homedir } from "node:os";
import { dirname, join, posix } from "node:path";
import type { Server } from "bun";
import {
  Reason,
  State,
  type AllocationReceipt,
  type CaptureReceipt,
  type MachineState,
  type Resource,
  type TransitionReceipt,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export function defaultLimaSocket(): string {
  const uid = typeof process.getuid === "function" ? process.getuid() : 0;
  return `/tmp/sw-lima-${uid}/bridge.sock`;
}

export function defaultLimaStateFile(
  unixSocket: string,
  env: Record<string, string | undefined> = process.env,
): string {
  const stateBase = env.XDG_STATE_HOME?.trim() || join(homedir(), ".local", "state");
  const stateDir = join(stateBase, "somewhere", "lima");
  if (unixSocket === defaultLimaSocket()) {
    return join(stateDir, "state.json");
  }
  const digest = createHash("sha256").update(unixSocket).digest("hex").slice(0, 12);
  return join(stateDir, `state-${digest}.json`);
}

export const DEFAULT_LIMA_SOCKET = defaultLimaSocket();
export const DEFAULT_LIMA_GUEST_HOME = "/tmp";
export const LIMA_INSTANCE_HEADER = "x-sw-lima-instance";

const SW_NAME_META = "sw.name";
const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z_0-9]*$/;
const TEMPLATE_SLUG_RE = /^[a-z0-9][a-z0-9._-]*$/i;
const ALLOWED_VM_TYPES = new Set(["qemu", "vz"]);
const CAPTURE_VM_PREFIX = "sw-cap-";

export interface LimaExecResult {
  exitCode: number;
  stdout: Uint8Array;
  stderr: Uint8Array;
  timedOut?: boolean;
}

export interface LimaExecOptions {
  stdin?: Uint8Array;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface LimaRunner {
  exec(args: string[], options?: LimaExecOptions): Promise<LimaExecResult>;
}

/**
 * Default `LimaRunner` that invokes `limactl` directly via `Bun.spawn` with no shell.
 * Arms the timeout before writing stdin and pumps stdin/stdout/stderr concurrently
 * so large payloads cannot deadlock on full OS pipe buffers.
 */
export function createLimactlRunner(limactlBin = "limactl"): LimaRunner {
  return {
    async exec(args: string[], options?: LimaExecOptions): Promise<LimaExecResult> {
      const proc = Bun.spawn([limactlBin, ...args], {
        stdin: options?.stdin !== undefined ? "pipe" : "ignore",
        stdout: "pipe",
        stderr: "pipe",
      });

      let timedOut = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let onAbort: (() => void) | undefined;

      const terminate = (sig: "SIGKILL" | "SIGTERM") => {
        try {
          proc.kill(sig);
        } catch {
          // Process already exited.
        }
        try {
          if (proc.stdin && typeof proc.stdin !== "number") {
            void proc.stdin.end();
          }
        } catch {
          // Ignore already-closed stdin.
        }
      };

      // Arm timeout and abort handlers BEFORE writing stdin so a blocked pipe is still bounded.
      if (options?.timeoutMs && options.timeoutMs > 0) {
        timer = setTimeout(() => {
          timedOut = true;
          terminate("SIGKILL");
        }, options.timeoutMs);
      }
      if (options?.signal) {
        onAbort = () => terminate("SIGTERM");
        if (options.signal.aborted) onAbort();
        else options.signal.addEventListener("abort", onAbort, { once: true });
      }

      const writeStdin = async (): Promise<void> => {
        if (options?.stdin !== undefined && proc.stdin && typeof proc.stdin !== "number") {
          try {
            proc.stdin.write(options.stdin);
            await proc.stdin.end();
          } catch {
            // Process may exit or be killed while stdin is still draining.
          }
        }
      };

      const readStream = async (stream: ReadableStream<Uint8Array> | number | undefined): Promise<Uint8Array> => {
        if (!stream || typeof stream === "number") return new Uint8Array();
        try {
          return new Uint8Array(await new Response(stream).arrayBuffer());
        } catch {
          return new Uint8Array();
        }
      };

      try {
        const [, stdout, stderr, exitCode] = await Promise.all([
          writeStdin(),
          readStream(proc.stdout),
          readStream(proc.stderr),
          proc.exited,
        ]);
        return {
          exitCode,
          stdout,
          stderr,
          ...(timedOut ? { timedOut: true } : {}),
        };
      } finally {
        if (timer) clearTimeout(timer);
        if (onAbort && options?.signal) {
          options.signal.removeEventListener("abort", onAbort);
        }
      }
    },
  };
}

export interface LimaBridgeOptions {
  unixSocket?: string;
  stateFile?: string;
  statePath?: string;
  limactlBin?: string;
  runner?: LimaRunner;
  /** Optional single-instance restriction enforced via `X-Sw-Lima-Instance`. */
  instanceId?: string;
  /** Guest home root enforced by normalized `cwd` containment checks (default `"/tmp"`). */
  guestHome?: string;
}

export interface RunningLimaBridge {
  readonly unixSocket: string;
  readonly stateFile: string;
  readonly guestHome: string;
  close(): Promise<void>;
}

export interface LimaListEntry {
  name: string;
  status?: string;
  arch?: string;
  cpus?: number;
  memory?: number;
  vmType?: string;
}

interface VmRecord {
  resourceId: string;
  forgeName: string;
  vmName: string;
  instanceId: string;
  generation: number;
  arch: "amd64" | "arm64";
  cpus: number;
  memoryMib: number;
  metadata: Record<string, string>;
}

interface CaptureRecord {
  captureId: string;
  cloneVmName: string;
  sourceVmName: string;
  sourceResourceId: string;
  instanceId: string;
  arch: "amd64" | "arm64";
  cpus: number;
  memoryMib: number;
}

interface RecordedOp {
  instanceId: string;
  key: string;
  verb: string;
  target: string;
  status: number;
  receipt: AllocationReceipt | TransitionReceipt | CaptureReceipt;
}

interface PendingAllocation {
  instanceId: string;
  key: string;
  forgeName: string;
  vmName: string;
  resourceId: string;
  arch: "amd64" | "arm64";
  cpus: number;
  memoryMib: number;
  autostart: boolean;
  metadata: Record<string, string>;
}

interface PendingRestore {
  instanceId: string;
  key: string;
  mode: "in_place" | "new";
  targetName: string;
  captureId: string;
  scopedCapture: string;
  stagingLimaName: string;
  retireLimaName?: string;
}

interface PersistedBridgeState {
  version: 1;
  vms: VmRecord[];
  captures: CaptureRecord[];
  ops: Array<[string, RecordedOp]>;
  nameGenerations: Array<[string, number]>;
  pendingAllocations?: Array<[string, PendingAllocation]>;
  pendingRestores?: Array<[string, PendingRestore]>;
}

class BridgeRejection extends Error {
  constructor(
    readonly status: number,
    readonly reason: string,
    message: string,
    readonly constraint?: string,
  ) {
    super(message);
  }
}

export function normalizeLimaArch(raw?: string): "amd64" | "arm64" {
  const s = (raw ?? "").toLowerCase();
  if (s === "aarch64" || s === "arm64") return "arm64";
  if (s === "x86_64" || s === "amd64" || s === "x64") return "amd64";
  return process.arch === "arm64" ? "arm64" : "amd64";
}

export function toLimactlArch(arch: string): string {
  return arch === "arm64" || arch === "aarch64" ? "aarch64" : "x86_64";
}

export function mapLimaStatus(raw?: string): MachineState {
  const s = (raw ?? "Stopped").toLowerCase();
  if (s === "running") return State.running();
  if (s === "stopped") return State.stopped();
  if (s === "broken" || s === "error") return State.broken(raw ?? "broken");
  return State.moving(raw ?? "starting");
}

export function parseLimaListJson(rawBytes: Uint8Array): LimaListEntry[] {
  const text = Buffer.from(rawBytes).toString("utf8").trim();
  if (!text) return [];
  if (text.startsWith("[")) {
    const parsed = JSON.parse(text) as unknown;
    return Array.isArray(parsed) ? (parsed as LimaListEntry[]) : [];
  }
  const out: LimaListEntry[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const item = JSON.parse(trimmed) as LimaListEntry;
    if (item && typeof item === "object" && typeof item.name === "string") {
      out.push(item);
    }
  }
  return out;
}

/**
 * Unambiguously hashes `(instanceId, forgeName)` into a collision-free Lima VM name
 * (`sw-<hash12>-<slug>`), preventing `a-b`+`c` vs `a`+`b-c` and case-folding collisions.
 */
export function limaVmNameFor(instanceId: string, forgeName: string): string {
  const hash12 = createHash("sha256").update(`${instanceId}\0${forgeName}`).digest("hex").slice(0, 12);
  const slug =
    forgeName
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/-{2,}/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 24)
      .replace(/-+$/, "") || "vm";
  return `sw-${hash12}-${slug}`;
}

export function sanitizeLimaVmName(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, "");
  const base = cleaned.length > 0 ? cleaned : "vm";
  if (base.length <= 48) return base;
  const suffix = createHash("sha256").update(raw).digest("hex").slice(0, 8);
  return `${base.slice(0, 39)}-${suffix}`;
}

export function validateLimaTemplate(template: string): string {
  const trimmed = template.trim();
  const slug = trimmed.startsWith("template:") ? trimmed.slice("template:".length) : trimmed;
  if (
    !slug ||
    slug.startsWith("-") ||
    slug.includes("/") ||
    slug.includes("\\") ||
    slug.includes("..") ||
    slug.includes(":") ||
    /\.ya?ml$/i.test(slug) ||
    !TEMPLATE_SLUG_RE.test(slug)
  ) {
    throw new BridgeRejection(
      400,
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      `invalid Lima template ${JSON.stringify(template)}: must be a template slug (canonicalized to template:<slug>) without paths, URLs, or .yaml/.yml extensions`,
    );
  }
  return `template:${slug}`;
}

/**
 * Ensures a socket or state directory exists, is a real directory (not a symlink),
 * is owned by the current UID, and has permissions `0o700`.
 */
export function ensureSocketDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  let st = lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`refusing to use insecure directory ${dir}: not a real directory`);
  }
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    throw new Error(
      `refusing to use directory ${dir} owned by uid ${st.uid} (expected ${process.getuid()})`,
    );
  }
  if ((st.mode & 0o077) !== 0) {
    chmodSync(dir, 0o700);
    st = lstatSync(dir);
    if (st.isSymbolicLink() || !st.isDirectory() || (st.mode & 0o077) !== 0) {
      throw new Error(`refusing to use directory ${dir}: unable to enforce 0700 permissions`);
    }
  }
}

/**
 * Probes an existing Unix socket using lightweight `GET /v1/ping` (2s timeout).
 * Resolves `true` ONLY when `connect()` fails with `ECONNREFUSED` or `ENOENT` (definitely stale).
 * Rejects if a live bridge accepts the connection, if the probe times out, or on any other error.
 */
async function verifySocketStaleOrThrow(unixSocket: string): Promise<boolean> {
  return new Promise<boolean>((resolve, reject) => {
    const sock = createConnection({ path: unixSocket });
    let settled = false;
    const finish = (cb: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      cb();
    };
    const timer = setTimeout(() => {
      finish(() =>
        reject(
          new Error(
            `refusing to hijack live Lima bridge already listening at ${unixSocket} (ping timed out)`,
          ),
        ),
      );
    }, 2_000);
    sock.once("connect", () => {
      sock.write("GET /v1/ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    });
    sock.once("data", () => {
      finish(() =>
        reject(new Error(`refusing to hijack live Lima bridge already listening at ${unixSocket}`)),
      );
    });
    sock.once("end", () => {
      finish(() =>
        reject(new Error(`refusing to hijack live Lima bridge already listening at ${unixSocket}`)),
      );
    });
    sock.once("error", (err: NodeJS.ErrnoException) => {
      if (err.code === "ECONNREFUSED" || err.code === "ENOENT") {
        finish(() => resolve(true));
        return;
      }
      finish(() =>
        reject(
          new Error(
            `refusing to unlink Lima bridge socket ${unixSocket}: ${err.code ?? err.message}`,
          ),
        ),
      );
    });
  });
}

export function validateLimaVmType(vmType: string): "qemu" | "vz" {
  const trimmed = vmType.trim().toLowerCase();
  if (!ALLOWED_VM_TYPES.has(trimmed)) {
    throw new BridgeRejection(
      400,
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      `unsupported Lima vm_type ${JSON.stringify(vmType)}: allowed values are "qemu" and "vz"`,
    );
  }
  return trimmed as "qemu" | "vz";
}

export function validateNormalizedGuestCwd(cwd: unknown, guestHome: string): string {
  const root = guestHome.length > 1 ? guestHome.replace(/\/+$/, "") : guestHome;
  if (typeof cwd !== "string" || cwd.length === 0 || cwd.includes("\0")) {
    throw new BridgeRejection(400, Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "invalid guest working directory");
  }
  if (posix.normalize(cwd) !== cwd) {
    throw new BridgeRejection(
      400,
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      `unnormalized guest working directory: ${cwd}`,
    );
  }
  const isInside = root === "/" ? cwd.startsWith("/") : cwd === root || cwd.startsWith(`${root}/`);
  if (!isInside) {
    throw new BridgeRejection(
      400,
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      `guest working directory ${cwd} escapes ${root}`,
    );
  }
  return cwd;
}

function jsonRes(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

function textErr(res: LimaExecResult): string {
  const err = Buffer.from(res.stderr).toString("utf8").trim();
  const out = Buffer.from(res.stdout).toString("utf8").trim();
  return err || out || `limactl exited with status ${res.exitCode}`;
}

export async function startLimaBridge(options: LimaBridgeOptions = {}): Promise<RunningLimaBridge> {
  const unixSocket = options.unixSocket ?? DEFAULT_LIMA_SOCKET;
  const socketDir = dirname(unixSocket);
  ensureSocketDir(socketDir);
  const stateFile = options.stateFile ?? options.statePath ?? defaultLimaStateFile(unixSocket);
  ensureSocketDir(dirname(stateFile));
  const guestHome = (options.guestHome ?? DEFAULT_LIMA_GUEST_HOME).replace(/\/+$/, "") || "/";
  const runner = options.runner ?? createLimactlRunner(options.limactlBin ?? "limactl");
  const pinnedInstance = options.instanceId;

  const existing = lstatSync(unixSocket, { throwIfNoEntry: false });
  if (existing) {
    if (!existing.isSocket()) {
      throw new Error(`refusing to replace non-socket path ${unixSocket}`);
    }
    // Only unlink if connect() definitely fails with ECONNREFUSED/ENOENT; never on timeout or live bridge.
    await verifySocketStaleOrThrow(unixSocket);
    try {
      unlinkSync(unixSocket);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
  }

  const vms = new Map<string, VmRecord>(); // keyed by vmName
  const captures = new Map<string, CaptureRecord>(); // keyed by captureId
  const ops = new Map<string, RecordedOp>(); // keyed by `${instanceId}\0${opKey}`
  const nameGenerations = new Map<string, number>(); // keyed by `${instanceId}\0${forgeName}`
  const pendingAllocations = new Map<string, PendingAllocation>(); // keyed by `${instanceId}\0${opKey}`
  const pendingRestores = new Map<string, PendingRestore>(); // keyed by `${instanceId}\0${opKey}`
  const inFlightOps = new Set<string>(); // keyed by `${instanceId}\0${opKey}`
  const vmLocks = new Map<string, Promise<void>>();

  // Load durable bridge state across restarts; FAIL CLOSED if existing state file is corrupt/unreadable.
  if (existsSync(stateFile)) {
    const raw = readFileSync(stateFile, "utf8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(
        `corrupt Lima bridge state file ${stateFile}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (!parsed || typeof parsed !== "object" || (parsed as Partial<PersistedBridgeState>).version !== 1) {
      throw new Error(`invalid or unsupported Lima bridge state file ${stateFile}`);
    }
    const state = parsed as Partial<PersistedBridgeState>;
    if (Array.isArray(state.vms)) {
      for (const rec of state.vms) {
        if (rec && typeof rec.vmName === "string") vms.set(rec.vmName, rec);
      }
    }
    if (Array.isArray(state.captures)) {
      for (const cap of state.captures) {
        if (cap && typeof cap.captureId === "string") captures.set(cap.captureId, cap);
      }
    }
    if (Array.isArray(state.ops)) {
      for (const [k, op] of state.ops) {
        if (typeof k === "string" && op) ops.set(k, op);
      }
    }
    if (Array.isArray(state.nameGenerations)) {
      for (const [k, gen] of state.nameGenerations) {
        if (typeof k === "string" && typeof gen === "number") nameGenerations.set(k, gen);
      }
    }
    if (Array.isArray(state.pendingAllocations)) {
      for (const [k, pa] of state.pendingAllocations) {
        if (typeof k === "string" && pa && typeof pa.vmName === "string") {
          pendingAllocations.set(k, pa);
        }
      }
    }
    if (Array.isArray(state.pendingRestores)) {
      for (const [k, pr] of state.pendingRestores) {
        if (typeof k === "string" && pr && typeof pr.stagingLimaName === "string") {
          pendingRestores.set(k, pr);
        }
      }
    }
  }

  const persistState = () => {
    const dir = dirname(stateFile);
    ensureSocketDir(dir);
    const snapshot: PersistedBridgeState = {
      version: 1,
      vms: [...vms.values()],
      captures: [...captures.values()],
      ops: [...ops.entries()],
      nameGenerations: [...nameGenerations.entries()],
      pendingAllocations: [...pendingAllocations.entries()],
      pendingRestores: [...pendingRestores.entries()],
    };
    const tmpPath = `${stateFile}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
    const payload = Buffer.from(JSON.stringify(snapshot), "utf8");
    const fd = openSync(tmpPath, "w", 0o600);
    try {
      writeFileSync(fd, payload);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmpPath, stateFile);
    try {
      const dirFd = openSync(dir, "r");
      try {
        fsyncSync(dirFd);
      } finally {
        closeSync(dirFd);
      }
    } catch {
      // Best-effort directory fsync.
    }
  };

  const opMapKey = (instanceId: string, key: string): string => `${instanceId}\0${key}`;
  const nameGenKey = (instanceId: string, forgeName: string): string => `${instanceId}\0${forgeName}`;

  const withVmLock = async <T>(lockKey: string, fn: () => Promise<T>): Promise<T> => {
    const prev = vmLocks.get(lockKey) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chained = prev.then(() => next);
    vmLocks.set(lockKey, chained);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (vmLocks.get(lockKey) === chained) {
        vmLocks.delete(lockKey);
      }
    }
  };

  const trackInFlight = async <T>(
    instanceId: string,
    key: string,
    fn: () => Promise<T>,
  ): Promise<T> => {
    const mapKey = key ? opMapKey(instanceId, key) : "";
    if (mapKey) inFlightOps.add(mapKey);
    try {
      return await fn();
    } finally {
      if (mapKey) inFlightOps.delete(mapKey);
    }
  };

  const nextNameGeneration = (instanceId: string, forgeName: string, floor = 0): number => {
    const k = nameGenKey(instanceId, forgeName);
    const next = Math.max(nameGenerations.get(k) ?? 0, floor) + 1;
    nameGenerations.set(k, next);
    return next;
  };

  const checkReplay = (
    instanceId: string,
    key: string,
    expectedVerb: string,
    expectedTarget: string,
    altTargets?: readonly string[],
  ): Response | undefined => {
    if (!key) return undefined;
    const prev = ops.get(opMapKey(instanceId, key));
    if (!prev) return undefined;
    const targetMatches =
      prev.target === expectedTarget ||
      Boolean(altTargets?.some((t) => t === prev.target));
    if (prev.instanceId !== instanceId || prev.verb !== expectedVerb || !targetMatches) {
      throw new BridgeRejection(
        409,
        Reason.SW_PROVIDER_KEY_CONFLICT,
        `idempotency key ${key} already used for ${prev.verb} ${prev.target}`,
      );
    }
    return jsonRes({ ...prev.receipt, repeated: true }, 200, {
      "idempotent-replayed": "true",
    });
  };

  const recordOp = (
    instanceId: string,
    key: string,
    verb: string,
    target: string,
    status: number,
    receipt: AllocationReceipt | TransitionReceipt | CaptureReceipt,
  ) => {
    if (!key) return;
    ops.set(opMapKey(instanceId, key), { instanceId, key, verb, target, status, receipt });
  };

  const listLimaEntries = async (): Promise<Map<string, LimaListEntry>> => {
    const res = await runner.exec(["list", "--json"]);
    if (res.exitCode !== 0) {
      throw new Error(`limactl list --json failed: ${textErr(res)}`);
    }
    const entries = parseLimaListJson(res.stdout);
    const map = new Map<string, LimaListEntry>();
    for (const e of entries) map.set(e.name, e);
    return map;
  };

  const toResource = (rec: VmRecord, entry?: LimaListEntry): Resource => {
    const state = entry ? mapLimaStatus(entry.status) : State.stopped();
    const memoryMib =
      entry?.memory && entry.memory > 0 ? Math.round(entry.memory / (1024 * 1024)) : rec.memoryMib;
    const arch = entry?.arch ? normalizeLimaArch(entry.arch) : rec.arch;
    const meta: Record<string, string> = {
      ...rec.metadata,
      [SW_NAME_META]: rec.forgeName,
      [SW_RESOURCE_ID_META]: rec.resourceId,
      [SW_GENERATION_META]: String(rec.generation),
    };
    return {
      id: rec.resourceId,
      name: rec.forgeName,
      external_id: rec.vmName,
      generation: rec.generation,
      state,
      platform: { os: "linux", arch },
      memory_mib: memoryMib,
      actions: ["start", "stop"],
      metadata: meta,
    };
  };

  const findOwnedVm = (instanceId: string, identifier: string): VmRecord | undefined => {
    for (const rec of vms.values()) {
      if (rec.instanceId !== instanceId) continue;
      if (rec.forgeName === identifier || rec.resourceId === identifier || rec.vmName === identifier) {
        return rec;
      }
    }
    return undefined;
  };

  const deleteLimaVmStrict = async (vmName: string): Promise<void> => {
    const del = await runner.exec(["delete", "--force", vmName]);
    if (del.exitCode === 0) return;
    // Check whether the VM is already gone before failing.
    const live = await listLimaEntries();
    if (!live.has(vmName)) return;
    throw new Error(`limactl delete --force ${vmName} failed: ${textErr(del)}`);
  };

  // On startup, retry deleting any superseded old VM left behind by an interrupted in_place restore.
  for (const [prKey, pr] of [...pendingRestores.entries()]) {
    if (pr.retireLimaName && ops.has(prKey)) {
      try {
        await deleteLimaVmStrict(pr.retireLimaName);
        pendingRestores.delete(prKey);
        persistState();
      } catch {
        // Leave in pendingRestores so next replay/lookup retries retirement.
      }
    }
  }

  const serveOptions = {
    unix: unixSocket,
    idleTimeout: 0,
    maxRequestBodySize: 32 * 1024 * 1024,
    async fetch(req: Request) {
      try {
        const url = new URL(req.url);
        const pathname = url.pathname;
        const method = req.method.toUpperCase();

        // ---- Lightweight liveness ping (never spawns limactl) ----
        if (method === "GET" && pathname === "/v1/ping") {
          return jsonRes({ ok: true, pid: process.pid });
        }

        const instanceId = req.headers.get(LIMA_INSTANCE_HEADER)?.trim() || "default";
        if (pinnedInstance && instanceId !== pinnedInstance) {
          return jsonRes(
            { reason: Reason.SW_PROVIDER_CONFIGURATION, message: "wrong Lima bridge instance" },
            403,
          );
        }

        // ---- Readiness ----
        if (method === "GET" && pathname === "/v1/ready") {
          const ver = await runner.exec(["--version"]).catch((e: unknown) => ({
            exitCode: 1,
            stdout: new Uint8Array(),
            stderr: Buffer.from(e instanceof Error ? e.message : String(e), "utf8"),
          }));
          if (ver.exitCode !== 0) {
            return jsonRes({
              holds: false,
              detail: `limactl unavailable: ${textErr(ver)}`,
            });
          }
          const line = Buffer.from(ver.stdout).toString("utf8").trim() || "limactl ready";
          return jsonRes({ holds: true, detail: `Lima bridge ready (${line})` });
        }

        // ---- Inventory ----
        if (method === "GET" && pathname === "/v1/instances") {
          const live = await listLimaEntries();
          const resources: Resource[] = [];
          for (const rec of vms.values()) {
            if (rec.instanceId !== instanceId) continue;
            const entry = live.get(rec.vmName);
            if (!entry) continue;
            resources.push(toResource(rec, entry));
          }
          return jsonRes({ resources });
        }

        const rawBody = method === "GET" || method === "DELETE" ? "" : await req.text();
        const body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {};

        // ---- Lookup ----
        if (method === "POST" && pathname === "/v1/lookup") {
          const key = typeof body.key === "string" ? body.key : "";
          const mapKey = key ? opMapKey(instanceId, key) : "";
          if (mapKey && inFlightOps.has(mapKey)) {
            return jsonRes({ kind: "pending", status: "pending", retry_ms: 500 });
          }
          if (mapKey && pendingRestores.has(mapKey)) {
            const pr = pendingRestores.get(mapKey)!;
            // If replacement already committed and only old VM retirement remained, attempt cleanup now.
            if (pr.retireLimaName && ops.has(mapKey)) {
              try {
                await deleteLimaVmStrict(pr.retireLimaName);
                pendingRestores.delete(mapKey);
                persistState();
              } catch {
                return jsonRes({ kind: "pending", status: "pending", retry_ms: 500 });
              }
            } else {
              return jsonRes({ kind: "pending", status: "pending", retry_ms: 500 });
            }
          }
          if (mapKey && pendingAllocations.has(mapKey)) {
            return jsonRes({ kind: "pending", status: "pending", retry_ms: 500 });
          }
          const found = mapKey ? ops.get(mapKey) : undefined;
          if (!found) return jsonRes({ kind: "absent" });
          return jsonRes({ kind: "completed", receipt: found.receipt });
        }

        // ---- Allocate ----
        if (method === "POST" && pathname === "/v1/instances") {
          const key = typeof body.key === "string" ? body.key : "";
          const forgeName =
            typeof body.name === "string" && body.name.trim()
              ? body.name.trim()
              : `lima-${randomBytes(4).toString("hex")}`;
          const vmName = limaVmNameFor(instanceId, forgeName);

          return await withVmLock(`${instanceId}\0${vmName}`, () =>
            trackInFlight(instanceId, key, async () => {
              const replayed = checkReplay(instanceId, key, "allocate", forgeName);
              if (replayed) return replayed;

              const cpus = typeof body.cpus === "number" && body.cpus > 0 ? Math.round(body.cpus) : 2;
              const memoryMib =
                typeof body.memory_mib === "number" && body.memory_mib > 0
                  ? Math.round(body.memory_mib)
                  : 2048;
              const memoryGib = Math.max(1, Math.ceil(memoryMib / 1024));
              const arch = normalizeLimaArch(typeof body.arch === "string" ? body.arch : undefined);
              const vmType =
                typeof body.vm_type === "string" && body.vm_type.trim()
                  ? validateLimaVmType(body.vm_type)
                  : undefined;
              const template =
                typeof body.template === "string" && body.template.trim()
                  ? validateLimaTemplate(body.template)
                  : undefined;
              const autostart = body.autostart === true;
              const metadata =
                body.metadata && typeof body.metadata === "object" && !Array.isArray(body.metadata)
                  ? { ...(body.metadata as Record<string, string>) }
                  : {};

              const mapKey = key ? opMapKey(instanceId, key) : "";
              const existingPending = mapKey ? pendingAllocations.get(mapKey) : undefined;
              if (existingPending) {
                if (existingPending.forgeName !== forgeName) {
                  throw new BridgeRejection(
                    409,
                    Reason.SW_PROVIDER_KEY_CONFLICT,
                    `idempotency key ${key} already pending for allocate ${existingPending.forgeName}`,
                  );
                }
              } else if (findOwnedVm(instanceId, forgeName)) {
                throw new BridgeRejection(
                  409,
                  Reason.SW_PROVIDER_RESOURCE_EXISTS,
                  `Lima VM ${forgeName} already exists`,
                );
              }

              const resourceId = existingPending?.resourceId ?? `res_lima_${randomUUID()}`;
              const pendingRec: PendingAllocation = existingPending ?? {
                instanceId,
                key,
                forgeName,
                vmName,
                resourceId,
                arch,
                cpus,
                memoryMib,
                autostart,
                metadata,
              };

              // Persist pending allocation BEFORE invoking limactl create so crash replay can adopt cleanly.
              if (mapKey && !existingPending) {
                pendingAllocations.set(mapKey, pendingRec);
                persistState();
              }

              // Check if a crashed prior attempt already created this Lima VM.
              let alreadyCreated = false;
              if (existingPending) {
                const liveBefore = await listLimaEntries();
                alreadyCreated = liveBefore.has(vmName);
              }

              if (!alreadyCreated) {
                const createArgs = [
                  "create",
                  `--name=${vmName}`,
                  `--cpus=${cpus}`,
                  `--memory=${memoryGib}`,
                  `--arch=${toLimactlArch(arch)}`,
                  "--mount-none",
                  "--set=.mounts=[]",
                  "--tty=false",
                  ...(vmType ? [`--vm-type=${vmType}`] : []),
                  ...(template ? [template] : []),
                ];
                const created = await runner.exec(createArgs);
                if (created.exitCode !== 0) {
                  // Only clear pending record if the VM wasn't actually created.
                  const liveErr = await listLimaEntries().catch(() => undefined);
                  if (mapKey && liveErr && !liveErr.has(vmName)) {
                    pendingAllocations.delete(mapKey);
                    persistState();
                  }
                  throw new Error(`limactl create failed: ${textErr(created)}`);
                }
              }

              try {
                if (autostart) {
                  const liveStart = await listLimaEntries();
                  if (mapLimaStatus(liveStart.get(vmName)?.status).kind !== "running") {
                    const started = await runner.exec(["start", vmName]);
                    if (started.exitCode !== 0) {
                      throw new Error(`limactl start failed: ${textErr(started)}`);
                    }
                  }
                }

                // Fetch live entries BEFORE mutating vms or recording completion.
                const live = await listLimaEntries();
                const generation = nextNameGeneration(instanceId, forgeName);
                const rec: VmRecord = {
                  resourceId,
                  forgeName,
                  vmName,
                  instanceId,
                  generation,
                  arch,
                  cpus,
                  memoryMib,
                  metadata,
                };
                const resource = toResource(rec, live.get(vmName));
                const receipt: AllocationReceipt = {
                  action: "create",
                  resource,
                  repeated: alreadyCreated,
                  native: { vmName, arch, cpus, memory_mib: memoryMib },
                };
                vms.set(vmName, rec);
                recordOp(instanceId, key, "allocate", forgeName, 200, receipt);
                if (mapKey) pendingAllocations.delete(mapKey);
                persistState();
                return jsonRes(receipt, 200);
              } catch (err) {
                // Roll back unrecorded orphan VM so retries are never blocked.
                vms.delete(vmName);
                await runner.exec(["delete", "--force", vmName]).catch(() => {});
                if (mapKey) {
                  pendingAllocations.delete(mapKey);
                  persistState();
                }
                throw err;
              }
            }),
          );
        }

        // ---- Restore capture ----
        if (method === "POST" && pathname === "/v1/captures/restore") {
          const key = typeof body.key === "string" ? body.key : "";
          const captureId = typeof body.capture_id === "string" ? body.capture_id : "";
          const scopedCapture = typeof body.scoped_capture === "string" ? body.scoped_capture : captureId;
          const mode = body.mode === "in_place" ? "in_place" : "new";
          const targetName = typeof body.target_name === "string" ? body.target_name : "";

          const initialTarget = targetName ? findOwnedVm(instanceId, targetName) : undefined;
          const lockKey =
            mode === "in_place"
              ? `${instanceId}\0${initialTarget?.resourceId ?? targetName}`
              : `${instanceId}\0${limaVmNameFor(instanceId, targetName || key)}`;

          return await withVmLock(lockKey, () =>
            trackInFlight(instanceId, key, async () => {
              const mapKey = key ? opMapKey(instanceId, key) : "";
              const pending = mapKey ? pendingRestores.get(mapKey) : undefined;

              // If an interrupted in_place restore already committed the replacement and only old-VM deletion remained,
              // complete retirement BEFORE returning the saved receipt.
              if (pending?.retireLimaName && mapKey && ops.has(mapKey)) {
                await deleteLimaVmStrict(pending.retireLimaName);
                pendingRestores.delete(mapKey);
                persistState();
              }

              const existingForReplay = targetName ? findOwnedVm(instanceId, targetName) : undefined;
              const replayed = checkReplay(
                instanceId,
                key,
                "restore",
                targetName,
                existingForReplay ? [existingForReplay.forgeName, existingForReplay.resourceId] : undefined,
              );
              if (replayed) return replayed;

              const cap = captures.get(captureId);
              if (!cap || cap.instanceId !== instanceId) {
                throw new BridgeRejection(
                  404,
                  Reason.SW_PROVIDER_TARGET_ABSENT,
                  `Lima bridge holds no capture ${captureId}`,
                );
              }

              const metadata =
                body.metadata && typeof body.metadata === "object" && !Array.isArray(body.metadata)
                  ? { ...(body.metadata as Record<string, string>) }
                  : {};

              if (mode === "in_place") {
                const existing = findOwnedVm(instanceId, targetName);
                if (!existing) {
                  throw new BridgeRejection(
                    404,
                    Reason.SW_PROVIDER_TARGET_ABSENT,
                    `no Lima VM ${targetName}`,
                  );
                }
                const expectedGen =
                  typeof body.expected_generation === "number" ? body.expected_generation : undefined;
                if (expectedGen !== undefined && existing.generation !== expectedGen) {
                  throw new BridgeRejection(
                    409,
                    Reason.SW_PROVIDER_TARGET_CHANGED,
                    `${existing.forgeName} is at generation ${existing.generation}, not ${expectedGen}`,
                  );
                }

                // Crash-safe in_place restore: record pending staging & retirement in persisted state BEFORE cloning.
                const stagedVmName =
                  pending?.stagingLimaName ?? `sw-restore-${randomBytes(8).toString("hex")}`;
                const oldVmName = existing.vmName;
                if (mapKey && !pending) {
                  pendingRestores.set(mapKey, {
                    instanceId,
                    key,
                    mode: "in_place",
                    targetName: existing.forgeName,
                    captureId,
                    scopedCapture,
                    stagingLimaName: stagedVmName,
                    retireLimaName: oldVmName,
                  });
                  persistState();
                }

                let adoptedStage = false;
                if (pending) {
                  const liveBefore = await listLimaEntries();
                  adoptedStage = liveBefore.has(stagedVmName);
                }
                if (!adoptedStage) {
                  const cloned = await runner.exec(["clone", cap.cloneVmName, stagedVmName]);
                  if (cloned.exitCode !== 0) {
                    const liveErr = await listLimaEntries().catch(() => undefined);
                    if (mapKey && liveErr && !liveErr.has(stagedVmName)) {
                      pendingRestores.delete(mapKey);
                      persistState();
                    }
                    throw new Error(`limactl clone failed during restore: ${textErr(cloned)}`);
                  }
                }

                // Fetch live entries and build replacement record & receipt BEFORE mutating vms!
                const live = await listLimaEntries();
                const preservedForgeName = existing.forgeName;
                const generation = nextNameGeneration(instanceId, preservedForgeName, existing.generation);
                const rec: VmRecord = {
                  resourceId: existing.resourceId,
                  forgeName: preservedForgeName,
                  vmName: stagedVmName,
                  instanceId,
                  generation,
                  arch: cap.arch,
                  cpus: cap.cpus,
                  memoryMib: cap.memoryMib,
                  metadata: { ...existing.metadata, ...metadata },
                };
                const receipt: CaptureReceipt = {
                  action: "restore",
                  capture: scopedCapture,
                  resource: toResource(rec, live.get(stagedVmName)),
                  repeated: adoptedStage,
                  native: { capture: scopedCapture, vmName: stagedVmName, captureId, mode },
                };

                vms.delete(oldVmName);
                vms.set(stagedVmName, rec);
                recordOp(instanceId, key, "restore", preservedForgeName, 200, receipt);
                // Keep pendingRestores[mapKey] (with retireLimaName: oldVmName) persisted until delete succeeds!
                persistState();

                // Delete old VM only AFTER replacement clone succeeded and state is durably persisted.
                await deleteLimaVmStrict(oldVmName);
                if (mapKey) {
                  pendingRestores.delete(mapKey);
                  persistState();
                }
                return jsonRes(receipt, 200);
              }

              // Restore into new VM (leaves restored VM stopped per Captures::restore contract).
              if (!targetName) {
                throw new BridgeRejection(400, Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "missing target_name");
              }
              if (!pending && findOwnedVm(instanceId, targetName)) {
                throw new BridgeRejection(
                  409,
                  Reason.SW_PROVIDER_RESOURCE_EXISTS,
                  `Lima VM ${targetName} already exists`,
                );
              }

              const vmName = pending?.stagingLimaName ?? limaVmNameFor(instanceId, targetName);
              if (mapKey && !pending) {
                pendingRestores.set(mapKey, {
                  instanceId,
                  key,
                  mode: "new",
                  targetName,
                  captureId,
                  scopedCapture,
                  stagingLimaName: vmName,
                });
                persistState();
              }

              let adoptedClone = false;
              if (pending) {
                const liveBefore = await listLimaEntries();
                adoptedClone = liveBefore.has(vmName);
              }
              if (!adoptedClone) {
                const cloned = await runner.exec(["clone", cap.cloneVmName, vmName]);
                if (cloned.exitCode !== 0) {
                  const liveErr = await listLimaEntries().catch(() => undefined);
                  if (mapKey && liveErr && !liveErr.has(vmName)) {
                    pendingRestores.delete(mapKey);
                    persistState();
                  }
                  throw new Error(`limactl clone failed during restore: ${textErr(cloned)}`);
                }
              }

              const live = await listLimaEntries();
              const resourceId = `res_lima_${randomUUID()}`;
              const generation = nextNameGeneration(instanceId, targetName);
              const rec: VmRecord = {
                resourceId,
                forgeName: targetName,
                vmName,
                instanceId,
                generation,
                arch: cap.arch,
                cpus: cap.cpus,
                memoryMib: cap.memoryMib,
                metadata,
              };
              const receipt: CaptureReceipt = {
                action: "restore",
                capture: scopedCapture,
                resource: toResource(rec, live.get(vmName)),
                repeated: adoptedClone,
                native: { capture: scopedCapture, vmName, captureId, mode },
              };
              vms.set(vmName, rec);
              recordOp(instanceId, key, "restore", targetName, 200, receipt);
              if (mapKey) pendingRestores.delete(mapKey);
              persistState();
              return jsonRes(receipt, 200);
            }),
          );
        }

        // ---- Retire capture ----
        const capDelMatch = pathname.match(/^\/v1\/captures\/([^/]+)$/);
        if (capDelMatch && method === "DELETE") {
          const captureId = decodeURIComponent(capDelMatch[1]!);
          const key = url.searchParams.get("key") ?? "";
          const resourceName = url.searchParams.get("resource") ?? captureId;
          const scopedCapture = url.searchParams.get("scoped_capture") ?? `${instanceId}::${captureId}`;

          const replayed = checkReplay(instanceId, key, "retire", captureId);
          if (replayed) return replayed;

          const cap = captures.get(captureId);
          if (!cap || cap.instanceId !== instanceId) {
            throw new BridgeRejection(
              404,
              Reason.SW_PROVIDER_TARGET_ABSENT,
              `Lima bridge holds no capture ${captureId}`,
            );
          }
          const del = await runner.exec(["delete", "--force", cap.cloneVmName]);
          if (del.exitCode !== 0) {
            throw new Error(`limactl delete capture failed: ${textErr(del)}`);
          }
          captures.delete(captureId);
          const receipt: CaptureReceipt = {
            action: "retire",
            capture: scopedCapture,
            resource: {
              id: cap.sourceResourceId || resourceName,
              name: resourceName,
              generation: 1,
              state: State.stopped(),
              platform: { os: "linux", arch: cap.arch },
              actions: ["start", "stop"],
            },
            repeated: false,
            native: { capture: scopedCapture, captureId },
          };
          recordOp(instanceId, key, "retire", captureId, 200, receipt);
          persistState();
          return jsonRes(receipt, 200);
        }

        // ---- Per-instance routes ----
        const instMatch = pathname.match(/^\/v1\/instances\/([^/]+)(?:\/(.+))?$/);
        if (!instMatch) {
          return jsonRes({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED, message: "unknown Lima bridge route" }, 404);
        }
        const identifier = decodeURIComponent(instMatch[1]!);
        const sub = instMatch[2] ?? "";

        // ---- Delete ----
        if (method === "DELETE" && sub === "") {
          const key = url.searchParams.get("key") ?? "";
          const lockTarget = findOwnedVm(instanceId, identifier);
          const lockKey = `${instanceId}\0${lockTarget?.resourceId ?? identifier}`;
          return await withVmLock(lockKey, () =>
            trackInFlight(instanceId, key, async () => {
              const recForReplay = findOwnedVm(instanceId, identifier);
              const replayed = checkReplay(
                instanceId,
                key,
                "delete",
                identifier,
                recForReplay ? [recForReplay.resourceId, recForReplay.forgeName] : undefined,
              );
              if (replayed) return replayed;

              const rec = findOwnedVm(instanceId, identifier);
              if (!rec) {
                throw new BridgeRejection(404, Reason.SW_PROVIDER_TARGET_ABSENT, `no Lima VM ${identifier}`);
              }
              const expectedGenRaw = url.searchParams.get("generation");
              if (expectedGenRaw !== null) {
                const expectedGen = Number(expectedGenRaw);
                if (Number.isFinite(expectedGen) && rec.generation !== expectedGen) {
                  throw new BridgeRejection(
                    409,
                    Reason.SW_PROVIDER_TARGET_CHANGED,
                    `${rec.forgeName} is at generation ${rec.generation}, not ${expectedGen}`,
                  );
                }
              }
              const live = await listLimaEntries();
              const beforeResource = toResource(rec, live.get(rec.vmName));
              await deleteLimaVmStrict(rec.vmName);
              vms.delete(rec.vmName);
              const receipt: AllocationReceipt = {
                action: "delete",
                resource: beforeResource,
                repeated: false,
                native: { vmName: rec.vmName },
              };
              recordOp(instanceId, key, "delete", rec.resourceId, 200, receipt);
              persistState();
              return jsonRes(receipt, 200);
            }),
          );
        }

        // ---- Start / Stop ----
        if (method === "POST" && (sub === "start" || sub === "stop")) {
          const key = typeof body.key === "string" ? body.key : "";
          const opKey = key ? `${key}:${sub}` : "";
          const lockTarget = findOwnedVm(instanceId, identifier);
          const lockKey = `${instanceId}\0${lockTarget?.resourceId ?? identifier}`;
          return await withVmLock(lockKey, () =>
            trackInFlight(instanceId, opKey, async () => {
              const recForReplay = findOwnedVm(instanceId, identifier);
              const replayed = checkReplay(
                instanceId,
                opKey,
                sub,
                identifier,
                recForReplay ? [recForReplay.forgeName, recForReplay.resourceId] : undefined,
              );
              if (replayed) return replayed;

              const rec = findOwnedVm(instanceId, identifier);
              if (!rec) {
                throw new BridgeRejection(404, Reason.SW_PROVIDER_TARGET_ABSENT, `no Lima VM ${identifier}`);
              }
              const expectedGen =
                typeof body.expected_generation === "number" ? body.expected_generation : undefined;
              if (expectedGen !== undefined && rec.generation !== expectedGen) {
                throw new BridgeRejection(
                  409,
                  Reason.SW_PROVIDER_TARGET_CHANGED,
                  `${rec.forgeName} is at generation ${rec.generation}, not ${expectedGen}`,
                );
              }
              const live = await listLimaEntries();
              const curState = mapLimaStatus(live.get(rec.vmName)?.status);
              const desired = sub === "start" ? "running" : "stopped";
              if (curState.kind === desired) {
                const receipt: TransitionReceipt = {
                  action: sub,
                  resource: toResource(rec, live.get(rec.vmName)),
                  changed: false,
                  repeated: false,
                  native: { vmName: rec.vmName },
                };
                recordOp(instanceId, opKey, sub, rec.forgeName, 200, receipt);
                persistState();
                return jsonRes(receipt, 200);
              }
              const moved = await runner.exec([sub, rec.vmName]);
              if (moved.exitCode !== 0) {
                throw new Error(`limactl ${sub} failed: ${textErr(moved)}`);
              }
              // Do NOT bump rec.generation on start/stop (generation increments on in_place restore & recreate).
              const after = await listLimaEntries();
              const receipt: TransitionReceipt = {
                action: sub,
                resource: toResource(rec, after.get(rec.vmName)),
                changed: true,
                repeated: false,
                native: { vmName: rec.vmName },
              };
              recordOp(instanceId, opKey, sub, rec.forgeName, 200, receipt);
              persistState();
              return jsonRes(receipt, 200);
            }),
          );
        }

        // ---- Exec ----
        if (method === "POST" && sub === "exec") {
          const rec = findOwnedVm(instanceId, identifier);
          if (!rec) {
            throw new BridgeRejection(404, Reason.SW_PROVIDER_TARGET_ABSENT, `no Lima VM ${identifier}`);
          }
          const live = await listLimaEntries();
          const curState = mapLimaStatus(live.get(rec.vmName)?.status);
          if (curState.kind !== "running") {
            return jsonRes({ kind: "not_running", state: curState }, 200);
          }

          const argv = body.argv;
          if (
            !Array.isArray(argv) ||
            argv.length === 0 ||
            !argv.every((a) => typeof a === "string" && !a.includes("\0"))
          ) {
            throw new BridgeRejection(400, Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "invalid exec argv");
          }
          const cwd = validateNormalizedGuestCwd(body.cwd, guestHome);
          const envPairs: string[] = [];
          if (body.env && typeof body.env === "object" && !Array.isArray(body.env)) {
            for (const [k, v] of Object.entries(body.env as Record<string, unknown>)) {
              if (!ENV_KEY_RE.test(k) || typeof v !== "string" || v.includes("\0")) {
                throw new BridgeRejection(400, Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `invalid env entry ${k}`);
              }
              envPairs.push(`${k}=${v}`);
            }
          }
          const stdin =
            typeof body.stdin_b64 === "string" && body.stdin_b64.length > 0
              ? new Uint8Array(Buffer.from(body.stdin_b64, "base64"))
              : undefined;
          const timeoutMs =
            typeof body.timeout_ms === "number" && body.timeout_ms > 0 ? body.timeout_ms : 60_000;

          // Use `sh -c 'exec "$@"' sh <argv...>` so `env` never misinterprets argv[0] starting with `-`
          // or containing `=`, and argv elements pass verbatim without shell word-splitting.
          const shellArgs = [
            "shell",
            "--workdir",
            cwd,
            rec.vmName,
            "--",
            ...(envPairs.length > 0 ? ["env", ...envPairs] : []),
            "sh",
            "-c",
            'exec "$@"',
            "sh",
            ...(argv as string[]),
          ];
          const ran = await runner.exec(shellArgs, { stdin, timeoutMs });
          if (ran.timedOut) {
            return jsonRes({ kind: "timed_out" }, 200);
          }
          return jsonRes(
            {
              kind: "exited",
              exit_code: ran.exitCode,
              stdout_b64: Buffer.from(ran.stdout).toString("base64"),
              stderr_b64: Buffer.from(ran.stderr).toString("base64"),
              truncated: false,
            },
            200,
          );
        }

        // ---- Capture (via `limactl clone`) ----
        if (method === "POST" && sub === "captures") {
          const key = typeof body.key === "string" ? body.key : "";
          const lockTarget = findOwnedVm(instanceId, identifier);
          const lockKey = `${instanceId}\0${lockTarget?.resourceId ?? identifier}`;
          return await withVmLock(lockKey, () =>
            trackInFlight(instanceId, key, async () => {
              const recForReplay = findOwnedVm(instanceId, identifier);
              const replayed = checkReplay(
                instanceId,
                key,
                "capture",
                identifier,
                recForReplay ? [recForReplay.forgeName, recForReplay.resourceId] : undefined,
              );
              if (replayed) return replayed;

              const rec = findOwnedVm(instanceId, identifier);
              if (!rec) {
                throw new BridgeRejection(404, Reason.SW_PROVIDER_TARGET_ABSENT, `no Lima VM ${identifier}`);
              }
              const expectedGen =
                typeof body.expected_generation === "number" ? body.expected_generation : undefined;
              if (expectedGen !== undefined && rec.generation !== expectedGen) {
                throw new BridgeRejection(
                  409,
                  Reason.SW_PROVIDER_TARGET_CHANGED,
                  `${rec.forgeName} is at generation ${rec.generation}, not ${expectedGen}`,
                );
              }

              const liveBefore = await listLimaEntries();
              const wasRunning = mapLimaStatus(liveBefore.get(rec.vmName)?.status).kind === "running";
              if (wasRunning) {
                const stopped = await runner.exec(["stop", rec.vmName]);
                if (stopped.exitCode !== 0) {
                  throw new Error(`limactl stop before clone failed: ${textErr(stopped)}`);
                }
              }

              const captureId = `limacap_${randomBytes(8).toString("hex")}`;
              const cloneVmName = sanitizeLimaVmName(`${CAPTURE_VM_PREFIX}${captureId}`);
              try {
                const cloned = await runner.exec(["clone", rec.vmName, cloneVmName]);
                if (cloned.exitCode !== 0) {
                  throw new Error(`limactl clone failed: ${textErr(cloned)}`);
                }
              } finally {
                if (wasRunning) {
                  await runner.exec(["start", rec.vmName]).catch(() => {});
                }
              }

              const liveAfter = await listLimaEntries();
              captures.set(captureId, {
                captureId,
                cloneVmName,
                sourceVmName: rec.vmName,
                sourceResourceId: rec.resourceId,
                instanceId,
                arch: rec.arch,
                cpus: rec.cpus,
                memoryMib: rec.memoryMib,
              });
              const scopedCapture = `${instanceId}::${captureId}`;
              const receipt: CaptureReceipt = {
                action: "checkpoint",
                capture: scopedCapture,
                resource: toResource(rec, liveAfter.get(rec.vmName)),
                repeated: false,
                native: { capture: scopedCapture, captureId, cloneVmName },
              };
              recordOp(instanceId, key, "capture", rec.forgeName, 200, receipt);
              persistState();
              return jsonRes(receipt, 200);
            }),
          );
        }

        return jsonRes({ reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED, message: "unknown Lima bridge route" }, 404);
      } catch (err) {
        if (err instanceof BridgeRejection) {
          return jsonRes(
            { reason: err.reason, message: err.message, ...(err.constraint ? { constraint: err.constraint } : {}) },
            err.status,
          );
        }
        return jsonRes(
          { reason: Reason.SW_PROVIDER_FAILED, message: err instanceof Error ? err.message : String(err) },
          502,
        );
      }
    },
  };
  const server: Server<unknown> = Bun.serve(
    serveOptions as unknown as Parameters<typeof Bun.serve>[0],
  );

  chmodSync(unixSocket, 0o600);
  const boundIno = lstatSync(unixSocket).ino;

  return {
    unixSocket,
    stateFile,
    guestHome,
    async close() {
      await server.stop(true);
      try {
        const st = lstatSync(unixSocket, { throwIfNoEntry: false });
        if (st?.isSocket() && st.ino === boundIno) {
          unlinkSync(unixSocket);
        }
      } catch {
        // Ignore cleanup races.
      }
    },
  };
}

if (import.meta.main) {
  const socketPath = process.argv[2] ?? process.env.SW_LIMA_SOCKET ?? DEFAULT_LIMA_SOCKET;
  const limactlBin = process.env.LIMACTL_BIN ?? "limactl";
  const bridge = await startLimaBridge({ unixSocket: socketPath, limactlBin });
  console.log(`Lima bridge listening on ${bridge.unixSocket}`);
  for (const sig of ["SIGINT", "SIGTERM"] as const) {
    process.once(sig, async () => {
      await bridge.close();
      process.exit(0);
    });
  }
}
