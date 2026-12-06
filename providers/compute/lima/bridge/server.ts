/**
 * Local Unix-socket bridge for the Somewhere Lima compute provider.
 *
 * Translates HTTP-over-Unix-socket requests from `providers/compute/lima/src/provider.ts`
 * into shell-free `limactl` invocations (`Bun.spawn([limactlBin, ...args])`) via an
 * injectable `LimaRunner` so tests can run deterministically on both Linux and macOS
 * without `limactl` installed.
 */
import { createHash } from "node:crypto";
import { chmodSync, lstatSync, unlinkSync } from "node:fs";
import { posix } from "node:path";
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

export const DEFAULT_LIMA_SOCKET = "/tmp/sw-lima-bridge.sock";
export const DEFAULT_LIMA_GUEST_HOME = "/root";
export const LIMA_INSTANCE_HEADER = "x-sw-lima-instance";

const SW_NAME_META = "sw.name";
const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z_0-9]*$/;
const CAPTURE_VM_PREFIX = "sw-cap-";

export interface LimaExecResult {
  exitCode: number;
  stdout: Uint8Array;
  stderr: Uint8Array;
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
 */
export function createLimactlRunner(limactlBin = "limactl"): LimaRunner {
  return {
    async exec(args: string[], options?: LimaExecOptions): Promise<LimaExecResult> {
      const proc = Bun.spawn([limactlBin, ...args], {
        stdin: options?.stdin !== undefined ? "pipe" : "ignore",
        stdout: "pipe",
        stderr: "pipe",
      });

      if (options?.stdin !== undefined && proc.stdin && typeof proc.stdin !== "number") {
        proc.stdin.write(options.stdin);
        await proc.stdin.end();
      }

      let timer: ReturnType<typeof setTimeout> | undefined;
      let onAbort: (() => void) | undefined;
      if (options?.timeoutMs && options.timeoutMs > 0) {
        timer = setTimeout(() => {
          try {
            proc.kill("SIGKILL");
          } catch {
            // Process already exited.
          }
        }, options.timeoutMs);
      }
      if (options?.signal) {
        onAbort = () => {
          try {
            proc.kill("SIGTERM");
          } catch {
            // Process already exited.
          }
        };
        if (options.signal.aborted) onAbort();
        else options.signal.addEventListener("abort", onAbort, { once: true });
      }

      try {
        const [stdoutBuf, stderrBuf, exitCode] = await Promise.all([
          new Response(proc.stdout).arrayBuffer(),
          new Response(proc.stderr).arrayBuffer(),
          proc.exited,
        ]);
        return {
          exitCode,
          stdout: new Uint8Array(stdoutBuf),
          stderr: new Uint8Array(stderrBuf),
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
  limactlBin?: string;
  runner?: LimaRunner;
  /** Optional single-instance restriction enforced via `X-Sw-Lima-Instance`. */
  instanceId?: string;
  /** Guest home root enforced by normalized `cwd` containment checks (default `"/root"`). */
  guestHome?: string;
}

export interface RunningLimaBridge {
  readonly unixSocket: string;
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
  key: string;
  verb: string;
  target: string;
  status: number;
  receipt: AllocationReceipt | TransitionReceipt | CaptureReceipt;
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
  const isInside = cwd === root || cwd.startsWith(`${root}/`);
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
  const guestHome = (options.guestHome ?? DEFAULT_LIMA_GUEST_HOME).replace(/\/+$/, "") || "/";
  const runner = options.runner ?? createLimactlRunner(options.limactlBin ?? "limactl");
  const pinnedInstance = options.instanceId;

  const existing = lstatSync(unixSocket, { throwIfNoEntry: false });
  if (existing) {
    if (!existing.isSocket()) {
      throw new Error(`refusing to replace non-socket path ${unixSocket}`);
    }
    unlinkSync(unixSocket);
  }

  const vms = new Map<string, VmRecord>(); // keyed by vmName
  const captures = new Map<string, CaptureRecord>(); // keyed by captureId
  const ops = new Map<string, RecordedOp>(); // keyed by opKey
  let seq = 1;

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

  const server: Server<unknown> = Bun.serve({
    unix: unixSocket,
    maxRequestBodySize: 8 * 1024 * 1024,
    async fetch(req) {
      try {
        const instanceId = req.headers.get(LIMA_INSTANCE_HEADER)?.trim() || "default";
        if (pinnedInstance && instanceId !== pinnedInstance) {
          return jsonRes(
            { reason: Reason.SW_PROVIDER_CONFIGURATION, message: "wrong Lima bridge instance" },
            403,
          );
        }
        const url = new URL(req.url);
        const pathname = url.pathname;
        const method = req.method.toUpperCase();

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
          const found = key ? ops.get(key) : undefined;
          if (!found) return jsonRes({ kind: "absent" });
          return jsonRes({ kind: "completed", receipt: found.receipt });
        }

        // ---- Allocate ----
        if (method === "POST" && pathname === "/v1/instances") {
          const key = typeof body.key === "string" ? body.key : "";
          const forgeName = typeof body.name === "string" ? body.name : `lima-${seq++}`;
          if (key && ops.has(key)) {
            const prev = ops.get(key)!;
            if (prev.verb !== "allocate" || prev.target !== forgeName) {
              throw new BridgeRejection(
                409,
                Reason.SW_PROVIDER_KEY_CONFLICT,
                `idempotency key ${key} already used for ${prev.verb} ${prev.target}`,
              );
            }
            return jsonRes({ ...prev.receipt, repeated: true }, 200, {
              "idempotent-replayed": "true",
            });
          }

          if (findOwnedVm(instanceId, forgeName)) {
            throw new BridgeRejection(
              409,
              Reason.SW_PROVIDER_RESOURCE_EXISTS,
              `Lima VM ${forgeName} already exists`,
            );
          }

          const cpus = typeof body.cpus === "number" && body.cpus > 0 ? Math.round(body.cpus) : 2;
          const memoryMib =
            typeof body.memory_mib === "number" && body.memory_mib > 0
              ? Math.round(body.memory_mib)
              : 2048;
          const memoryGib = Math.max(1, Math.ceil(memoryMib / 1024));
          const arch = normalizeLimaArch(typeof body.arch === "string" ? body.arch : undefined);
          const vmType = typeof body.vm_type === "string" && body.vm_type.trim() ? body.vm_type.trim() : undefined;
          const template = typeof body.template === "string" && body.template.trim() ? body.template.trim() : undefined;
          const metadata =
            body.metadata && typeof body.metadata === "object" && !Array.isArray(body.metadata)
              ? { ...(body.metadata as Record<string, string>) }
              : {};

          const vmName = sanitizeLimaVmName(`sw-${instanceId}-${forgeName}`);
          const createArgs = [
            "create",
            `--name=${vmName}`,
            `--cpus=${cpus}`,
            `--memory=${memoryGib}`,
            `--arch=${toLimactlArch(arch)}`,
            "--tty=false",
            ...(vmType ? [`--vm-type=${vmType}`] : []),
            ...(template ? [template] : []),
          ];
          const created = await runner.exec(createArgs);
          if (created.exitCode !== 0) {
            throw new Error(`limactl create failed: ${textErr(created)}`);
          }
          const started = await runner.exec(["start", vmName]);
          if (started.exitCode !== 0) {
            throw new Error(`limactl start failed: ${textErr(started)}`);
          }

          const resourceId = `res_lima_${seq++}_${vmName}`;
          const rec: VmRecord = {
            resourceId,
            forgeName,
            vmName,
            instanceId,
            generation: 1,
            arch,
            cpus,
            memoryMib,
            metadata,
          };
          vms.set(vmName, rec);
          const live = await listLimaEntries();
          const resource = toResource(rec, live.get(vmName));
          const receipt: AllocationReceipt = {
            action: "create",
            resource,
            repeated: false,
            native: { vmName, arch, cpus, memory_mib: memoryMib },
          };
          if (key) {
            ops.set(key, { key, verb: "allocate", target: forgeName, status: 200, receipt });
          }
          return jsonRes(receipt, 200);
        }

        // ---- Restore capture ----
        if (method === "POST" && pathname === "/v1/captures/restore") {
          const key = typeof body.key === "string" ? body.key : "";
          const captureId = typeof body.capture_id === "string" ? body.capture_id : "";
          const scopedCapture = typeof body.scoped_capture === "string" ? body.scoped_capture : captureId;
          const mode = body.mode === "in_place" ? "in_place" : "new";
          const targetName = typeof body.target_name === "string" ? body.target_name : "";

          if (key && ops.has(key)) {
            const prev = ops.get(key)!;
            return jsonRes({ ...prev.receipt, repeated: true }, 200, {
              "idempotent-replayed": "true",
            });
          }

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

          let resourceId: string;
          let vmName: string;
          let generation: number;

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
                `${targetName} is at generation ${existing.generation}, not ${expectedGen}`,
              );
            }
            const del = await runner.exec(["delete", "--force", existing.vmName]);
            if (del.exitCode !== 0) {
              throw new Error(`limactl delete failed during restore: ${textErr(del)}`);
            }
            resourceId = existing.resourceId;
            vmName = existing.vmName;
            generation = existing.generation + 1;
          } else {
            if (!targetName) {
              throw new BridgeRejection(400, Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "missing target_name");
            }
            if (findOwnedVm(instanceId, targetName)) {
              throw new BridgeRejection(
                409,
                Reason.SW_PROVIDER_RESOURCE_EXISTS,
                `Lima VM ${targetName} already exists`,
              );
            }
            vmName = sanitizeLimaVmName(`sw-${instanceId}-${targetName}`);
            resourceId = `res_lima_${seq++}_${vmName}`;
            generation = 1;
          }

          const cloned = await runner.exec(["clone", cap.cloneVmName, vmName]);
          if (cloned.exitCode !== 0) {
            throw new Error(`limactl clone failed during restore: ${textErr(cloned)}`);
          }
          const started = await runner.exec(["start", vmName]);
          if (started.exitCode !== 0) {
            throw new Error(`limactl start failed during restore: ${textErr(started)}`);
          }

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
          vms.set(vmName, rec);
          const live = await listLimaEntries();
          const receipt: CaptureReceipt = {
            action: "restore",
            capture: scopedCapture,
            resource: toResource(rec, live.get(vmName)),
            repeated: false,
            native: { vmName, captureId, mode },
          };
          if (key) {
            ops.set(key, { key, verb: "restore", target: targetName, status: 200, receipt });
          }
          return jsonRes(receipt, 200);
        }

        // ---- Retire capture ----
        const capDelMatch = pathname.match(/^\/v1\/captures\/([^/]+)$/);
        if (capDelMatch && method === "DELETE") {
          const captureId = decodeURIComponent(capDelMatch[1]!);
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
          return jsonRes({ deleted: true, capture_id: captureId }, 200);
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
          if (key && ops.has(key)) {
            const prev = ops.get(key)!;
            return jsonRes({ ...prev.receipt, repeated: true }, 200, {
              "idempotent-replayed": "true",
            });
          }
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
          const del = await runner.exec(["delete", "--force", rec.vmName]);
          if (del.exitCode !== 0) {
            throw new Error(`limactl delete failed: ${textErr(del)}`);
          }
          vms.delete(rec.vmName);
          const receipt: AllocationReceipt = {
            action: "delete",
            resource: beforeResource,
            repeated: false,
            native: { vmName: rec.vmName },
          };
          if (key) {
            ops.set(key, { key, verb: "delete", target: rec.resourceId, status: 200, receipt });
          }
          return jsonRes(receipt, 200);
        }

        // ---- Start / Stop ----
        if (method === "POST" && (sub === "start" || sub === "stop")) {
          const key = typeof body.key === "string" ? body.key : "";
          const opKey = key ? `${key}:${sub}` : "";
          if (opKey && ops.has(opKey)) {
            const prev = ops.get(opKey)!;
            return jsonRes({ ...prev.receipt, repeated: true }, 200, {
              "idempotent-replayed": "true",
            });
          }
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
            if (opKey) ops.set(opKey, { key: opKey, verb: sub, target: rec.forgeName, status: 200, receipt });
            return jsonRes(receipt, 200);
          }
          const moved = await runner.exec([sub, rec.vmName]);
          if (moved.exitCode !== 0) {
            throw new Error(`limactl ${sub} failed: ${textErr(moved)}`);
          }
          rec.generation += 1;
          const after = await listLimaEntries();
          const receipt: TransitionReceipt = {
            action: sub,
            resource: toResource(rec, after.get(rec.vmName)),
            changed: true,
            repeated: false,
            native: { vmName: rec.vmName },
          };
          if (opKey) ops.set(opKey, { key: opKey, verb: sub, target: rec.forgeName, status: 200, receipt });
          return jsonRes(receipt, 200);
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

          const shellArgs = [
            "shell",
            "--workdir",
            cwd,
            rec.vmName,
            "--",
            ...(envPairs.length > 0 ? ["env", ...envPairs] : []),
            ...(argv as string[]),
          ];
          const ran = await runner.exec(shellArgs, { stdin, timeoutMs });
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
          if (key && ops.has(key)) {
            const prev = ops.get(key)!;
            return jsonRes({ ...prev.receipt, repeated: true }, 200, {
              "idempotent-replayed": "true",
            });
          }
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

          const captureId = `limacap_${seq++}`;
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
          const liveAfter = await listLimaEntries();
          const scopedCapture = `${instanceId}::${captureId}`;
          const receipt: CaptureReceipt = {
            action: "checkpoint",
            capture: scopedCapture,
            resource: toResource(rec, liveAfter.get(rec.vmName)),
            repeated: false,
            native: { captureId, cloneVmName },
          };
          if (key) {
            ops.set(key, { key, verb: "capture", target: rec.forgeName, status: 200, receipt });
          }
          return jsonRes(receipt, 200);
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
  });

  chmodSync(unixSocket, 0o600);

  return {
    unixSocket,
    guestHome,
    async close() {
      await server.stop(true);
      try {
        const st = lstatSync(unixSocket, { throwIfNoEntry: false });
        if (st?.isSocket()) unlinkSync(unixSocket);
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
