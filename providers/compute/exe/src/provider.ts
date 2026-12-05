/**
 * Forge compute provider for `exe.dev` persistent Linux VMs.
 *
 * All outbound traffic travels through `forge-broker` over a single static HTTPS
 * destination (`POST https://exe.dev/exec` with `Authorization: Bearer <EXE_DEV_API_KEY>`
 * injected by the broker).
 */
import { createHash } from "node:crypto";
import { posix } from "node:path";
import {
  admitRestoreInto,
  admitVerb,
  buildForgeMetadata,
  commentMatchesVmName,
  defaultLookupByAttempt,
  defineComputeProvider,
  fetchOperationState,
  SW_META_ACCOUNT_SCOPE,
  SW_META_ATTEMPT,
  SW_META_INSTANCE,
  SW_META_LEASE_UNTIL,
  SW_META_MANAGED,
  SW_META_OWNER_DAEMON,
  SW_META_REAP_ACTION,
  DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
  DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS,
  DEFAULT_GUEST_EXEC_READY_POLL_MS,
  DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
  DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
  ExecConcurrencyGuard,
  isFatalExecProbeError,
  sha256Hex,
  verifyStagedFile,
  waitForExecReady,
  FoundResult,
  inferResidencyFromRegion,
  invalidUpstreamEnvelope,
  isOwnedMachine,
  mapUpstreamHttpError,
  NetError,
  orUnknown,
  OutcomeUnknown,
  parseUpstreamJson,
  Ran,
  readBenchmarkNote,
  readForgeMeta,
  Reason,
  Refusal,
  requireExitStatus,
  scopeCapture,
  shellQuote,
  State,
  unscopeCaptureOrRefuse,
  verbStartsFrom,
  type AccountIdentity,
  type AllocateContext,
  type AllocateRequest,
  type AllocationReceipt,
  type Attempted,
  type CaptureReceipt,
  type CaptureRef,
  type ComputeInstance,
  type ComputeProviderApp,
  type DeleteRequest,
  type EffectContext,
  type Found,
  type GuestExec,
  type HttpResponse,
  type InventoryPage,
  type InventoryQuery,
  type JsonValue,
  type LifecycleAction,
  type LookupContext,
  type MachineState,
  type Net,
  type PreviewAccess,
  type PriceTier,
  type ProviderEconomics,
  type RanResult,
  type ReadContext,
  type ReadinessReading,
  type Resource,
  type RestoreRequest,
  type RunOutputWriter,
  type RunRequest,
  type Target,
  type TransitionReceipt,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export const DEFAULT_EXE_BASE = "https://exe.dev";
const DESTINATION = "exe";

export const INLINE_STDIN_MAX_BYTES = 32 * 1024;
// exe.dev POST /exec enforces a 64 KiB (65,536 B) HTTP body limit;
// 45 KiB raw encodes to 61,440 B base64 (~61.6 KiB with the ssh wrapper).
export const STAGE_STDIN_CHUNK_BYTES = 45 * 1024;
export const STAGE_STDIN_CONCURRENCY = 8;
const MAX_EXE_COMMENT_LEN = 195;

export interface ExeConfig {
  cpu?: number;
  memory_gib?: number;
  disk_gib?: number;
  image?: string;
  /** Optional paused snapshot VM name (from `capture`) to clone new VMs from. */
  from?: string;
  region?: string;
  tag?: string;
  egress?: "all" | "integrations";
  proxy_port?: number;
  max_vms?: number;
  max_memory_mib?: number;
  benchmark_history_path?: string;
}

export interface ExeVm {
  vm_name: string;
  status?: string;
  allocated_cpus?: number;
  memory_capacity_bytes?: number;
  disk_capacity_bytes?: number;
  region?: string;
  region_display?: string;
  https_url?: string;
  proxy_port?: number;
  proxy_share?: string;
  tags?: string[];
  comment?: string;
  image?: string;
  egress_policy?: string;
  created_at?: string;
  updated_at?: string;
  generation?: number;
}

interface ExeOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export interface ParsedExeComment {
  instance?: string;
  attempt?: string;
  name?: string;
  ownerDaemon?: string;
  accountScope?: string;
  leaseUntil?: string;
  reapAction?: string;
}

export const EXE_TIERS: Array<{ size: string; vcpu: number; memory_mib: number; running_rate: number }> = [
  { size: "standard-2x8", vcpu: 2, memory_mib: 8192, running_rate: 0.0 },
  { size: "medium-4x16", vcpu: 4, memory_mib: 16384, running_rate: 0.0 },
  { size: "large-8x32", vcpu: 8, memory_mib: 32768, running_rate: 0.0 },
];

function slugify(raw: string, maxLen = 20): string {
  const s = raw.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return (s || "exe").slice(0, maxLen).replace(/-+$/, "") || "exe";
}

/** Formats a DNS-safe exe.dev VM name (lowercase alphanumeric + hyphen). */
/** Validates a relative `under_home` working directory so it cannot escape `$HOME`. */
export function isAllowedUnderHome(underHome: string): boolean {
  if (typeof underHome !== "string" || underHome.length === 0 || underHome.includes("\0")) return false;
  if (underHome.startsWith("/") || underHome.startsWith("~")) return false;
  const cwd = `/root/${underHome}`;
  return posix.normalize(cwd) === cwd && (cwd === "/root" || cwd.startsWith("/root/"));
}

export function normalizeExeVmName(raw: string): string {
  const cleaned = raw.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "");
  const prefixed = /^[a-z]/.test(cleaned) ? cleaned : `fg-${cleaned}`;
  return prefixed.slice(0, 48).replace(/-+$/, "") || "fg-vm";
}

export function exeInstanceTag(instanceId: string): string {
  return `forge-inst-${slugify(instanceId, 24)}`;
}

export function exeSnapshotPrefix(instanceId: string): string {
  return `fgsnap-${slugify(instanceId, 14)}-`;
}

export function exeSnapshotNameFor(instanceId: string, key: string): string {
  const digest = createHash("sha256").update(`${instanceId}\0${key}`).digest("hex").slice(0, 16);
  return `${exeSnapshotPrefix(instanceId)}${digest}`;
}

export function encodeExeComment(
  instanceId: string,
  attemptKey: string,
  logicalName: string,
  metadata?: Readonly<Record<string, string>>,
): string {
  if (!metadata) {
    return `fg|v1|${instanceId}|${attemptKey}|${logicalName}`.slice(0, MAX_EXE_COMMENT_LEN);
  }
  const ownerDaemon = readForgeMeta(metadata, SW_META_OWNER_DAEMON);
  const accountScope = readForgeMeta(metadata, SW_META_ACCOUNT_SCOPE);
  const leaseUntil = readForgeMeta(metadata, SW_META_LEASE_UNTIL);
  const reapAction = readForgeMeta(metadata, SW_META_REAP_ACTION);
  const extras: string[] = [];
  if (ownerDaemon) extras.push(`d=${ownerDaemon}`);
  if (reapAction) extras.push(`r=${reapAction === "delete" ? "d" : "s"}`);
  if (leaseUntil) extras.push(`l=${leaseUntil}`);
  if (accountScope) extras.push(`s=${accountScope}`);
  if (extras.length === 0) {
    return `fg|v1|${instanceId}|${attemptKey}|${logicalName}`.slice(0, MAX_EXE_COMMENT_LEN);
  }
  let out = `fg|v2|${instanceId}|${attemptKey}|${logicalName}`;
  for (const field of extras) {
    if (out.length + 1 + field.length <= MAX_EXE_COMMENT_LEN) out += `|${field}`;
  }
  return out.slice(0, MAX_EXE_COMMENT_LEN);
}

export function parseExeComment(comment?: string): ParsedExeComment {
  if (!comment) return {};
  if (comment.startsWith("fg|v1|")) {
    const parts = comment.split("|");
    return parts.length >= 5
      ? { instance: parts[2] || undefined, attempt: parts[3] || undefined, name: parts.slice(4).join("|") || undefined }
      : {};
  }
  if (comment.startsWith("fg|v2|")) {
    const parts = comment.split("|");
    if (parts.length < 5) return {};
    const parsed: ParsedExeComment = { instance: parts[2] || undefined, attempt: parts[3] || undefined, name: parts[4] || undefined };
    for (const field of parts.slice(5)) {
      const eq = field.indexOf("=");
      if (eq <= 0) continue;
      const k = field.slice(0, eq);
      const v = field.slice(eq + 1);
      if (!v) continue;
      if (k === "d") parsed.ownerDaemon = v;
      else if (k === "s") parsed.accountScope = v;
      else if (k === "l") parsed.leaseUntil = v;
      else if (k === "r") parsed.reapAction = v === "d" ? "delete" : v === "s" ? "stop" : v;
    }
    return parsed;
  }
  return {};
}

function exeCommentToMetadata(meta: ParsedExeComment): Record<string, string> | undefined {
  if (!meta.instance && !meta.attempt) return undefined;
  return {
    [SW_META_MANAGED]: "true",
    ...(meta.instance ? { [SW_META_INSTANCE]: meta.instance } : {}),
    ...(meta.attempt ? { [SW_META_ATTEMPT]: meta.attempt } : {}),
    ...(meta.ownerDaemon ? { [SW_META_OWNER_DAEMON]: meta.ownerDaemon } : {}),
    ...(meta.accountScope ? { [SW_META_ACCOUNT_SCOPE]: meta.accountScope } : {}),
    ...(meta.leaseUntil ? { [SW_META_LEASE_UNTIL]: meta.leaseUntil } : {}),
    ...(meta.reapAction ? { [SW_META_REAP_ACTION]: meta.reapAction } : {}),
  };
}

function mapExeState(raw?: string): MachineState {
  const s = (raw ?? "running").toLowerCase();
  if (s === "running") return State.running();
  if (s === "paused" || s === "stopped") return State.stopped();
  if (s === "error" || s === "failed") return State.broken(raw ?? "failed");
  return State.moving(raw ?? "starting");
}

function vmMemoryMiB(vm: ExeVm, fallbackMiB: number): number {
  return typeof vm.memory_capacity_bytes === "number" && vm.memory_capacity_bytes > 0
    ? Math.max(128, Math.round(vm.memory_capacity_bytes / (1024 * 1024)))
    : fallbackMiB;
}

function hasValidComment(vm: ExeVm, meta: ParsedExeComment): boolean {
  return commentMatchesVmName({ recordedName: meta.name, actualName: vm.vm_name, normalize: normalizeExeVmName });
}

function vmLogicalName(vm: ExeVm): string {
  const meta = parseExeComment(vm.comment);
  return meta.name && hasValidComment(vm, meta) ? meta.name : vm.vm_name;
}

function vmToResource(vm: ExeVm, defaultMemMiB: number, cachedMeta?: Readonly<Record<string, string>>): Resource {
  const parsed = parseExeComment(vm.comment);
  const commentMeta = hasValidComment(vm, parsed) ? exeCommentToMetadata(parsed) : undefined;
  const mergedMeta = commentMeta || cachedMeta ? { ...(cachedMeta ?? {}), ...(commentMeta ?? {}) } : undefined;
  const state = mapExeState(vm.status);
  return {
    id: vm.vm_name,
    name: vmLogicalName(vm),
    external_id: vm.vm_name,
    generation: vm.generation ?? 1,
    state,
    platform: { os: "linux", arch: "amd64" },
    memory_mib: vmMemoryMiB(vm, defaultMemMiB),
    actions: ["start", "stop"],
    ...(vm.https_url && state.kind === "running" ? { address: vm.https_url.replace(/\/+$/, "") } : {}),
    ...(mergedMeta && Object.keys(mergedMeta).length > 0 ? { metadata: mergedMeta } : {}),
  };
}

function parseExeError(res: HttpResponse): string {
  const text = res.text().trim();
  if (!text) return `HTTP ${res.status}`;
  try {
    const parsed = JSON.parse(text) as { error?: string; message?: string };
    return parsed.error ?? parsed.message ?? text;
  } catch {
    return text;
  }
}

export function isTagScopedKeyError(res: HttpResponse): boolean {
  if (res.status !== 422) return false;
  const msg = parseExeError(res).toLowerCase();
  return msg.includes("ssh key scoped to tag") || msg.includes("scoped to tag");
}

/** Parses framed base64 stdout/stderr + exit code emitted by our SSH exec wrapper. */
export function parseFramedExeOutput(
  raw: string,
  marker: string,
): { exitCode: number | undefined; stdout: Buffer; stderr: Buffer; framed: boolean } {
  const outStart = `<<FG_OUT_S_${marker}>>`;
  const outEnd = `<<FG_OUT_E_${marker}>>`;
  const errStart = `<<FG_ERR_S_${marker}>>`;
  const errEnd = `<<FG_ERR_E_${marker}>>`;
  const codePrefix = `<<FG_EXIT_${marker}:`;
  const osIdx = raw.indexOf(outStart);
  const oeIdx = raw.indexOf(outEnd);
  const esIdx = raw.indexOf(errStart);
  const eeIdx = raw.indexOf(errEnd);
  const cIdx = raw.indexOf(codePrefix);

  if (osIdx >= 0 && oeIdx > osIdx && esIdx >= 0 && eeIdx > esIdx && cIdx >= 0) {
    const outB64 = raw.slice(osIdx + outStart.length, oeIdx).replace(/\s+/g, "");
    const errB64 = raw.slice(esIdx + errStart.length, eeIdx).replace(/\s+/g, "");
    const cEnd = raw.indexOf(">>", cIdx + codePrefix.length);
    if (cEnd > cIdx) {
      const codeRaw = raw.slice(cIdx + codePrefix.length, cEnd).trim();
      const parsed = /^-?\d+$/.test(codeRaw) ? Number.parseInt(codeRaw, 10) : undefined;
      return {
        exitCode: parsed,
        stdout: outB64 ? Buffer.from(outB64, "base64") : Buffer.alloc(0),
        stderr: errB64 ? Buffer.from(errB64, "base64") : Buffer.alloc(0),
        framed: true,
      };
    }
  }
  return { exitCode: undefined, stdout: Buffer.from(raw, "utf8"), stderr: Buffer.alloc(0), framed: false };
}

/**
 * exe.dev answered 403: the API token lacks permission for the command. Same wire error as
 * before (a `SW_PROVIDER_FAILED` refusal); the subclass only lets the readiness probe tell a
 * permanent denial from a VM that is still coming up.
 */
class ExePermissionDenied extends Refusal {}

class ExeInstance implements ComputeInstance {
  private readonly defaultCpu: number;
  private readonly defaultMemGiB: number;
  private readonly defaultMemMiB: number;
  private readonly defaultDiskGiB: number;
  private readonly instTag: string;
  private readonly snapPrefix: string;
  private tagScopedKey = false;
  private readonly scopedKeyCreatedVms = new Set<string>();
  private readonly metadataByVm = new Map<string, Record<string, string>>();
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;

  constructor(
    private readonly instanceId: string,
    private readonly config: ExeConfig,
    private readonly net: Net,
    runtimeOptions: Required<Omit<ExeProviderOptions, "base">>,
  ) {
    this.defaultCpu = config.cpu ?? 2;
    this.defaultMemGiB = config.memory_gib ?? 8;
    this.defaultMemMiB = this.defaultMemGiB * 1024;
    this.defaultDiskGiB = config.disk_gib ?? 25;
    this.instTag = exeInstanceTag(instanceId);
    this.snapPrefix = exeSnapshotPrefix(instanceId);
    this.execGuard = new ExecConcurrencyGuard({
      provider: "exe.dev",
      instanceId,
      maxGlobal: runtimeOptions.maxConcurrentExecGlobal,
      maxPerSandbox: runtimeOptions.maxConcurrentExecPerSandbox,
      waitMs: runtimeOptions.execSemaphoreWaitMs,
    });
    this.guestExecReadyTimeoutMs = runtimeOptions.guestExecReadyTimeoutMs;
    this.guestExecReadyPollMs = runtimeOptions.guestExecReadyPollMs;
    this.guestExecProbeTimeoutSeconds = runtimeOptions.guestExecProbeTimeoutSeconds;
  }

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    try {
      const who = await this.execApi("account", "whoami --json", { timeoutMs: 10_000, signal: cx.signal });
      if (who.status === 200) {
        const parsed = parseUpstreamJson<{ id?: string; user_id?: string; account_id?: string; email?: string }>(who, {
          provider: "exe",
          action: "inventory",
          isWrite: false,
        });
        const opaqueId = parsed.id?.trim() || parsed.user_id?.trim() || parsed.account_id?.trim();
        if (opaqueId) return { kind: "exe", accountId: opaqueId };
        if (parsed.email?.trim()) {
          const hashed = createHash("sha256").update(parsed.email.trim().toLowerCase(), "utf8").digest("hex").slice(0, 32);
          return { kind: "exe", accountId: `email:${hashed}` };
        }
      }
    } catch {
      // Optional identity lookup.
    }
    return undefined;
  }

  private fallbackResource(name: string): Resource {
    return { id: name, name, generation: 0, state: State.stopped(), platform: { os: "linux", arch: "amd64" }, memory_mib: this.defaultMemMiB, actions: ["start", "stop"] };
  }

  private resolveMetadata(cx: AllocateContext | EffectContext, request?: AllocateRequest): Record<string, string> {
    const base =
      cx.metadata && Object.keys(cx.metadata).length > 0
        ? { ...cx.metadata }
        : {
            ...buildForgeMetadata({
              attemptKey: cx.key,
              instanceId: this.instanceId,
              daemon: cx.daemon,
              leaseUntil: request?.lease_until,
              reapAction: request?.reap_action,
              requestMetadata: request?.metadata,
            }),
          };
    if (request?.purpose && !base["forge.purpose"]) base["forge.purpose"] = request.purpose;
    return base;
  }

  private async execApi(
    action: string,
    command: string,
    opts?: { idempotencyKey?: string; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<HttpResponse> {
    try {
      const headers: Record<string, string> = { "Content-Type": "text/plain; charset=utf-8" };
      if (opts?.idempotencyKey) headers["Idempotency-Key"] = opts.idempotencyKey;
      const res = await this.net.http(DESTINATION, {
        method: "POST",
        path: "/exec",
        body: command,
        headers,
        timeoutMs: opts?.timeoutMs,
        signal: opts?.signal,
      });
      if (res.status === 401) {
        throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "exe.dev rejected the API token (401 unauthorized)").withAction(action);
      }
      if (res.status === 403) {
        throw new ExePermissionDenied(
          Reason.SW_PROVIDER_FAILED,
          `exe.dev denied command (${parseExeError(res)}); ensure EXE_DEV_API_KEY permits new,ls,ssh,rm,pause,resume,cp,share,whoami`,
        ).withAction(action);
      }
      if (res.status === 429) {
        throw new Refusal(Reason.SW_PROVIDER_FAILED, `exe.dev rate limited ${action}: ${parseExeError(res)}`).withAction(action);
      }
      if (res.status >= 500) {
        throw new OutcomeUnknown(action, `exe.dev returned HTTP ${res.status}: ${parseExeError(res)}`);
      }
      return res;
    } catch (err) {
      if (err instanceof Refusal || err instanceof OutcomeUnknown) throw err;
      throw new OutcomeUnknown(action, err instanceof NetError || err instanceof Error ? err.message : String(err));
    }
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<ExeOperation>(key, {
      http: {
        net: this.net,
        destination: DESTINATION,
        path: `/v1/operations/${encodeURIComponent(key)}`,
        notFoundStatuses: [403, 405],
        unauthorizedMessage: "exe.dev rejected credentials (401)",
        signal,
      },
    });
  }

  private isOwned(vm: ExeVm): boolean {
    if (
      !this.scopedKeyCreatedVms.has(vm.vm_name) &&
      Array.isArray(vm.tags) &&
      vm.tags.some((t) => t.startsWith("forge-inst-") && t !== this.instTag)
    ) {
      return false;
    }
    const parsed = parseExeComment(vm.comment);
    const hasForgeComment = Boolean(parsed.instance || parsed.name || parsed.attempt);
    const validComment = hasValidComment(vm, parsed);
    const staleForgeComment = hasForgeComment && !validComment;
    // Never fall back to shared configured tags (e.g. `tag: forge`) when a VM carries a
    // stale Forge snapshot comment (`!validComment`); require `this.instTag` or session state.
    const allowedTags = staleForgeComment ? [this.instTag] : [this.instTag, ...this.configuredTags()];
    return isOwnedMachine(
      {
        name: vm.vm_name,
        metadata: validComment ? exeCommentToMetadata(parsed) : this.metadataByVm.get(vm.vm_name),
        tags: vm.tags,
        commentMetadata:
          parsed.instance || parsed.name
            ? { managed: true, instance: parsed.instance, ownerDaemon: parsed.ownerDaemon, recordedName: parsed.name }
            : undefined,
      },
      {
        instanceId: this.instanceId,
        normalizeName: normalizeExeVmName,
        allowedTags,
        excludeNamePrefixes: ["fgsnap-"],
        knownOwnedIds: this.scopedKeyCreatedVms,
      },
    );
  }

  private async listAllVms(signal?: AbortSignal): Promise<{ all: ExeVm[]; owned: ExeVm[]; snapshots: ExeVm[] }> {
    const res = await this.execApi("inventory", "ls --json", { signal });
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, { provider: "exe", action: "inventory", isWrite: false });
    }
    const parsed = parseUpstreamJson<unknown>(res, {
      provider: "exe",
      action: "inventory",
      isWrite: false,
    });
    if (!parsed || typeof parsed !== "object" || !Array.isArray((parsed as { vms?: unknown }).vms)) {
      throw invalidUpstreamEnvelope(res, "{ vms: [...] }", {
        provider: "exe",
        action: "inventory",
        isWrite: false,
      });
    }
    const all = (parsed as { vms: ExeVm[] }).vms;
    return {
      all,
      owned: all.filter((v) => this.isOwned(v)),
      snapshots: all.filter((v) => v.vm_name.startsWith(this.snapPrefix)),
    };
  }

  private findOwned(owned: ExeVm[], nameOrId: string): ExeVm | undefined {
    return owned.find((v) => v.vm_name === nameOrId || vmLogicalName(v) === nameOrId);
  }

  private configuredTags(): string[] {
    return (this.config.tag ?? "").split(",").map((t) => t.trim()).filter(Boolean);
  }

  private buildTags(): string {
    return [...new Set<string>([this.instTag, ...this.configuredTags()])].join(",");
  }

  private toResource(vm: ExeVm, fallbackMemMiB = this.defaultMemMiB): Resource {
    return vmToResource(vm, fallbackMemMiB, this.metadataByVm.get(vm.vm_name));
  }

  private async labelClonedVm(
    action: "create" | "restore",
    vmName: string,
    comment: string,
    metadata: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<boolean> {
    let appliedCustomTags = false;
    if (!this.tagScopedKey) {
      try {
        const tagRes = await this.execApi(action, `tag ${vmName} ${this.buildTags().split(",").join(" ")}`, { signal });
        if (tagRes.status >= 200 && tagRes.status < 300) appliedCustomTags = true;
        else if (isTagScopedKeyError(tagRes)) this.tagScopedKey = true;
      } catch {
        // Best-effort tag if token lacks tag permission.
      }
    }
    try {
      await this.execApi(action, `comment ${vmName} ${shellQuote(comment)}`, { signal });
    } catch {
      // Best-effort comment.
    }
    this.metadataByVm.set(vmName, metadata);
    return appliedCustomTags;
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { owned } = await this.listAllVms(cx.signal);
      const wanted = query.names.length > 0 ? new Set(query.names) : undefined;
      const filtered = wanted ? owned.filter((v) => wanted.has(vmLogicalName(v)) || wanted.has(v.vm_name)) : owned;
      return {
        resources: filtered.map((v) => this.toResource(v)),
        coverage: [{ scope: "inventory", status: "checked", complete: true }],
      };
    } catch (err) {
      if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) throw err;
      return {
        resources: [],
        coverage: [{ scope: "inventory", status: "unavailable", complete: false, detail: err instanceof Error ? err.message : String(err) }],
      };
    }
  }

  async allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const logicalName = request.name ?? `exe-${cx.key.slice(0, 12)}`;
    const vmName = normalizeExeVmName(logicalName);
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
        const vm = prev.operation.response as ExeVm;
        if (vmLogicalName(vm) !== logicalName && vm.vm_name !== vmName) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${vmLogicalName(vm)}, not ${logicalName}`)
            .withAction("create")
            .withResource(logicalName);
        }
        return { action: "create", resource: this.toResource(vm), repeated: true, native: vm as unknown as JsonValue };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    const { all, owned } = await this.listAllVms(cx.signal);
    const byAttempt = owned.find((v) => {
      const p = parseExeComment(v.comment);
      return (hasValidComment(v, p) && p.attempt === cx.key) || readForgeMeta(this.metadataByVm.get(v.vm_name), SW_META_ATTEMPT) === cx.key;
    });
    if (byAttempt) {
      if (vmLogicalName(byAttempt) !== logicalName && byAttempt.vm_name !== vmName) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${vmLogicalName(byAttempt)}, not ${logicalName}`)
          .withAction("create")
          .withResource(logicalName);
      }
      // A fresh list read says this key's VM exists. Prove its exec channel before reporting
      // running: the first attempt may have failed exactly on this probe.
      await this.probeIfRunning(byAttempt.vm_name, byAttempt.status, "create", cx.signal, logicalName);
      return { action: "create", resource: this.toResource(byAttempt), repeated: true, native: byAttempt as unknown as JsonValue };
    }

    const existing = this.findOwned(owned, logicalName) ?? all.find((v) => v.vm_name === vmName);
    if (existing) admitVerb("allocate", logicalName, { kind: "listed", state: mapExeState(existing.status) });

    const reqMemGiB = request.spec.memory_mib !== undefined ? Math.max(1, Math.ceil(request.spec.memory_mib / 1024)) : this.defaultMemGiB;
    const metadata = this.resolveMetadata(cx, request);
    const comment = encodeExeComment(this.instanceId, cx.key, logicalName, metadata);

    if (this.config.from) {
      const fromRaw = this.config.from.trim();
      const fromSnap = fromRaw.includes("::") ? fromRaw.slice(fromRaw.indexOf("::") + 2) : fromRaw;
      const cpRes = await this.execApi("create", `cp ${fromSnap} ${vmName} --json`, { idempotencyKey: cx.key, timeoutMs: 120_000, signal: cx.signal });
      if (cpRes.status === 200 || cpRes.status === 201) {
        const cloned = parseUpstreamJson<ExeVm>(cpRes, {
          provider: "exe",
          action: "create",
          resource: logicalName,
          isWrite: true,
        });
        if (!cloned || typeof cloned !== "object" || Array.isArray(cloned)) {
          throw invalidUpstreamEnvelope(cpRes, "JSON object describing cloned VM", {
            provider: "exe",
            action: "create",
            resource: logicalName,
            isWrite: true,
          });
        }
        const resolvedVmName = cloned.vm_name || vmName;
        const appliedCustomTags = await this.labelClonedVm("create", resolvedVmName, comment, metadata, cx.signal);
        this.scopedKeyCreatedVms.add(resolvedVmName);
        const normalized: ExeVm = {
          ...cloned,
          vm_name: resolvedVmName,
          status: cloned.status ?? "paused",
          memory_capacity_bytes: cloned.memory_capacity_bytes ?? reqMemGiB * 1024 * 1024 * 1024,
          comment,
          tags: appliedCustomTags ? this.buildTags().split(",") : cloned.tags?.length ? cloned.tags : this.configuredTags(),
        };
        await this.probeIfRunning(resolvedVmName, normalized.status, "create", cx.signal, logicalName);
        return { action: "create", resource: this.toResource(normalized, reqMemGiB * 1024), repeated: cpRes.header("idempotent-replayed") === "true", native: normalized as unknown as JsonValue };
      }
      if (cpRes.status === 409 || parseExeError(cpRes).toLowerCase().includes("already exists")) {
        throw new Refusal(Reason.SW_PROVIDER_RESOURCE_EXISTS, parseExeError(cpRes))
          .withAction("create")
          .withResource(logicalName)
          .withConstraint(verbStartsFrom("allocate"));
      }
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `create ${logicalName} from snapshot ${fromSnap} failed (${cpRes.status}): ${parseExeError(cpRes)}`)
        .withAction("create")
        .withResource(logicalName);
    }

    const buildCreateCommand = (includeTag: boolean): string => {
      const args = ["new", `--name=${vmName}`, `--cpu=${this.defaultCpu}`, `--memory=${reqMemGiB}GB`, `--disk=${this.defaultDiskGiB}GB`];
      if (includeTag) args.push(`--tag=${this.buildTags()}`);
      args.push(`--comment=${shellQuote(comment)}`, "--no-email", "--json");
      if (this.config.image) args.push(`--image=${shellQuote(this.config.image)}`);
      if (this.config.egress) args.push(`--egress=${this.config.egress}`);
      return args.join(" ");
    };

    let usedTagFlag = !this.tagScopedKey;
    let res = await this.execApi("create", buildCreateCommand(usedTagFlag), { idempotencyKey: cx.key, timeoutMs: 90_000, signal: cx.signal });
    if (usedTagFlag && isTagScopedKeyError(res)) {
      this.tagScopedKey = true;
      usedTagFlag = false;
      res = await this.execApi("create", buildCreateCommand(false), { idempotencyKey: cx.key, timeoutMs: 90_000, signal: cx.signal });
    }
    if (res.status === 200 || res.status === 201) {
      const created = parseUpstreamJson<ExeVm>(res, {
        provider: "exe",
        action: "create",
        resource: logicalName,
        isWrite: true,
      });
      if (!created || typeof created !== "object" || Array.isArray(created)) {
        throw invalidUpstreamEnvelope(res, "JSON object describing created VM", {
          provider: "exe",
          action: "create",
          resource: logicalName,
          isWrite: true,
        });
      }
      const resolvedVmName = created.vm_name || vmName;
      this.metadataByVm.set(resolvedVmName, metadata);
      if (!usedTagFlag) {
        this.scopedKeyCreatedVms.add(resolvedVmName);
      }
      const normalized: ExeVm = {
        ...created,
        vm_name: resolvedVmName,
        status: created.status ?? "running",
        memory_capacity_bytes: created.memory_capacity_bytes ?? reqMemGiB * 1024 * 1024 * 1024,
        comment: created.comment ?? comment,
        tags: created.tags?.length ? created.tags : usedTagFlag ? this.buildTags().split(",") : this.configuredTags(),
      };
      await this.probeIfRunning(resolvedVmName, normalized.status, "create", cx.signal, logicalName);
      return { action: "create", resource: this.toResource(normalized, reqMemGiB * 1024), repeated: res.header("idempotent-replayed") === "true", native: normalized as unknown as JsonValue };
    }
    if (res.status === 409 || parseExeError(res).toLowerCase().includes("already exists")) {
      throw new Refusal(Reason.SW_PROVIDER_RESOURCE_EXISTS, parseExeError(res))
        .withAction("create")
        .withResource(logicalName)
        .withConstraint(verbStartsFrom("allocate"));
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, `create ${logicalName} failed (${res.status}): ${parseExeError(res)}`)
      .withAction("create")
      .withResource(logicalName);
  }

  async delete(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt> {
    const prev = await orUnknown("delete", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      if (prev.operation.method !== "DELETE") {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method}`)
          .withAction("delete")
          .withResource(request.id);
      }
      const vm = prev.operation.response as ExeVm;
      if (vm.vm_name !== request.id && vmLogicalName(vm) !== request.id) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} deleted ${vm.vm_name}, not ${request.id}`)
          .withAction("delete")
          .withResource(request.id);
      }
      return { action: "delete", resource: this.toResource(vm), repeated: true, native: vm as unknown as JsonValue };
    }

    const { owned } = await orUnknown("delete", () => this.listAllVms(cx.signal));
    const target = this.findOwned(owned, request.id);
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no exe.dev VM ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    const targetName = vmLogicalName(target);
    admitVerb("delete", targetName, { kind: "listed", state: mapExeState(target.status) });
    if ((target.generation ?? 1) !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${target.generation ?? 1}, not ${request.generation}`)
        .withAction("delete")
        .withResource(targetName);
    }

    const res = await this.execApi("delete", `rm ${target.vm_name} --json`, { idempotencyKey: cx.key, timeoutMs: 60_000, signal: cx.signal });
    if (res.status === 200 || res.status === 202 || res.status === 204) {
      const resource = this.toResource(target);
      this.scopedKeyCreatedVms.delete(target.vm_name);
      this.metadataByVm.delete(target.vm_name);
      let body: JsonValue = target as unknown as JsonValue;
      try {
        if (res.body.byteLength > 0) {
          body = parseUpstreamJson<JsonValue>(res, {
            provider: "exe",
            action: "delete",
            resource: targetName,
            isWrite: false,
          });
        }
      } catch {
        // Keep target snapshot on non-JSON response.
      }
      return { action: "delete", resource, repeated: res.header("idempotent-replayed") === "true", native: body };
    }
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, parseExeError(res)).withAction("delete").withResource(targetName);
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, `delete ${targetName} failed (${res.status}): ${parseExeError(res)}`)
      .withAction("delete")
      .withResource(targetName);
  }

  private async transition(action: LifecycleAction, cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const opKey = `${cx.key}:${action}`;
    try {
      const prev = await this.fetchOperation(opKey, cx.signal);
      if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
        const d = prev.operation.response as { vm: ExeVm; changed: boolean; action?: string };
        if (d.action && d.action !== action) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${d.action}, not ${action}`)
            .withAction(action)
            .withResource(target.resource);
        }
        return { action, resource: this.toResource(d.vm), changed: d.changed, repeated: true, native: d.vm as unknown as JsonValue };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    const { owned } = await orUnknown(action, () => this.listAllVms(cx.signal));
    const found = this.findOwned(owned, target.resource);
    const currentState = found ? mapExeState(found.status) : undefined;
    admitVerb(action, target.resource, found ? { kind: "listed", state: currentState! } : { kind: "unlisted" });
    if (target.generation !== undefined && (found!.generation ?? 1) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found!.generation ?? 1}, not ${target.generation}`)
        .withAction(action)
        .withResource(target.resource);
    }

    const wantState = action === "start" ? "running" : "stopped";
    if (currentState!.kind === wantState) {
      if (action === "start") {
        await this.probeIfRunning(found!.vm_name, found!.status, action, cx.signal, target.resource);
      }
      return { action, resource: this.toResource(found!), changed: false, repeated: false, native: found! as unknown as JsonValue };
    }

    if (action === "stop" && currentState!.kind === "running") {
      await this.syncGuestBestEffort(found!.vm_name, cx.signal);
    }

    const res = await this.execApi(action, `${action === "stop" ? "pause" : "resume"} ${found!.vm_name} --json`, {
      idempotencyKey: opKey,
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201 || res.status === 204) {
      let finalVm: ExeVm = { ...found!, status: action === "stop" ? "paused" : "running", generation: (found!.generation ?? 1) + 1 };
      try {
        if (res.body.byteLength > 0) {
          const parsed = parseUpstreamJson<{ status?: string; generation?: number; vm?: ExeVm }>(res, {
            provider: "exe",
            action,
            resource: target.resource,
            isWrite: false,
          });
          if (parsed.vm) {
            finalVm = parsed.vm;
          } else {
            if (parsed.status) finalVm.status = parsed.status;
            if (typeof parsed.generation === "number") finalVm.generation = parsed.generation;
          }
        }
      } catch {
        // Keep optimistic transitioned VM state.
      }
      // Only start proves the exec channel. A pause that still answers `running` while it
      // settles must not be probed: the probe would run out its budget against a stopping VM.
      if (action === "start") {
        await this.probeIfRunning(finalVm.vm_name, finalVm.status, action, cx.signal, target.resource);
      }
      return { action, resource: this.toResource(finalVm), changed: true, repeated: res.header("idempotent-replayed") === "true", native: finalVm as unknown as JsonValue };
    }
    throw new Refusal(Reason.SW_PROVIDER_FAILED, `${action} ${target.resource} failed (${res.status}): ${parseExeError(res)}`)
      .withAction(action)
      .withResource(target.resource);
  }

  start(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("start", cx, target);
  }

  stop(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return this.transition("stop", cx, target);
  }

  private async syncGuestBestEffort(vmName: string, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) return;
    const syncTimeoutMs = 30_000;
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    signal?.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => controller.abort(), syncTimeoutMs);
    try {
      await this.sshExecRaw(vmName, "sync", syncTimeoutMs, controller.signal);
    } catch {
      // Best-effort filesystem flush before pause so ext4 delalloc writes are
      // persisted; proceed to pause even if SSH is unreachable or times out.
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    }
  }

  /**
   * Sends one leaf guest-exec `POST /exec` command (a `ssh <vm> ...` body) under the
   * exec concurrency guard. Control-plane commands (`new`, `ls`, `rm`, `pause`,
   * `resume`, `cp`, `share`, `whoami`, `tag`, `comment`) never take a permit.
   */
  private async sshExecCommandLeaf(
    vmName: string,
    command: string,
    timeoutMs: number,
    signal: AbortSignal | undefined,
    action: string,
  ): Promise<HttpResponse> {
    let release: () => void;
    try {
      release = await this.execGuard.acquire(vmName, { resource: vmName, action, signal });
    } catch (err) {
      // Saturation is a refusal; an abort while queued maps like execApi's transport errors.
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
    }
    try {
      return await this.execApi(action, command, { timeoutMs, signal });
    } finally {
      release();
    }
  }

  /** Leaf `ssh <vm> 'echo <b64> | base64 -d | sh'` exec of a raw shell script. */
  private async sshExecLeaf(
    vmName: string,
    shellScript: string,
    timeoutMs: number,
    signal: AbortSignal | undefined,
    action: string,
    httpTimeoutMs?: number,
  ): Promise<HttpResponse> {
    const scriptB64 = Buffer.from(shellScript, "utf8").toString("base64");
    return this.sshExecCommandLeaf(
      vmName,
      `ssh ${vmName} 'echo ${scriptB64} | base64 -d | sh'`,
      httpTimeoutMs ?? Math.max(timeoutMs + 30_000, 60_000),
      signal,
      action,
    );
  }

  private async sshExecRaw(vmName: string, shellScript: string, timeoutMs: number, signal?: AbortSignal): Promise<string> {
    const res = await this.sshExecLeaf(vmName, shellScript, timeoutMs, signal, "run");
    if (res.status !== 200) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `exe.dev ssh ${vmName} failed (${res.status}): ${parseExeError(res)}`)
        .withAction("run")
        .withResource(vmName);
    }
    return res.text();
  }

  /**
   * A {@link GuestExec} over the SSH channel: wraps one command in the same framed
   * script style as {@link finishRun} so a real exit status, stdout and stderr are
   * recovered. A paused VM surfaces as `not_running` so readiness probes retry.
   */
  private guestExec(vmName: string): GuestExec {
    return async (command, options) => {
      const marker = options.tag.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 12) || "exec";
      const script = [
        `D=$(mktemp -d /tmp/fgexe.XXXXXX)`,
        `trap 'rm -rf "$D"' EXIT`,
        `( ${command} ) > "$D/out" 2> "$D/err"; RC=$?`,
        `printf '<<FG_OUT_S_${marker}>>'; base64 < "$D/out" | tr -d '\\n'; printf '<<FG_OUT_E_${marker}>>'`,
        `printf '<<FG_ERR_S_${marker}>>'; base64 < "$D/err" | tr -d '\\n'; printf '<<FG_ERR_E_${marker}>>'`,
        `printf '<<FG_EXIT_${marker}:%d>>' "$RC"`,
      ].join("; ");
      const res = await this.sshExecLeaf(vmName, script, options.timeoutSeconds * 1000, options.signal, "exec", options.httpTimeoutMs);
      if (res.status === 409) {
        return { kind: "not_running", state: State.stopped() };
      }
      if (res.status !== 200) {
        throw new Refusal(Reason.SW_PROVIDER_FAILED, `exe.dev ssh ${vmName} failed (${res.status}): ${parseExeError(res)}`)
          .withAction("exec")
          .withResource(vmName);
      }
      const parsed = parseFramedExeOutput(res.text(), marker);
      if (!parsed.framed) {
        throw new OutcomeUnknown("exec", `exe.dev SSH exec on ${vmName} returned an unframed response without an exit marker`);
      }
      return {
        kind: "ran",
        exitCode: parsed.exitCode ?? -1,
        stdout: parsed.stdout.toString("utf8"),
        stderr: parsed.stderr.toString("utf8"),
      };
    };
  }

  /** Probes the guest exec channel with `/bin/true` before reporting `state=running`. */
  private async probeExecReady(vmName: string, action: string, signal: AbortSignal | undefined, resource: string): Promise<void> {
    await waitForExecReady({
      exec: this.guestExec(vmName),
      resource,
      action,
      signal,
      // A token without `ssh` permission never becomes ready: refuse at once with the
      // actionable message rather than polling out the budget into an unknown outcome.
      isFatal: (err) => isFatalExecProbeError(err) || err instanceof ExePermissionDenied,
      timeoutMs: this.guestExecReadyTimeoutMs,
      pollMs: this.guestExecReadyPollMs,
      probeTimeoutSeconds: this.guestExecProbeTimeoutSeconds,
    });
  }

  /** Probes only when the settled state is running; never on stopped/paused results. */
  private async probeIfRunning(
    vmName: string,
    status: string | undefined,
    action: string,
    signal: AbortSignal | undefined,
    resource: string,
  ): Promise<void> {
    if (mapExeState(status).kind === "running") {
      await this.probeExecReady(vmName, action, signal, resource);
    }
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const { owned } = await this.listAllVms(cx.signal);
    const found = this.findOwned(owned, request.machine);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no exe.dev VM ${request.machine}`)
        .withAction("run")
        .withResource(request.machine);
    }
    const state = mapExeState(found.status);
    if (state.kind !== "running") return Ran.notRunning(state);

    const vmName = found.vm_name;
    const marker = cx.key.slice(0, 12);
    const envMap: Record<string, string> = { ...(request.env ?? {}) };
    if (request.terminal?.term && !envMap.TERM) envMap.TERM = request.terminal.term;
    if (request.terminal?.size) {
      envMap.COLUMNS = String(request.terminal.size.cols);
      envMap.LINES = String(request.terminal.size.rows);
    }
    const envPrefix = Object.entries(envMap).map(([k, v]) => `${k}=${shellQuote(v)}`).join(" ");
    const cmdParts = request.argv.map(shellQuote).join(" ");
    const baseCmd = envPrefix ? `env ${envPrefix} ${cmdParts}` : cmdParts;
    if (typeof request.dir === "object" && "under_home" in request.dir) {
      if (!isAllowedUnderHome(request.dir.under_home)) {
        throw new Refusal(
          Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
          `invalid working directory under_home: ${request.dir.under_home}`,
        )
          .withAction("exec")
          .withResource(request.machine);
      }
    }
    const cdPrefix =
      request.dir === "home"
        ? 'cd "${HOME:-.}" && '
        : typeof request.dir === "object" && "under_home" in request.dir
          ? `cd "\${HOME:-.}" && cd ${shellQuote(request.dir.under_home)} && `
          : "";
    const timeoutSecs = Math.max(1, Math.ceil(request.timeoutMs / 1000));
    const innerCore = `{ ${cdPrefix}${baseCmd}; }`;
    const runTarget =
      request.timeoutMs > 0
        ? `(if command -v timeout >/dev/null 2>&1; then timeout -k 2 ${timeoutSecs} sh -c ${shellQuote(innerCore)}; else sh -c ${shellQuote(innerCore)}; fi)`
        : innerCore;

    const frameTail = [
      `printf '<<FG_OUT_S_${marker}>>'; base64 < "$D/out" | tr -d '\\n'; printf '<<FG_OUT_E_${marker}>>'`,
      `printf '<<FG_ERR_S_${marker}>>'; base64 < "$D/err" | tr -d '\\n'; printf '<<FG_ERR_E_${marker}>>'`,
      `printf '<<FG_EXIT_${marker}:%d>>' "$RC"`,
    ];

    let stagedPath: string | undefined;
    let stdinRedirect = "</dev/null";
    if (request.stdin && request.stdin.byteLength > 0) {
      if (request.stdin.byteLength <= INLINE_STDIN_MAX_BYTES) {
        const b64 = Buffer.from(request.stdin).toString("base64");
        const script = [
          `D=$(mktemp -d /tmp/fgexe.XXXXXX)`,
          `trap 'rm -rf "$D"' EXIT`,
          `printf '%s' ${shellQuote(b64)} | base64 -d > "$D/in"`,
          `${runTarget} < "$D/in" > "$D/out" 2> "$D/err"; RC=$?`,
          ...frameTail,
        ].join("; ");
        return this.finishRun(vmName, script, marker, request.timeoutMs, output, cx.signal);
      }

      // Stage large binary stdin in parallel single-encoded 45 KiB chunks, then
      // assemble and verify the joined file. Chunk concurrency is capped at what the
      // exec guard lets one caller run against one VM, so staging cannot refuse itself.
      const safeKey = cx.key.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 16) || "stdin";
      stagedPath = `/tmp/fgexe-in-${safeKey}.bin`;
      const stagedDir = `/tmp/fgexe-in-${safeKey}.d`;
      const stageConcurrency = Math.min(STAGE_STDIN_CONCURRENCY, this.execGuard.maxParallelPerSandbox);
      const chunks: Array<{ partPath: string; b64: string }> = [];
      for (let off = 0, idx = 0; off < request.stdin.byteLength; off += STAGE_STDIN_CHUNK_BYTES, idx++) {
        chunks.push({
          partPath: `${stagedDir}/p${String(idx).padStart(6, "0")}`,
          b64: Buffer.from(request.stdin.subarray(off, off + STAGE_STDIN_CHUNK_BYTES)).toString("base64"),
        });
      }
      await this.sshExecRaw(vmName, `rm -rf ${shellQuote(stagedDir)} ${shellQuote(stagedPath)} && mkdir -p ${shellQuote(stagedDir)}`, 30_000, cx.signal);
      try {
        let next = 0;
        // The first failure stops every worker from taking another chunk.
        let failure: { error: unknown } | undefined;
        const uploadChunks = async (): Promise<void> => {
          while (true) {
            if (failure) return;
            if (cx.signal?.aborted) throw new OutcomeUnknown("run", "stdin staging aborted");
            const cur = next++;
            if (cur >= chunks.length) return;
            const item = chunks[cur]!;
            const res = await this.sshExecCommandLeaf(
              vmName,
              `ssh ${vmName} 'printf %s ${item.b64} | base64 -d > ${item.partPath}'`,
              60_000,
              cx.signal,
              "run",
            );
            if (res.status !== 200) {
              throw new Refusal(Reason.SW_PROVIDER_FAILED, `exe.dev ssh ${vmName} stdin chunk ${cur} failed (${res.status}): ${parseExeError(res)}`)
                .withAction("run")
                .withResource(vmName);
            }
          }
        };
        // Wait for every worker to settle, not just the first to fail: cleanup must not run
        // while a sibling still has an upload in flight.
        await Promise.all(
          Array.from({ length: Math.min(stageConcurrency, chunks.length) }, () =>
            uploadChunks().catch((error: unknown) => {
              failure ??= { error };
            }),
          ),
        );
        if (failure) throw failure.error;
        const verdict = await verifyStagedFile({
          exec: this.guestExec(vmName),
          resource: vmName,
          signal: cx.signal,
          remotePath: stagedPath,
          stagedDir,
          expectedBytes: request.stdin.byteLength,
          expectedSha256: sha256Hex(request.stdin),
          label: "forge-exe",
        });
        if (verdict.kind === "not_running") return Ran.notRunning(verdict.state);
      } catch (err) {
        await this.sshExecRaw(vmName, `rm -rf ${shellQuote(stagedDir)} ${shellQuote(stagedPath)}`, 15_000).catch(() => {});
        throw err;
      }
      stdinRedirect = `< ${shellQuote(stagedPath)}`;
    }

    const cleanupStaged = stagedPath ? `rm -f ${shellQuote(stagedPath)}; ` : "";
    const script = [
      `D=$(mktemp -d /tmp/fgexe.XXXXXX)`,
      `trap '${cleanupStaged}rm -rf "$D"' EXIT`,
      `${runTarget} ${stdinRedirect} > "$D/out" 2> "$D/err"; RC=$?`,
      ...frameTail,
    ].join("; ");
    return this.finishRun(vmName, script, marker, request.timeoutMs, output, cx.signal);
  }

  private async finishRun(
    vmName: string,
    script: string,
    marker: string,
    timeoutMs: number,
    output: RunOutputWriter,
    signal?: AbortSignal,
  ): Promise<RanResult> {
    const parsed = parseFramedExeOutput(await this.sshExecRaw(vmName, script, timeoutMs, signal), marker);
    if (parsed.stdout.byteLength > 0) await output.stdout(parsed.stdout);
    if (parsed.stderr.byteLength > 0) await output.stderr(parsed.stderr);
    if (!parsed.framed) {
      output.truncated();
      throw new OutcomeUnknown(
        "exec",
        `exe.dev SSH exec on ${vmName} returned an unframed or truncated response without an exit marker`,
      );
    }
    return Ran.exited(requireExitStatus(parsed.exitCode, `exe.dev SSH exec on ${vmName}`));
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
        const d = prev.operation.response as { capture: string; vm: ExeVm };
        return {
          action: "checkpoint",
          capture: d.capture.includes("::") ? d.capture : scopeCapture(this.instanceId, d.capture),
          resource: this.toResource(d.vm),
          repeated: true,
          native: d.vm as unknown as JsonValue,
        };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    const { owned, snapshots } = await this.listAllVms(cx.signal);
    const found = this.findOwned(owned, target.resource);
    admitVerb("capture", target.resource, found ? { kind: "listed", state: mapExeState(found.status) } : { kind: "unlisted" });
    if (target.generation !== undefined && (found!.generation ?? 1) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${found!.generation ?? 1}, not ${target.generation}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const snapVmName = exeSnapshotNameFor(this.instanceId, cx.key);
    const existingSnap = snapshots.find((s) => s.vm_name === snapVmName);
    if (existingSnap) {
      return { action: "checkpoint", capture: scopeCapture(this.instanceId, snapVmName), resource: this.toResource(found!), repeated: true, native: existingSnap as unknown as JsonValue };
    }

    const cpRes = await this.execApi("checkpoint", `cp ${found!.vm_name} ${snapVmName} --json`, { idempotencyKey: cx.key, timeoutMs: 120_000, signal: cx.signal });
    if (cpRes.status !== 200 && cpRes.status !== 201) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `exe.dev cp ${found!.vm_name} failed (${cpRes.status}): ${parseExeError(cpRes)}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }
    const snapVm = parseUpstreamJson<ExeVm>(cpRes, {
      provider: "exe",
      action: "checkpoint",
      resource: target.resource,
      isWrite: true,
    });
    if (!snapVm || typeof snapVm !== "object" || Array.isArray(snapVm)) {
      throw invalidUpstreamEnvelope(cpRes, "JSON object describing captured snapshot VM", {
        provider: "exe",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
      });
    }
    if (snapVm.status && mapExeState(snapVm.status).kind === "running") {
      await this.syncGuestBestEffort(snapVmName, cx.signal);
    }
    await this.execApi("checkpoint", `pause ${snapVmName} --json`, { timeoutMs: 60_000, signal: cx.signal }).catch(() => {});
    return {
      action: "checkpoint",
      capture: scopeCapture(this.instanceId, snapVmName),
      resource: this.toResource(found!),
      repeated: cpRes.header("idempotent-replayed") === "true",
      native: { ...snapVm, vm_name: snapVmName } as unknown as JsonValue,
    };
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    if (typeof request.capture !== "string" || request.capture.length === 0) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, "exe.dev restore requires a non-empty snapshot handle").withAction("restore");
    }
    const snapVmName = unscopeCaptureOrRefuse(this.instanceId, request.capture, "restore");
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
        const vm = prev.operation.response as ExeVm;
        return { action: "restore", capture: request.capture, resource: this.toResource(vm), repeated: true, native: vm as unknown as JsonValue };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    const { owned, snapshots } = await this.listAllVms(cx.signal);
    if (!snapshots.some((s) => s.vm_name === snapVmName)) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `exe.dev instance ${this.instanceId} holds no snapshot ${request.capture}`)
        .withAction("restore")
        .withResource(request.capture);
    }

    let logicalName: string;
    let vmName: string;
    let replaceExisting: ExeVm | undefined;
    if ("new" in request.into) {
      logicalName = request.into.new.name || `exe-restored-${cx.key.slice(0, 10)}`;
      vmName = normalizeExeVmName(logicalName);
      const existing = this.findOwned(owned, logicalName);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapExeState(existing.status) } : { kind: "unlisted" });
    } else {
      const { resource: targetName, generation } = request.into.in_place;
      const existing = this.findOwned(owned, targetName);
      admitRestoreInto(request.into, existing ? { kind: "listed", state: mapExeState(existing.status) } : { kind: "unlisted" });
      if (existing && (existing.generation ?? 1) !== generation) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${existing.generation ?? 1}, not ${generation}`)
          .withAction("restore")
          .withResource(targetName);
      }
      logicalName = targetName;
      vmName = existing ? existing.vm_name : normalizeExeVmName(targetName);
      replaceExisting = existing;
    }

    if (replaceExisting) {
      const rmRes = await this.execApi("restore", `rm ${replaceExisting.vm_name} --json`, { timeoutMs: 60_000, signal: cx.signal });
      if (rmRes.status !== 200 && rmRes.status !== 202 && rmRes.status !== 204 && rmRes.status !== 404) {
        throw new Refusal(Reason.SW_PROVIDER_FAILED, `restore rm ${replaceExisting.vm_name} failed (${rmRes.status}): ${parseExeError(rmRes)}`)
          .withAction("restore")
          .withResource(logicalName);
      }
    }

    const cpRes = await this.execApi("restore", `cp ${snapVmName} ${vmName} --json`, { idempotencyKey: cx.key, timeoutMs: 120_000, signal: cx.signal });
    if (cpRes.status !== 200 && cpRes.status !== 201) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `exe.dev restore cp ${snapVmName} -> ${vmName} failed (${cpRes.status}): ${parseExeError(cpRes)}`)
        .withAction("restore")
        .withResource(logicalName);
    }
    const restored = parseUpstreamJson<ExeVm>(cpRes, {
      provider: "exe",
      action: "restore",
      resource: logicalName,
      isWrite: true,
    });
    if (!restored || typeof restored !== "object" || Array.isArray(restored)) {
      throw invalidUpstreamEnvelope(cpRes, "JSON object describing restored VM", {
        provider: "exe",
        action: "restore",
        resource: logicalName,
        isWrite: true,
      });
    }
    const resolvedVmName = restored.vm_name || vmName;
    const metadata = this.resolveMetadata(cx);
    const comment = encodeExeComment(this.instanceId, cx.key, logicalName, metadata);
    const appliedCustomTags = await this.labelClonedVm("restore", resolvedVmName, comment, metadata, cx.signal);
    this.scopedKeyCreatedVms.add(resolvedVmName);
    const normalized: ExeVm = {
      ...restored,
      vm_name: resolvedVmName,
      status: restored.status ?? "paused",
      comment,
      tags: appliedCustomTags ? this.buildTags().split(",") : restored.tags?.length ? restored.tags : this.configuredTags(),
      generation: replaceExisting ? (replaceExisting.generation ?? 1) + 1 : (restored.generation ?? 1),
    };
    await this.probeIfRunning(resolvedVmName, normalized.status, "restore", cx.signal, logicalName);
    return { action: "restore", capture: request.capture, resource: this.toResource(normalized), repeated: cpRes.header("idempotent-replayed") === "true", native: normalized as unknown as JsonValue };
  }

  async retire(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    if (typeof ref.capture !== "string" || ref.capture.length === 0) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, "exe.dev retire requires a snapshot handle").withAction("retire");
    }
    const snapVmName = unscopeCaptureOrRefuse(this.instanceId, ref.capture, "retire");
    const res = await this.execApi("retire", `rm ${snapVmName} --json`, { idempotencyKey: cx.key, timeoutMs: 60_000, signal: cx.signal });
    if (res.status === 404 || parseExeError(res).toLowerCase().includes("not found")) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `exe.dev snapshot ${ref.capture} does not exist`).withAction("retire").withResource(ref.capture);
    }
    if (res.status !== 200 && res.status !== 202 && res.status !== 204) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, `exe.dev retire ${snapVmName} failed (${res.status}): ${parseExeError(res)}`)
        .withAction("retire")
        .withResource(ref.capture);
    }
    return {
      action: "retire",
      capture: ref.capture,
      resource: this.fallbackResource(ref.resource),
      repeated: res.header("idempotent-replayed") === "true",
      native: { retired: snapVmName } as JsonValue,
    };
  }

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    const lookupKey = attempted.verb === "start" || attempted.verb === "stop" ? `${cx.key}:${attempted.verb}` : cx.key;
    let opRes: Awaited<ReturnType<ExeInstance["fetchOperation"]>>;
    try {
      opRes = await this.fetchOperation(lookupKey, cx.signal);
    } catch (err) {
      return FoundResult.unknown(`could not read exe.dev operation ${cx.key}: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!opRes.found || opRes.source !== "endpoint") {
      if (!opRes.found && opRes.revision !== undefined) {
        return attempted.verb === "run"
          ? FoundResult.unknown(`exe.dev holds no command replay record under key ${cx.key}`)
          : FoundResult.absent(`exe.dev at revision ${opRes.revision} holds no write under key ${cx.key}`);
      }
      if (attempted.verb === "capture") {
        try {
          const snapVmName = exeSnapshotNameFor(this.instanceId, cx.key);
          const { owned, snapshots } = await this.listAllVms(cx.signal);
          const snap = snapshots.find((s) => s.vm_name === snapVmName);
          if (snap) {
            const src = this.findOwned(owned, attempted.request.resource);
            return FoundResult.completedCaptured({
              action: "checkpoint",
              capture: scopeCapture(this.instanceId, snapVmName),
              resource: this.toResource(src ?? snap),
              repeated: true,
              native: snap as unknown as JsonValue,
            });
          }
          return FoundResult.absent(`exe.dev lists no snapshot ${snapVmName}`);
        } catch {
          return FoundResult.unknown(`could not inspect exe.dev snapshots for key ${cx.key}`);
        }
      }
      return await defaultLookupByAttempt(this, cx, attempted, { instanceId: this.instanceId });
    }

    const op = opRes.operation;
    if (op.status >= 400) {
      return attempted.verb === "run"
        ? FoundResult.unknown(`exe.dev refused command under key ${cx.key} with HTTP ${op.status}`)
        : FoundResult.absent(`exe.dev refused ${op.method} ${op.path} with HTTP ${op.status}`);
    }
    switch (attempted.verb) {
      case "allocate":
      case "delete": {
        const vm = op.response as ExeVm;
        return FoundResult.completedAllocated({ action: attempted.verb === "allocate" ? "create" : "delete", resource: this.toResource(vm), repeated: true, native: vm as unknown as JsonValue });
      }
      case "start":
      case "stop": {
        const d = op.response as { vm: ExeVm; changed: boolean };
        return FoundResult.completedMoved({ action: attempted.verb, resource: this.toResource(d.vm), changed: d.changed, repeated: true, native: d.vm as unknown as JsonValue });
      }
      case "capture": {
        const d = op.response as { capture: string; vm: ExeVm };
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: d.capture.includes("::") ? d.capture : scopeCapture(this.instanceId, d.capture),
          resource: this.toResource(d.vm),
          repeated: true,
          native: d.vm as unknown as JsonValue,
        });
      }
      case "restore": {
        const vm = op.response as ExeVm;
        return FoundResult.completedCaptured({ action: "restore", capture: attempted.request.capture, resource: this.toResource(vm), repeated: true, native: vm as unknown as JsonValue });
      }
      case "retire":
        return FoundResult.completedCaptured({ action: "retire", capture: attempted.request.capture, resource: this.fallbackResource(attempted.request.resource), repeated: true, native: op.response as JsonValue });
      case "run":
        return FoundResult.unknown(`exe.dev command under key ${cx.key} is not replayed from lookup`);
    }
  }

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let activeCount = 0;
    let observedRegion: string | undefined;
    try {
      const { all } = await this.listAllVms(cx.signal);
      activeCount = all.filter((v) => mapExeState(v.status).kind === "running").length;
      observedRegion = all.find((v) => v.region)?.region;
    } catch {
      // Static fallback.
    }
    if (!observedRegion) {
      try {
        const who = await this.execApi("economics", "whoami --json", { signal: cx.signal });
        if (who.status === 200) {
          observedRegion = parseUpstreamJson<{ region?: string }>(who, {
            provider: "exe",
            action: "inventory",
            isWrite: false,
          }).region;
        }
      } catch {
        // Best-effort region probe.
      }
    }

    const region = this.config.region?.trim() || observedRegion || "fra";
    const residency = inferResidencyFromRegion(region);
    const maxVms = this.config.max_vms ?? 25;
    const allTiers: PriceTier[] = this.config.memory_gib
      ? [{ size: `${this.defaultCpu}vcpu-${this.defaultMemGiB}gb`, vcpu: this.defaultCpu, memory_mib: this.defaultMemMiB, running_usd_per_hour: 0.0, stopped_usd_per_day: 0.0, available: true }]
      : EXE_TIERS.map((t) => ({ size: t.size, vcpu: t.vcpu, memory_mib: t.memory_mib, running_usd_per_hour: t.running_rate, stopped_usd_per_day: 0.0, available: true }));

    const notesParts: string[] = [];
    if (this.config.from) notesParts.push(`from ${this.config.from}`);
    else if (this.config.image) notesParts.push(`from ${this.config.image}`);
    const bench = readBenchmarkNote(this.instanceId, { overridePath: this.config.benchmark_history_path, kind: "exe" });
    if (bench) notesParts.push(bench);
    notesParts.push("exe.dev Personal ($20/mo flat up to 25 VMs; pause frees CPU+RAM)");

    return {
      currency: "USD",
      billing_model: "included_pool",
      source: observedRegion ? "api" : "provider_default",
      as_of: "2026-11-25",
      observed_at: cx.clock.now().toISOString(),
      tiers: allTiers,
      data_locality: { region, ...(residency ? { residency } : {}), jurisdiction: "us_entity" },
      quotas: { active_sandboxes: { used: activeCount, limit: maxVms, remaining: Math.max(0, maxVms - activeCount) }, can_start: activeCount < maxVms },
      server_ttl_exempt: true,
      notes: notesParts.join(" · "),
    };
  }

  async preview(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess> {
    const { owned } = await this.listAllVms(cx.signal);
    const found = this.findOwned(owned, machine);
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no exe.dev VM ${machine}`)
        .withAction("preview")
        .withResource(machine);
    }
    if (port > 0 && found.proxy_port !== port) {
      await this.execApi("preview", `share port ${found.vm_name} ${port} --json`, { signal: cx.signal }).catch(() => {});
    }
    return {
      url: (found.https_url ?? `https://${found.vm_name}.exe.xyz`).replace(/\/+$/, ""),
      token_protected: found.proxy_share !== "public",
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `exe has no readiness step ${step}`);
    }
    try {
      const { all } = await this.listAllVms();
      return { holds: true, detail: `exe.dev API reachable (${all.length} VMs visible)` };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: "Set EXE_DEV_API_KEY in ~/.config/somewhere/secrets.env and verify https://exe.dev/exec reachability.",
      };
    }
  }
}

export interface ExeProviderOptions {
  base?: string;
  /** In-flight guest execs allowed across the whole instance. */
  maxConcurrentExecGlobal?: number;
  /** In-flight guest execs allowed against one VM. Defaults to at least `STAGE_STDIN_CONCURRENCY`. */
  maxConcurrentExecPerSandbox?: number;
  /** Longest one guest exec queues for both permits before `SW_PROVIDER_RATE_LIMITED`. */
  execSemaphoreWaitMs?: number;
  /** Total budget for the guest exec readiness probe loop. */
  guestExecReadyTimeoutMs?: number;
  /** Delay before the second readiness probe. */
  guestExecReadyPollMs?: number;
  /** Guest-side timeout of one readiness probe. */
  guestExecProbeTimeoutSeconds?: number;
}

export function createExeProvider(options?: ExeProviderOptions): ComputeProviderApp<ExeConfig, ExeInstance> {
  const base = (options?.base ?? DEFAULT_EXE_BASE).replace(/\/+$/, "");
  const maxConcurrentExecPerSandbox =
    options?.maxConcurrentExecPerSandbox ??
    Math.max(DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX, STAGE_STDIN_CONCURRENCY);
  const runtimeOptions: Required<Omit<ExeProviderOptions, "base">> = {
    maxConcurrentExecGlobal: options?.maxConcurrentExecGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
    maxConcurrentExecPerSandbox,
    execSemaphoreWaitMs: options?.execSemaphoreWaitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
    guestExecReadyTimeoutMs: options?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS,
    guestExecReadyPollMs: options?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS,
    guestExecProbeTimeoutSeconds: options?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS,
  };
  return defineComputeProvider<ExeConfig, ExeInstance>({
    kind: "exe",
    package: { bundle: "sw-kind-exe", version: "0.1.0", publisher: "forge" },
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        cpu: { type: "integer", minimum: 1, maximum: 32 },
        memory_gib: { type: "integer", minimum: 1, maximum: 128 },
        disk_gib: { type: "integer", minimum: 10, maximum: 500 },
        image: { type: "string", minLength: 1 },
        from: { type: "string", minLength: 1 },
        region: { type: "string", minLength: 1 },
        tag: { type: "string", minLength: 1 },
        egress: { type: "string", enum: ["all", "integrations"] },
        proxy_port: { type: "integer", minimum: 1, maximum: 65535 },
        max_vms: { type: "integer", minimum: 1, maximum: 200 },
        max_memory_mib: { type: "integer", minimum: 1024, maximum: 131072 },
        benchmark_history_path: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "vm", persistence: "persistent", max_memory_mib: 32768, allocation: "allocate" },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [{ kind: "https", name: DESTINATION, base, account: "EXE_DEV_API_KEY", credential: { kind: "bearer" } }],
      ready: ["api"],
      economics: true,
      sealed: { pointers: ["/capture"], pattern: "^[A-Za-z0-9._:-]{1,128}$" },
      inFlight: 4,
    },
    configure(config, setup) {
      return new ExeInstance(setup.instance, config ?? {}, setup.net, runtimeOptions);
    },
  });
}
