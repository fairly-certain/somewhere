/**
 * Forge compute provider for Fly.io Stateful Sprites (`api.sprites.dev` `/v1`).
 *
 * All outbound traffic travels through `sw-broker` over a single declared
 * HTTPS destination (`Authorization: Bearer <SPRITES_TOKEN>` added by the broker).
 */
import { createHash } from "node:crypto";
import {
  admitVerb,
  buildForgeMetadata,
  buildGuestRunCommand,
  cleanMetadata,
  DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
  DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS,
  DEFAULT_GUEST_EXEC_READY_POLL_MS,
  DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS,
  DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
  DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
  defaultLookupByAttempt,
  defineComputeProvider,
  EventualConsistencyCache,
  ExecConcurrencyGuard,
  fetchOperationState,
  fetchWithEtag,
  FoundResult,
  inferResidencyFromRegion,
  invalidUpstreamEnvelope,
  isLoopbackUrl,
  isOwnedMachine,
  mapUpstreamHttpError,
  orUnknown,
  OutcomeUnknown,
  parseCloudError,
  parseUpstreamJson,
  Ran,
  readAttempt,
  readBenchmarkNote,
  readForgeMeta,
  Reason,
  Refusal,
  scopeCapture,
  shouldUseOperationsLedger,
  sleepAbortable,
  State,
  unscopeCaptureOrRefuse,
  verbStartsFrom,
  waitForExecReady,
  type AccountIdentity,
  type Action,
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
  type OperationsLedgerOptions,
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

export const DEFAULT_SPRITES_BASE = "https://api.sprites.dev";
const DEST_API = "sprites-api";

const NAME_META = "sw.name";
const SW_RESOURCE_ID_META = "sw.resource_id";
const SW_GENERATION_META = "sw.generation";
const SW_RESTORE_ATTEMPT_META = "sw.restore_attempt";
const SW_DESIRED_STATE_META = "sw.desired_state";
const SW_START_OP_META = "sw.start_op";
const SW_STOP_OP_META = "sw.stop_op";

const DEFAULT_MEMORY_MB = 2048;
const DEFAULT_TTL_SECONDS = 300;
const DEFAULT_POLL_INTERVAL_MS = 200;
const DEFAULT_STATE_WAIT_TIMEOUT_MS = 90_000;
const MAX_LIST_PAGES = 100;
const LIST_PAGE_SIZE = 500;

const POSIX_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SPRITE_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;

/** Fly Sprites binary HTTP `/exec` stream frame IDs (matching `@fly/sprites` `StreamID`). */
export const SpriteStreamID = {
  Stdin: 0,
  Stdout: 1,
  Stderr: 2,
  Exit: 3,
  StdinEOF: 4,
} as const;

export const SPRITES_NOTES = "$0 while asleep; 100-500ms auto-wake on demand; stateful ext4 checkpoints";

export const SPRITES_TIERS: Array<{ size: string; vcpu: number; memory_mib: number; rate: number }> = [
  { size: "standard-1vcpu-512mb", vcpu: 1, memory_mib: 512, rate: 0.04 },
  { size: "standard-2vcpu-2gb", vcpu: 2, memory_mib: 2048, rate: 0.09 },
  { size: "performance-4vcpu-8gb", vcpu: 4, memory_mib: 8192, rate: 0.22 },
  { size: "performance-8vcpu-16gb", vcpu: 8, memory_mib: 16384, rate: 0.44 },
];

export interface FlySpritesConfig {
  plan?: "included_pool" | "payg";
  cpus?: number;
  memory_mb?: number;
  storage_gb?: number;
  region?: string;
  org?: string;
  max_memory_mib?: number;
  benchmark_history_path?: string;
}

export interface FlySpritesRuntimeOptions extends OperationsLedgerOptions {
  pollIntervalMs?: number;
  stateWaitTimeoutMs?: number;
  maxConcurrentExecGlobal?: number;
  maxConcurrentExecPerSandbox?: number;
  execSemaphoreWaitMs?: number;
  guestExecReadyTimeoutMs?: number;
  guestExecReadyPollMs?: number;
  guestExecProbeTimeoutSeconds?: number;
}

export interface FlySpritesProviderOptions extends FlySpritesRuntimeOptions {
  base?: string;
}

/** Exact Fly Sprites `/v1` `UrlSettings` schema. */
export interface SpriteUrlSettings {
  auth: "sprite" | "public" | string;
  private_access?: "admins" | "org_users" | string;
}

/** Exact Fly Sprites `/v1` `SpriteResponse` schema. */
export interface SpriteRecord {
  id: string;
  name: string;
  organization: string;
  url: string | null;
  url_settings: SpriteUrlSettings;
  status: "cold" | "warm" | "running" | "suspended" | "error" | string;
  error?: string | null;
  labels?: string[];
  created_at: string;
  updated_at: string;
  version: string | null;
  environment_version: string | null;
  last_running_at: string | null;
  last_warming_at: string | null;
  backend?: string | null;
}

/** Exact Fly Sprites `/v1` `SpriteListResponse` schema. */
export interface SpriteListResponse {
  sprites: SpriteRecord[];
  has_more: boolean;
  next_continuation_token: string | null;
  running: number;
  warm: number;
  suspended: number;
  cold: number;
  running_limit: number | null;
  warm_limit: number | null;
  name: string | null;
  org?: {
    name?: string;
    slug?: string;
    running?: number;
    warm?: number;
    cold?: number;
    running_limit?: number | null;
    warm_limit?: number | null;
  } | null;
}

/** Exact Fly Sprites `/v1` `CheckpointInfo` schema. */
export interface SpriteCheckpoint {
  id: string;
  create_time: string;
  is_auto: boolean;
  comment?: string;
  health?: string;
  history?: string[];
  source_id?: string;
}

/** Exact Fly Sprites `/v1` `CheckpointEvent` NDJSON line schema. */
export interface CheckpointEvent {
  type: "info" | "keepalive" | "complete" | "error" | string;
  time: string;
  data?: string;
  error?: string;
  code?: string;
}

interface SpriteOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

interface SpriteLookupContext {
  signal: AbortSignal | undefined;
  isWrite: boolean;
  action: string;
}

interface ListedSpritesSummary {
  owned: SpriteRecord[];
  all: SpriteRecord[];
  orgName?: string;
  runningLimit?: number;
  warmLimit?: number;
  etag?: string;
  notModified?: boolean;
}

/** Validates the configured Fly Sprites API base URL. */
export function validateFlySpritesBaseUrl(raw: string): string {
  const trimmed = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `invalid Fly Sprites API base URL ${JSON.stringify(raw)}`,
    );
  }
  const protocolOk = parsed.protocol === "https:" || (parsed.protocol === "http:" && isLoopbackUrl(trimmed));
  if (!protocolOk) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `Fly Sprites API base URL must use https:// (or http:// on loopback), got ${JSON.stringify(raw)}`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `Fly Sprites API base URL must not contain credentials: ${JSON.stringify(raw)}`,
    );
  }
  if (parsed.search || parsed.hash) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `Fly Sprites API base URL must not contain query parameters or fragments: ${JSON.stringify(raw)}`,
    );
  }
  return trimmed.replace(/\/+$/, "");
}

/**
 * Maps exact Fly Sprites `/v1` `SpriteRunningStatus` values (plus persisted
 * `sw.desired_state` labels) to Somewhere `MachineState`.
 */
export function mapSpriteState(
  spriteOrStatus?: string | Pick<SpriteRecord, "status" | "labels" | "error">,
  labels?: readonly string[],
  errorMessage?: string | null,
): MachineState {
  const raw = typeof spriteOrStatus === "object" && spriteOrStatus !== null ? spriteOrStatus.status : spriteOrStatus;
  const effectiveLabels =
    typeof spriteOrStatus === "object" && spriteOrStatus !== null ? spriteOrStatus.labels : labels;
  const effectiveError =
    typeof spriteOrStatus === "object" && spriteOrStatus !== null ? spriteOrStatus.error : errorMessage;

  const s = (raw ?? "").toLowerCase();
  if (s === "error") {
    const detail = typeof effectiveError === "string" && effectiveError.trim().length > 0
      ? effectiveError.trim()
      : "sprite error";
    return State.broken(detail);
  }
  const meta = decodeMetaFromLabels(effectiveLabels);
  if (meta?.[SW_DESIRED_STATE_META] === "stopped") {
    return State.stopped();
  }
  if (s === "running" || s === "warm") return State.running();
  if (s === "cold" || s === "suspended") return State.stopped();
  return State.moving(raw || "warming");
}

/** Encodes a metadata map into Fly Sprites `labels: string[]` (`"key=value"` entries). */
export function encodeLabelsFromMeta(meta: Record<string, string>): string[] {
  return Object.entries(meta)
    .filter(([k, v]) => k.length > 0 && !k.includes("=") && typeof v === "string" && v.length > 0)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`);
}

/** Decodes Fly Sprites `labels: string[]` (`"key=value"` entries) back into a Forge metadata map. */
export function decodeMetaFromLabels(labels?: readonly string[]): Record<string, string> | undefined {
  if (!Array.isArray(labels) || labels.length === 0) return undefined;
  const out: Record<string, string> = {};
  for (const entry of labels) {
    if (typeof entry !== "string") continue;
    const eq = entry.indexOf("=");
    if (eq > 0 && eq < entry.length - 1) {
      out[entry.slice(0, eq)] = entry.slice(eq + 1);
    }
  }
  return cleanMetadata(out);
}

function spriteMeta(s: SpriteRecord): Record<string, string> | undefined {
  return decodeMetaFromLabels(s.labels);
}

function spriteForgeName(s: SpriteRecord): string {
  return spriteMeta(s)?.[NAME_META] ?? s.name;
}

function spriteResourceId(s: SpriteRecord): string {
  return spriteMeta(s)?.[SW_RESOURCE_ID_META] || s.id || s.name;
}

function parseCreatedAtGeneration(createdAt?: string | null): number {
  if (!createdAt) return 1;
  const ms = Date.parse(createdAt);
  return Number.isFinite(ms) && ms > 0 ? Math.floor(ms) : 1;
}

function spriteGeneration(s: SpriteRecord): number {
  const rawMetaGen = spriteMeta(s)?.[SW_GENERATION_META];
  if (rawMetaGen !== undefined) {
    const parsed = Number(rawMetaGen);
    if (Number.isInteger(parsed) && parsed > 0) return parsed;
  }
  return parseCreatedAtGeneration(s.created_at);
}

function validatePreviewHttpsUrl(raw: string | null | undefined): string | undefined {
  if (!raw || typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "https:") return undefined;
  if (parsed.username || parsed.password || parsed.hash) return undefined;
  return trimmed.replace(/\/+$/, "");
}

function spriteToResource(s: SpriteRecord, defaultMemMiB: number): Resource {
  const meta = spriteMeta(s);
  const address = validatePreviewHttpsUrl(s.url);
  return {
    id: spriteResourceId(s),
    name: spriteForgeName(s),
    external_id: s.id ?? s.name,
    generation: spriteGeneration(s),
    state: mapSpriteState(s),
    platform: { os: "linux", arch: "amd64" },
    memory_mib: defaultMemMiB,
    actions: ["start", "stop"],
    ...(address ? { address } : {}),
    ...(meta ? { metadata: meta } : {}),
  };
}

export function toNativeSpriteName(forgeName: string, key: string): string {
  if (SPRITE_NAME_RE.test(forgeName)) return forgeName;
  const slug = forgeName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 44) || "sprite";
  const hash = createHash("sha256").update(`${forgeName}\0${key}`).digest("hex").slice(0, 12);
  return `${slug}-${hash}`;
}

export function encodeSpriteCapture(instanceId: string, spriteName: string, checkpointId: string): string {
  return scopeCapture(instanceId, `${spriteName}:${checkpointId}`);
}

export function decodeSpriteCapture(
  instanceId: string,
  rawCapture: string,
  action: "restore" | "retire",
): { spriteName?: string; checkpointId: string } {
  const inner = unscopeCaptureOrRefuse(instanceId, rawCapture, action);
  const idx = inner.indexOf(":");
  if (idx > 0 && idx < inner.length - 1) {
    return { spriteName: inner.slice(0, idx), checkpointId: inner.slice(idx + 1) };
  }
  return { checkpointId: inner };
}

export interface DecodedSpritesExecOutput {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  stdoutBytes: Uint8Array;
  stderrBytes: Uint8Array;
}

/**
 * Builds the POSIX `/bin/sh` wrapper executed via `POST /v1/sprites/{name}/exec`.
 *
 * Enforces `timeoutMs` inside the guest and emits a pure-ASCII base64 envelope
 * (`SWEXEC:<timed_out>:<rc>:<b64_stdout>:<b64_stderr>:SWEND`) so coalesced
 * `0x01`/`0x02` HTTP chunks and arbitrary binary output bytes never collide
 * with Fly Sprites' unframed binary stream prefixes.
 */
export function buildSpritesExecWrapper(timeoutMs: number): string {
  const sec = Math.max(1, Math.ceil(timeoutMs / 1000));
  return [
    'd=$(mktemp -d) || exit 1',
    'trap \'rm -rf "$d"\' EXIT',
    'to=0',
    'if command -v timeout >/dev/null 2>&1; then',
    `  timeout -k 1 ${sec} "$@" >"$d/o" 2>"$d/e"`,
    '  rc=$?',
    '  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then to=1; fi',
    'else',
    '  exec 3<&0',
    '  "$@" <&3 >"$d/o" 2>"$d/e" &',
    '  pid=$!',
    `  ( sleep ${sec} && : >"$d/t" && kill -TERM "$pid" 2>/dev/null && sleep 1 && kill -KILL "$pid" 2>/dev/null ) >/dev/null 2>&1 &`,
    '  w=$!',
    '  wait "$pid"',
    '  rc=$?',
    '  kill "$w" 2>/dev/null || true',
    '  if [ -f "$d/t" ]; then to=1; fi',
    'fi',
    'printf \'SWEXEC:%d:%d:\' "$to" "$rc"',
    'base64 <"$d/o" | tr -d \'\\r\\n\'',
    'printf \':\'',
    'base64 <"$d/e" | tr -d \'\\r\\n\'',
    'printf \':SWEND\\n\'',
    'exit 0',
  ].join("\n");
}

const SWEXEC_ENVELOPE_RE = /SWEXEC:([01]):(-?\d+):([A-Za-z0-9+/=]*):([A-Za-z0-9+/=]*):SWEND/;

/**
 * Decodes Fly Sprites' binary-multiplexed HTTP `POST /v1/sprites/{name}/exec` response body
 * (`StreamID.Stdout = 1`, `StreamID.Stderr = 2`, trailing `StreamID.Exit = 3` + 1-byte exit code).
 *
 * When the stdout stream carries the pure-ASCII `SWEXEC:...:SWEND` wrapper envelope,
 * coalesced `0x01`/`0x02` chunk headers are stripped cleanly before base64-decoding
 * arbitrary binary stdout/stderr (including `0x00..0x03` and non-UTF8 bytes).
 * Falls back to direct binary frame decoding when `SWEXEC:` is absent.
 */
export function decodeSpritesExecOutput(body: Uint8Array, resource: string): DecodedSpritesExecOutput {
  if (body.byteLength < 2 || body[body.byteLength - 2] !== SpriteStreamID.Exit) {
    throw new OutcomeUnknown(
      "exec",
      `Fly Sprites HTTP /exec response for ${resource} did not end with a binary exit frame`,
    );
  }
  const wireExitCode = body[body.byteLength - 1]!;
  const payload = body.subarray(0, body.byteLength - 2);
  if (payload.byteLength === 0) {
    return {
      exitCode: wireExitCode,
      stdout: "",
      stderr: "",
      timedOut: false,
      stdoutBytes: new Uint8Array(0),
      stderrBytes: new Uint8Array(0),
    };
  }
  const firstType = payload[0];
  if (firstType !== SpriteStreamID.Stdout && firstType !== SpriteStreamID.Stderr) {
    throw new OutcomeUnknown(
      "exec",
      `Fly Sprites HTTP /exec response for ${resource} began with unsupported frame type 0x${(firstType ?? 0).toString(16).padStart(2, "0")}`,
    );
  }

  const stdoutChunks: Uint8Array[] = [];
  const stderrChunks: Uint8Array[] = [];
  let activeStream: number = firstType;
  let segStart = 1;

  for (let i = 1; i < payload.byteLength; i++) {
    const b = payload[i]!;
    if (b === SpriteStreamID.Stdout || b === SpriteStreamID.Stderr) {
      if (i > segStart) {
        const slice = payload.subarray(segStart, i);
        if (activeStream === SpriteStreamID.Stdout) stdoutChunks.push(slice);
        else stderrChunks.push(slice);
      }
      activeStream = b;
      segStart = i + 1;
    }
  }
  if (payload.byteLength > segStart) {
    const slice = payload.subarray(segStart);
    if (activeStream === SpriteStreamID.Stdout) stdoutChunks.push(slice);
    else stderrChunks.push(slice);
  }

  const rawStdout = Buffer.concat(stdoutChunks);
  const rawStderr = Buffer.concat(stderrChunks);
  const rawStdoutText = rawStdout.toString("utf8");
  const envMatch = rawStdoutText.match(SWEXEC_ENVELOPE_RE);
  if (envMatch) {
    const timedOut = envMatch[1] === "1";
    const exitCode = Number(envMatch[2]);
    const stdoutBuf = Buffer.from(envMatch[3]!, "base64");
    const stderrBuf = Buffer.from(envMatch[4]!, "base64");
    return {
      exitCode,
      stdout: stdoutBuf.toString("utf8"),
      stderr: stderrBuf.toString("utf8"),
      timedOut,
      stdoutBytes: new Uint8Array(stdoutBuf),
      stderrBytes: new Uint8Array(stderrBuf),
    };
  }

  return {
    exitCode: wireExitCode,
    stdout: rawStdoutText,
    stderr: rawStderr.toString("utf8"),
    timedOut: false,
    stdoutBytes: new Uint8Array(rawStdout),
    stderrBytes: new Uint8Array(rawStderr),
  };
}

/**
 * Parses Fly Sprites' `application/x-ndjson` stream from `POST /v1/sprites/{name}/checkpoint`
 * or `POST /v1/sprites/{name}/checkpoints/{id}/restore`.
 *
 * Requires a terminal `type === "complete"` event (matching `@fly/sprites` `CheckpointStream` / `RestoreStream`).
 * Throws `Refusal(SW_PROVIDER_FAILED)` on terminal `type === "error"` and `OutcomeUnknown` if truncated.
 */
export function parseCheckpointNdjson(
  bodyText: string,
  action: "checkpoint" | "restore",
  resource: string,
): CheckpointEvent[] {
  const lines = bodyText.split(/\r?\n/);
  const events: CheckpointEvent[] = [];
  let lastNonKeepalive: CheckpointEvent | undefined;
  let malformedTail = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      malformedTail = true;
      continue;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || typeof (parsed as { type?: unknown }).type !== "string") {
      malformedTail = true;
      continue;
    }
    malformedTail = false;
    const ev = parsed as CheckpointEvent;
    events.push(ev);
    if (ev.type !== "keepalive") {
      lastNonKeepalive = ev;
    }
  }

  if (malformedTail || !lastNonKeepalive) {
    throw new OutcomeUnknown(
      action,
      `Fly Sprites ${action} NDJSON stream for ${resource} ended without a terminal complete/error event`,
    );
  }
  if (lastNonKeepalive.type === "error") {
    const detail = lastNonKeepalive.error || lastNonKeepalive.code || `Fly Sprites ${action} failed`;
    throw new Refusal(Reason.SW_PROVIDER_FAILED, detail).withAction(action).withResource(resource);
  }
  if (lastNonKeepalive.type !== "complete") {
    throw new OutcomeUnknown(
      action,
      `Fly Sprites ${action} NDJSON stream for ${resource} terminated with event type ${JSON.stringify(lastNonKeepalive.type)}, not "complete"`,
    );
  }
  return events;
}

function validatePosixEnv(env: Record<string, string> | undefined, resource: string): Array<[string, string]> {
  if (!env) return [];
  const entries: Array<[string, string]> = [];
  for (const [key, val] of Object.entries(env)) {
    if (!POSIX_ENV_KEY_RE.test(key)) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `invalid POSIX environment variable name ${JSON.stringify(key)}`,
      )
        .withAction("exec")
        .withResource(resource);
    }
    entries.push([key, val]);
  }
  return entries;
}

function isValidSpriteObject(raw: unknown): raw is SpriteRecord {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const obj = raw as Record<string, unknown>;
  return typeof obj.name === "string" && typeof obj.status === "string";
}

class FlySpritesInstance implements ComputeInstance {
  readonly defaultTtlSeconds = DEFAULT_TTL_SECONDS;
  private readonly defaultMemMiB: number;
  private readonly pollIntervalMs: number;
  private readonly stateWaitTimeoutMs: number;
  private readonly guestExecReadyTimeoutMs: number;
  private readonly guestExecReadyPollMs: number;
  private readonly guestExecProbeTimeoutSeconds: number;
  private readonly execGuard: ExecConcurrencyGuard;
  private readonly operationsLedgerEnabled: boolean;
  private readonly runningCache = new Map<string, string>();
  private readonly spriteCache: EventualConsistencyCache<SpriteRecord, SpriteLookupContext>;

  constructor(
    private readonly instanceId: string,
    private readonly config: FlySpritesConfig,
    private readonly net: Net,
    apiBase: string,
    runtime?: FlySpritesRuntimeOptions,
  ) {
    this.operationsLedgerEnabled = shouldUseOperationsLedger(apiBase, runtime);
    this.defaultMemMiB = config.memory_mb ?? DEFAULT_MEMORY_MB;
    this.pollIntervalMs = runtime?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    this.stateWaitTimeoutMs = runtime?.stateWaitTimeoutMs ?? DEFAULT_STATE_WAIT_TIMEOUT_MS;
    this.guestExecReadyTimeoutMs = runtime?.guestExecReadyTimeoutMs ?? DEFAULT_GUEST_EXEC_READY_TIMEOUT_MS;
    this.guestExecReadyPollMs = runtime?.guestExecReadyPollMs ?? DEFAULT_GUEST_EXEC_READY_POLL_MS;
    this.guestExecProbeTimeoutSeconds = runtime?.guestExecProbeTimeoutSeconds ?? DEFAULT_GUEST_EXEC_PROBE_TIMEOUT_SECONDS;
    this.execGuard = new ExecConcurrencyGuard({
      provider: "Fly Sprites",
      instanceId,
      maxGlobal: runtime?.maxConcurrentExecGlobal ?? DEFAULT_MAX_CONCURRENT_EXEC_GLOBAL,
      maxPerSandbox: runtime?.maxConcurrentExecPerSandbox ?? DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX,
      waitMs: runtime?.execSemaphoreWaitMs ?? DEFAULT_EXEC_SEMAPHORE_WAIT_MS,
    });
    this.spriteCache = new EventualConsistencyCache<SpriteRecord, SpriteLookupContext>({
      idOf: (s) => s.name,
      nameOf: spriteForgeName,
      labelsOf: spriteMeta,
      withLabels: (s, labels) => {
        s.labels = encodeLabelsFromMeta(labels);
        return s;
      },
      fetchById: (name, lookup) =>
        lookup.isWrite
          ? orUnknown(lookup.action, () => this.getSprite(name, lookup.signal, lookup))
          : this.getSprite(name, lookup.signal, lookup),
      isGone: () => false,
      accept: (s) => this.isOwnedSprite(s),
      nameLabel: NAME_META,
    });
  }

  private isOwnedSprite(s: SpriteRecord): boolean {
    return isOwnedMachine(
      { name: spriteForgeName(s), id: s.id ?? s.name, metadata: spriteMeta(s) },
      { instanceId: this.instanceId, requireManagedLabel: false },
    );
  }

  private cacheSprite(s: SpriteRecord): void {
    const forgeName = spriteForgeName(s);
    this.spriteCache.remember(s);
    const st = mapSpriteState(s);
    if (st.kind === "running") {
      this.runningCache.set(forgeName, s.name);
    } else {
      this.runningCache.delete(forgeName);
      this.pruneRunningCache();
    }
  }

  private forgetSprite(forgeName?: string, nativeName?: string): void {
    this.spriteCache.forget(forgeName, nativeName);
    this.pruneRunningCache();
  }

  private pruneRunningCache(): void {
    for (const [forgeName, nativeName] of this.runningCache) {
      if (this.spriteCache.idForName(forgeName) !== nativeName) this.runningCache.delete(forgeName);
    }
  }

  private hydrateSprite(s: SpriteRecord, fallbackName?: string): SpriteRecord {
    return this.spriteCache.hydrate(s, fallbackName);
  }

  private toResource(s: SpriteRecord): Resource {
    return spriteToResource(s, this.defaultMemMiB);
  }

  private resolveMetadata(cx: AllocateContext | EffectContext, name: string, request?: AllocateRequest): Record<string, string> {
    const base: Record<string, string> =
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
    base[NAME_META] = name;
    if (request?.purpose && !base["forge.purpose"]) base["forge.purpose"] = request.purpose;
    return base;
  }

  private async apiHttp(
    action: string,
    opts: {
      method: string;
      path: string;
      json?: unknown;
      body?: Uint8Array | string;
      headers?: Record<string, string>;
      timeoutMs?: number;
      signal?: AbortSignal;
    },
  ): Promise<HttpResponse> {
    const isWrite = opts.method.toUpperCase() !== "GET" && opts.method.toUpperCase() !== "HEAD";
    return orUnknown(action, async () => {
      const res = await this.net.http(DEST_API, { timeoutMs: 30_000, ...opts });
      if (res.status === 401 || res.status === 403) {
        throw mapUpstreamHttpError(res, { provider: "fly-sprites", action, isWrite });
      }
      return res;
    });
  }

  private fetchOperation(key: string, signal?: AbortSignal) {
    return fetchOperationState<SpriteOperation>(key, {
      http: {
        net: this.net,
        destination: DEST_API,
        path: `/v1/operations/${encodeURIComponent(key)}`,
        enabled: this.operationsLedgerEnabled,
        unauthorizedMessage: "Fly Sprites rejected SPRITES_TOKEN (HTTP 401)",
        parseOperation: (res) =>
          parseUpstreamJson<SpriteOperation>(res, {
            provider: "fly-sprites",
            action: "inventory",
            isWrite: false,
          }),
        signal,
      },
    });
  }

  private parseSpriteListPage(res: HttpResponse): SpriteListResponse {
    const payload = parseUpstreamJson<unknown>(res, {
      provider: "fly-sprites",
      action: "inventory",
      isWrite: false,
    });
    if (
      payload &&
      typeof payload === "object" &&
      !Array.isArray(payload) &&
      Array.isArray((payload as { sprites?: unknown }).sprites)
    ) {
      const p = payload as Partial<SpriteListResponse> & { sprites: SpriteRecord[] };
      return {
        sprites: p.sprites,
        has_more: Boolean(p.has_more),
        next_continuation_token: typeof p.next_continuation_token === "string" ? p.next_continuation_token : null,
        running: typeof p.running === "number" ? p.running : 0,
        warm: typeof p.warm === "number" ? p.warm : 0,
        suspended: typeof p.suspended === "number" ? p.suspended : 0,
        cold: typeof p.cold === "number" ? p.cold : 0,
        running_limit: typeof p.running_limit === "number" ? p.running_limit : null,
        warm_limit: typeof p.warm_limit === "number" ? p.warm_limit : null,
        name: typeof p.name === "string" ? p.name : null,
        org: p.org ?? null,
      };
    }
    throw invalidUpstreamEnvelope(res, "SpriteListResponse { sprites: [...], has_more, next_continuation_token, ... }", {
      provider: "fly-sprites",
      action: "inventory",
      isWrite: false,
    });
  }

  private async listSprites(signal?: AbortSignal, ifNoneMatch?: string): Promise<ListedSpritesSummary> {
    const all: SpriteRecord[] = [];
    let continuationToken: string | undefined;
    const seenTokens = new Set<string>();
    let firstEtag: string | undefined;
    let orgName: string | undefined;
    let runningLimit: number | undefined;
    let warmLimit: number | undefined;

    for (let pageIdx = 0; pageIdx < MAX_LIST_PAGES; pageIdx++) {
      const params = new URLSearchParams();
      params.set("max_results", String(LIST_PAGE_SIZE));
      if (continuationToken) params.set("continuation_token", continuationToken);
      const res = await fetchWithEtag(this.net, DEST_API, {
        method: "GET",
        path: `/v1/sprites?${params.toString()}`,
        ifNoneMatch: pageIdx === 0 ? ifNoneMatch : undefined,
        signal,
      });
      if (pageIdx === 0 && res.notModified) {
        return { owned: [], all: [], etag: res.etag, notModified: true };
      }
      if (res.status !== 200) {
        throw mapUpstreamHttpError(res.response, { provider: "fly-sprites", action: "inventory", isWrite: false });
      }
      if (pageIdx === 0) firstEtag = res.etag;
      const page = this.parseSpriteListPage(res.response);
      if (pageIdx === 0) {
        orgName = (page.name ?? page.org?.slug ?? page.org?.name ?? page.sprites[0]?.organization)?.trim() || undefined;
        const rl = page.running_limit ?? page.org?.running_limit;
        if (typeof rl === "number" && rl > 0) runningLimit = rl;
        const wl = page.warm_limit ?? page.org?.warm_limit;
        if (typeof wl === "number" && wl > 0) warmLimit = wl;
      }
      all.push(...page.sprites);
      if (!page.has_more || !page.next_continuation_token) break;
      if (seenTokens.has(page.next_continuation_token)) break;
      seenTokens.add(page.next_continuation_token);
      continuationToken = page.next_continuation_token;
    }

    const owned = all.filter((s) => this.isOwnedSprite(s));
    return { owned, all, orgName, runningLimit, warmLimit, etag: firstEtag };
  }

  private async probeSprite(
    name: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<{ kind: "absent" } | { kind: "present"; sprite: SpriteRecord } | { kind: "transient"; status: number }> {
    const res = await this.net.http(DEST_API, { method: "GET", path: `/v1/sprites/${encodeURIComponent(name)}`, signal });
    if (res.status === 401 || res.status === 403) {
      throw mapUpstreamHttpError(res, {
        provider: "fly-sprites",
        action: opts?.action ?? "inventory",
        resource: name,
        isWrite: opts?.isWrite ?? false,
      });
    }
    if (res.status === 404) return { kind: "absent" };
    if (res.status === 200) {
      const raw = parseUpstreamJson<unknown>(res, {
        provider: "fly-sprites",
        action: opts?.action ?? "inventory",
        resource: name,
        isWrite: opts?.isWrite ?? false,
      });
      if (!isValidSpriteObject(raw)) {
        throw invalidUpstreamEnvelope(res, "SpriteResponse object with string name and status", {
          provider: "fly-sprites",
          action: opts?.action ?? "inventory",
          resource: name,
          isWrite: opts?.isWrite ?? false,
        });
      }
      return { kind: "present", sprite: raw };
    }
    return { kind: "transient", status: res.status };
  }

  private async getSprite(
    name: string,
    signal?: AbortSignal,
    opts?: { isWrite?: boolean; action?: string },
  ): Promise<SpriteRecord | undefined> {
    const probe = await this.probeSprite(name, signal, opts);
    return probe.kind === "present" ? probe.sprite : undefined;
  }

  private async waitSettled(sprite: SpriteRecord, signal?: AbortSignal, action: Action = "create"): Promise<SpriteRecord> {
    let cur = sprite;
    const deadline = Date.now() + this.stateWaitTimeoutMs;
    while (mapSpriteState(cur).kind === "moving" && Date.now() < deadline) {
      await sleepAbortable(this.pollIntervalMs, signal);
      const fresh = await this.getSprite(cur.name, signal, { isWrite: true, action });
      if (fresh) cur = this.hydrateSprite(fresh, spriteForgeName(cur));
    }
    if (mapSpriteState(cur).kind === "moving") {
      throw new OutcomeUnknown(action, `Fly Sprite ${cur.name} remained in moving status ${cur.status} after deadline`);
    }
    return cur;
  }

  private matchesTargetSprite(s: SpriteRecord, target: string): boolean {
    return (
      spriteForgeName(s) === target ||
      spriteResourceId(s) === target ||
      s.name === target ||
      s.id === target
    );
  }

  private findOwned(owned: SpriteRecord[], target: string): SpriteRecord | undefined {
    return owned.find((s) => this.matchesTargetSprite(s, target));
  }

  /**
   * Resolves a Sprite directly from upstream and verifies live ownership and identity
   * (never blindly trusting a stale name-only cache).
   */
  private async resolveOwnedSprite(
    target: string,
    action: Action,
    signal?: AbortSignal,
    isWrite = true,
  ): Promise<SpriteRecord | undefined> {
    const cachedNative = this.spriteCache.idForName(target);
    const directCandidate = cachedNative ?? (SPRITE_NAME_RE.test(target) ? target : undefined);
    if (directCandidate) {
      const direct = await orUnknown(action, () =>
        this.getSprite(directCandidate, signal, { isWrite, action }),
      );
      if (direct) {
        if (this.isOwnedSprite(direct) && this.matchesTargetSprite(direct, target)) {
          return direct;
        }
        if (cachedNative) {
          this.forgetSprite(target, cachedNative);
        }
      } else if (cachedNative) {
        this.forgetSprite(target, cachedNative);
      }
    }
    const owned = await orUnknown(action, async () => (await this.listSprites(signal)).owned);
    const found = this.findOwned(owned, target);
    if (found) return found;
    const resolved = await this.spriteCache.resolveByName(target, { signal, isWrite, action });
    if (resolved && this.isOwnedSprite(resolved) && this.matchesTargetSprite(resolved, target)) {
      return resolved;
    }
    return undefined;
  }

  private async updateSpriteLabels(
    sprite: SpriteRecord,
    nextLabels: string[],
    action: Action,
    resource: string,
    idempotencyKey: string,
    signal?: AbortSignal,
  ): Promise<SpriteRecord> {
    const res = await this.apiHttp(action, {
      method: "PUT",
      path: `/v1/sprites/${encodeURIComponent(sprite.name)}`,
      json: { labels: nextLabels },
      headers: { "Idempotency-Key": idempotencyKey },
      timeoutMs: 30_000,
      signal,
    });
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, {
        provider: "fly-sprites",
        action,
        resource,
        isWrite: true,
        bytesSent: true,
      });
    }
    const updated = parseUpstreamJson<unknown>(res, {
      provider: "fly-sprites",
      action,
      resource,
      isWrite: true,
    });
    if (!isValidSpriteObject(updated)) {
      throw invalidUpstreamEnvelope(res, "SpriteResponse from PUT /v1/sprites/{name}", {
        provider: "fly-sprites",
        action,
        resource,
        isWrite: true,
      });
    }
    if (!updated.labels || updated.labels.length === 0) {
      updated.labels = nextLabels;
    }
    return updated;
  }

  private async wakeSprite(
    sprite: SpriteRecord,
    machineName: string,
    action: Action,
    signal?: AbortSignal,
  ): Promise<SpriteRecord> {
    const wakeDeadline = Date.now() + this.guestExecReadyTimeoutMs;
    const wakePath = `/v1/sprites/${encodeURIComponent(sprite.name)}/exec?cmd=%2Fbin%2Ftrue&path=%2Fbin%2Ftrue`;

    for (;;) {
      let res: HttpResponse;
      try {
        res = await this.net.http(DEST_API, {
          method: "POST",
          path: wakePath,
          timeoutMs: Math.min(30_000, Math.max(5_000, this.guestExecProbeTimeoutSeconds * 1000 + 5_000)),
          signal,
        });
      } catch (err) {
        if (Date.now() >= wakeDeadline) {
          throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
        }
        await sleepAbortable(this.guestExecReadyPollMs, signal);
        continue;
      }

      if (res.status === 401 || res.status === 403) {
        throw mapUpstreamHttpError(res, { provider: "fly-sprites", action, resource: machineName, isWrite: true });
      }
      if (res.status === 404) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `Fly Sprite ${machineName} not found`)
          .withAction(action)
          .withResource(machineName);
      }
      if (res.status === 200) {
        const decoded = decodeSpritesExecOutput(res.body, machineName);
        if (decoded.exitCode === 0) break;
      }
      if ((res.status === 502 || res.status === 503 || res.status === 504) && Date.now() < wakeDeadline) {
        await sleepAbortable(this.guestExecReadyPollMs, signal);
        continue;
      }
      const parsed = parseCloudError(res);
      throw new OutcomeUnknown(action, parsed.message || `Fly Sprites wake /exec returned HTTP ${res.status}`);
    }

    const stateDeadline = Date.now() + this.stateWaitTimeoutMs;
    let cur = sprite;
    for (;;) {
      const fresh = await orUnknown(action, () => this.getSprite(cur.name, signal, { isWrite: true, action }));
      if (fresh) {
        cur = fresh;
        if (!cur.labels || cur.labels.length === 0) cur.labels = sprite.labels;
      }
      const st = mapSpriteState(cur);
      if (st.kind === "running") return cur;
      if (st.kind === "broken") {
        throw new OutcomeUnknown(action, `Fly Sprite ${cur.name} entered error state (${st.native}) during ${action}`);
      }
      if (Date.now() >= stateDeadline) {
        throw new OutcomeUnknown(action, `Fly Sprite ${cur.name} did not reach running state after wake (status=${cur.status})`);
      }
      await sleepAbortable(this.pollIntervalMs, signal);
    }
  }

  // ---- accountIdentity & inventory ----------------------------------------

  async accountIdentity(cx: ReadContext): Promise<AccountIdentity | undefined> {
    const cfgOrg = this.config.org?.trim();
    if (cfgOrg) return { kind: "fly-sprites", accountId: cfgOrg };
    try {
      const res = await this.net.http(DEST_API, {
        method: "GET",
        path: "/v1/sprites?max_results=1",
        timeoutMs: 10_000,
        signal: cx.signal,
      });
      if (res.status === 200) {
        const page = this.parseSpriteListPage(res);
        const orgSlug = (page.name ?? page.org?.slug ?? page.org?.name ?? page.sprites[0]?.organization)?.trim();
        if (orgSlug) return { kind: "fly-sprites", accountId: orgSlug };
      }
    } catch {
      // Leave accountIdentity undefined when org slug cannot be determined so distinct tokens
      // on api.sprites.dev are never merged into one spend scope.
    }
    return undefined;
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { owned, etag, notModified } = await this.listSprites(cx.signal, query.if_none_match);
      if (notModified) {
        return {
          resources: [],
          coverage: [{ scope: "inventory", status: "checked", complete: true }],
          ...(etag ? { etag } : {}),
          not_modified: true,
        };
      }
      const wanted = query.names.length > 0 ? new Set(query.names) : undefined;
      const filtered = wanted
        ? owned.filter(
            (s) =>
              wanted.has(spriteForgeName(s)) ||
              wanted.has(s.name) ||
              wanted.has(spriteResourceId(s)) ||
              (s.id !== undefined && wanted.has(s.id)),
          )
        : owned;
      return {
        resources: filtered.map((s) => this.toResource(s)),
        coverage: [{ scope: "inventory", status: "checked", complete: true }],
        ...(etag ? { etag } : {}),
      };
    } catch (err) {
      if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) throw err;
      return {
        resources: [],
        coverage: [{ scope: "inventory", status: "unavailable", complete: false, detail: err instanceof Error ? err.message : String(err) }],
      };
    }
  }

  // ---- allocate / delete --------------------------------------------------

  async allocate(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const forgeName = request.name ?? `sprite-${cx.key.replace(/[^a-z0-9]/gi, "").toLowerCase().slice(0, 12)}`;
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
        const sprite = prev.operation.response as SpriteRecord;
        if (spriteForgeName(sprite) !== forgeName) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${spriteForgeName(sprite)}, not ${forgeName}`)
            .withAction("create")
            .withResource(forgeName);
        }
        this.cacheSprite(sprite);
        await this.ensureExecReady(sprite, "create", cx.signal);
        return { action: "create", resource: this.toResource(sprite), repeated: true, native: sprite as unknown as JsonValue };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }

    let listed: SpriteRecord[] | undefined;
    try {
      listed = (await this.listSprites(cx.signal)).owned;
    } catch (err) {
      if (err instanceof Refusal) throw err;
    }
    if (listed) {
      const byKey = listed.find((s) => readAttempt(spriteMeta(s)) === cx.key);
      if (byKey) {
        const existingName = spriteForgeName(byKey);
        if (existingName !== forgeName) {
          throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} already allocated ${existingName}, not ${forgeName}`)
            .withAction("create")
            .withResource(forgeName);
        }
        const settled = await this.waitSettled(byKey, cx.signal, "create");
        this.cacheSprite(settled);
        await this.ensureExecReady(settled, "create", cx.signal);
        return { action: "create", resource: this.toResource(settled), repeated: true, native: settled as unknown as JsonValue };
      }
      const existing = this.findOwned(listed, forgeName);
      if (existing) admitVerb("allocate", forgeName, { kind: "listed", state: mapSpriteState(existing) });
    }

    const nativeName = toNativeSpriteName(forgeName, cx.key);
    const metadata = this.resolveMetadata(cx, forgeName, request);
    metadata[SW_DESIRED_STATE_META] = "running";
    const labels = encodeLabelsFromMeta(metadata);

    // Exact CreateSpriteRequest schema (`/v1/sprites`): { name, labels, start }.
    const payload = {
      name: nativeName,
      labels,
      start: false,
    };

    const res = await this.apiHttp("create", {
      method: "POST",
      path: "/v1/sprites",
      json: payload,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 90_000,
      signal: cx.signal,
    });
    if (res.status === 200 || res.status === 201) {
      const created = parseUpstreamJson<unknown>(res, {
        provider: "fly-sprites",
        action: "create",
        resource: forgeName,
        isWrite: true,
      });
      if (!isValidSpriteObject(created)) {
        throw invalidUpstreamEnvelope(res, "SpriteResponse object with string name and status", {
          provider: "fly-sprites",
          action: "create",
          resource: forgeName,
          isWrite: true,
        });
      }
      if (!created.labels || created.labels.length === 0) {
        created.labels = labels;
      }
      const settled = await this.waitSettled(created, cx.signal, "create");
      if (!settled.labels || settled.labels.length === 0) {
        settled.labels = labels;
      }
      this.cacheSprite(settled);
      await this.ensureExecReady(settled, "create", cx.signal);
      return {
        action: "create",
        resource: this.toResource(settled),
        repeated: res.header("idempotent-replayed") === "true",
        native: settled as unknown as JsonValue,
      };
    }

    const mapped = mapUpstreamHttpError(res, {
      provider: "fly-sprites",
      action: "create",
      resource: forgeName,
      conflictKind: "resource",
      isWrite: true,
      bytesSent: true,
    });
    if (res.status === 409 && mapped instanceof Refusal) {
      mapped.withConstraint(verbStartsFrom("allocate"));
    }
    throw mapped;
  }

  async delete(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt> {
    const prev = await orUnknown("delete", () => this.fetchOperation(cx.key, cx.signal));
    if (prev.found && prev.source === "endpoint" && prev.operation.status >= 200 && prev.operation.status < 300) {
      if (prev.operation.method !== "DELETE") {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} was used for ${prev.operation.method}`)
          .withAction("delete")
          .withResource(request.id);
      }
      const sprite = prev.operation.response as SpriteRecord;
      if (sprite.name !== request.id && sprite.id !== request.id && spriteResourceId(sprite) !== request.id) {
        throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `idempotency key ${cx.key} deleted ${spriteResourceId(sprite)}, not ${request.id}`)
          .withAction("delete")
          .withResource(request.id);
      }
      this.forgetSprite(spriteForgeName(sprite), sprite.name);
      return { action: "delete", resource: this.toResource(sprite), repeated: true, native: sprite as unknown as JsonValue };
    }

    const owned = await orUnknown("delete", async () => (await this.listSprites(cx.signal)).owned);
    let target = owned.find(
      (s) => s.name === request.id || s.id === request.id || spriteResourceId(s) === request.id || spriteForgeName(s) === request.id,
    );
    if (!target) {
      const direct = await orUnknown("delete", () => this.getSprite(request.id, cx.signal, { isWrite: true, action: "delete" }));
      if (direct) {
        this.hydrateSprite(direct);
        if (this.isOwnedSprite(direct)) target = direct;
      } else {
        this.forgetSprite(request.id, request.id);
      }
    }
    if (!target) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Fly Sprite ${request.id}`)
        .withAction("delete")
        .withResource(request.id);
    }
    const targetName = spriteForgeName(target);
    const curState = mapSpriteState(target);
    admitVerb("delete", targetName, { kind: "listed", state: curState });
    const curGen = spriteGeneration(target);
    if (curGen !== request.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${curGen}, not ${request.generation}`)
        .withAction("delete")
        .withResource(targetName);
    }

    const res = await this.apiHttp("delete", {
      method: "DELETE",
      path: `/v1/sprites/${encodeURIComponent(target.name)}`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 60_000,
      signal: cx.signal,
    });
    if (res.status === 204 || res.status === 200 || res.status === 202) {
      if (res.status !== 204 && res.body.byteLength > 0) {
        parseUpstreamJson<unknown>(res, {
          provider: "fly-sprites",
          action: "delete",
          resource: targetName,
          isWrite: true,
        });
      }
      const receiptRes = this.toResource(target);
      this.forgetSprite(targetName, target.name);
      return {
        action: "delete",
        resource: receiptRes,
        repeated: res.header("idempotent-replayed") === "true",
        native: target as unknown as JsonValue,
      };
    }
    if (res.status === 404) this.forgetSprite(targetName, target.name);
    throw mapUpstreamHttpError(res, {
      provider: "fly-sprites",
      action: "delete",
      resource: targetName,
      isWrite: true,
      bytesSent: true,
    });
  }

  // ---- start / stop lifecycle ---------------------------------------------

  async start(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const opKey = `${cx.key}:start`;
    let found = await this.resolveOwnedSprite(target.resource, "start", cx.signal, true);
    if (!found) admitVerb("start", target.resource, { kind: "unlisted" });
    if (mapSpriteState(found!).kind === "moving") {
      found = this.hydrateSprite(await this.waitSettled(found!, cx.signal, "start"), target.resource);
    }
    const curState = mapSpriteState(found!);
    admitVerb("start", target.resource, { kind: "listed", state: curState });
    if (target.generation !== undefined && spriteGeneration(found!) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${spriteGeneration(found!)}, not ${target.generation}`)
        .withAction("start")
        .withResource(target.resource);
    }

    if (readForgeMeta(spriteMeta(found!), SW_START_OP_META) === opKey && curState.kind === "running") {
      this.cacheSprite(found!);
      return {
        action: "start",
        resource: this.toResource(found!),
        changed: true,
        repeated: true,
        native: found as unknown as JsonValue,
      };
    }

    const alreadyRunning = curState.kind === "running";
    const mergedMeta: Record<string, string> = {
      ...(spriteMeta(found!) ?? {}),
      [NAME_META]: spriteForgeName(found!),
      [SW_RESOURCE_ID_META]: spriteResourceId(found!),
      [SW_DESIRED_STATE_META]: "running",
      [SW_START_OP_META]: opKey,
    };
    const nextLabels = encodeLabelsFromMeta(mergedMeta);
    let updated = await this.updateSpriteLabels(found!, nextLabels, "start", target.resource, opKey, cx.signal);
    updated = await this.wakeSprite(updated, target.resource, "start", cx.signal);
    if (!updated.labels || updated.labels.length === 0) {
      updated.labels = nextLabels;
    }
    this.cacheSprite(updated);
    return {
      action: "start",
      resource: this.toResource(updated),
      changed: !alreadyRunning,
      repeated: false,
      native: updated as unknown as JsonValue,
    };
  }

  async stop(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    const opKey = `${cx.key}:stop`;
    let found = await this.resolveOwnedSprite(target.resource, "stop", cx.signal, true);
    if (!found) admitVerb("stop", target.resource, { kind: "unlisted" });
    if (mapSpriteState(found!).kind === "moving") {
      found = this.hydrateSprite(await this.waitSettled(found!, cx.signal, "stop"), target.resource);
    }
    const curState = mapSpriteState(found!);
    admitVerb("stop", target.resource, { kind: "listed", state: curState });
    if (target.generation !== undefined && spriteGeneration(found!) !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${spriteGeneration(found!)}, not ${target.generation}`)
        .withAction("stop")
        .withResource(target.resource);
    }

    if (readForgeMeta(spriteMeta(found!), SW_STOP_OP_META) === opKey && curState.kind === "stopped") {
      this.runningCache.delete(target.resource);
      this.runningCache.delete(spriteForgeName(found!));
      this.cacheSprite(found!);
      return {
        action: "stop",
        resource: this.toResource(found!),
        changed: true,
        repeated: true,
        native: found as unknown as JsonValue,
      };
    }

    const alreadyStopped = curState.kind === "stopped";
    if (!alreadyStopped && (found!.status === "running" || found!.status === "warm")) {
      // Best-effort filesystem sync before marking desired state stopped.
      try {
        await this.net.http(DEST_API, {
          method: "POST",
          path: `/v1/sprites/${encodeURIComponent(found!.name)}/exec?cmd=sync&path=sync`,
          timeoutMs: 5_000,
          signal: cx.signal,
        });
      } catch {
        // Ignore sync failures during stop.
      }
    }

    const mergedMeta: Record<string, string> = {
      ...(spriteMeta(found!) ?? {}),
      [NAME_META]: spriteForgeName(found!),
      [SW_RESOURCE_ID_META]: spriteResourceId(found!),
      [SW_DESIRED_STATE_META]: "stopped",
      [SW_STOP_OP_META]: opKey,
    };
    const nextLabels = encodeLabelsFromMeta(mergedMeta);
    const updated = await this.updateSpriteLabels(found!, nextLabels, "stop", target.resource, opKey, cx.signal);
    this.runningCache.delete(target.resource);
    this.runningCache.delete(spriteForgeName(updated));
    this.cacheSprite(updated);
    return {
      action: "stop",
      resource: this.toResource(updated),
      changed: !alreadyStopped,
      repeated: false,
      native: updated as unknown as JsonValue,
    };
  }

  // ---- run & binary-multiplexed HTTP /exec --------------------------------

  private async execSprite(
    spriteName: string,
    command: string,
    opts: {
      env?: Array<[string, string]>;
      dir?: string;
      stdin?: Uint8Array;
      timeoutMs: number;
      signal?: AbortSignal;
      machineName?: string;
      httpTimeoutMs?: number;
    },
  ): Promise<DecodedSpritesExecOutput> {
    const resource = opts.machineName ?? spriteName;
    let release: () => void;
    try {
      release = await this.execGuard.acquire(spriteName, { signal: opts.signal, resource, action: "exec" });
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }

    const wrapper = buildSpritesExecWrapper(opts.timeoutMs);
    const params = new URLSearchParams();
    params.append("cmd", "/bin/sh");
    params.append("cmd", "-c");
    params.append("cmd", wrapper);
    params.append("cmd", "--");
    params.append("cmd", "/bin/sh");
    params.append("cmd", "-c");
    params.append("cmd", command);
    params.set("path", "/bin/sh");
    if (opts.dir) params.set("dir", opts.dir);
    for (const [k, v] of opts.env ?? []) {
      params.append("env", `${k}=${v}`);
    }
    const hasStdin = opts.stdin !== undefined && opts.stdin.byteLength > 0;
    if (hasStdin) params.set("stdin", "true");

    let res: HttpResponse;
    try {
      res = await this.net.http(DEST_API, {
        method: "POST",
        path: `/v1/sprites/${encodeURIComponent(spriteName)}/exec?${params.toString()}`,
        headers: hasStdin ? { "Content-Type": "application/octet-stream" } : undefined,
        body: hasStdin ? opts.stdin : undefined,
        timeoutMs: opts.httpTimeoutMs ?? Math.min(300_000, Math.max(5_000, opts.timeoutMs + 5_000)),
        signal: opts.signal,
      });
    } catch (err) {
      // Post-dispatch HTTP transport timeout/drop on POST /exec means outcome is unknown.
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    } finally {
      release();
    }

    if (res.status === 401 || res.status === 403) {
      throw mapUpstreamHttpError(res, { provider: "fly-sprites", action: "exec", resource, isWrite: true });
    }
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `Fly Sprite ${resource} not found`)
        .withAction("exec")
        .withResource(resource);
    }
    if (res.status === 400) {
      const parsed = parseCloudError(res);
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, parsed.message || `invalid exec request for ${resource}`)
        .withAction("exec")
        .withResource(resource);
    }
    if (res.status === 408) {
      throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${resource} timed out (HTTP 408)`)
        .withAction("exec")
        .withResource(resource);
    }
    if (res.status !== 200) {
      const parsed = parseCloudError(res);
      throw new OutcomeUnknown("exec", parsed.message || `Fly Sprites /exec returned HTTP ${res.status}`);
    }

    const decoded = decodeSpritesExecOutput(res.body, resource);
    if (decoded.timedOut) {
      throw new Refusal(Reason.SW_PROVIDER_TIMEOUT, `command on ${resource} timed out`)
        .withAction("exec")
        .withResource(resource);
    }
    return decoded;
  }

  private guestExec(spriteName: string, machineName: string): GuestExec {
    return async (command, options) => {
      const ran = await this.execSprite(spriteName, command, {
        timeoutMs: Math.max(1, Math.round(options.timeoutSeconds * 1000)),
        signal: options.signal,
        machineName,
        httpTimeoutMs: options.httpTimeoutMs,
      });
      return { kind: "ran", exitCode: ran.exitCode, stdout: ran.stdout, stderr: ran.stderr };
    };
  }

  private async ensureExecReady(sprite: SpriteRecord, action: Action, signal?: AbortSignal): Promise<void> {
    if (mapSpriteState(sprite).kind !== "running") return;
    const name = spriteForgeName(sprite);
    await waitForExecReady({
      exec: this.guestExec(sprite.name, name),
      resource: name,
      action,
      signal,
      timeoutMs: this.guestExecReadyTimeoutMs,
      pollMs: this.guestExecReadyPollMs,
      probeTimeoutSeconds: this.guestExecProbeTimeoutSeconds,
    });
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    const env = validatePosixEnv(request.env, request.machine);
    const cmd = buildGuestRunCommand({ ...request, env: undefined });

    // Always verify live Sprite existence, ownership (sw.instance / sw.resource_id), and state before running.
    const found = await this.resolveOwnedSprite(request.machine, "exec", cx.signal, true);
    if (!found) {
      this.runningCache.delete(request.machine);
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Fly Sprite ${request.machine}`)
        .withAction("exec")
        .withResource(request.machine);
    }
    this.cacheSprite(found);
    const state = mapSpriteState(found);
    if (state.kind !== "running") {
      this.runningCache.delete(request.machine);
      return Ran.notRunning(state);
    }

    const ran = await this.execSprite(found.name, cmd, {
      env,
      stdin: request.stdin,
      timeoutMs: request.timeoutMs,
      signal: cx.signal,
      machineName: request.machine,
    });

    if (ran.stdoutBytes.byteLength > 0) await output.stdout(ran.stdoutBytes);
    if (ran.stderrBytes.byteLength > 0) await output.stderr(ran.stderrBytes);
    return Ran.exited(ran.exitCode);
  }

  // ---- stateful ext4 checkpoints (NDJSON /checkpoint & /restore) ----------

  private parseCheckpointsList(res: HttpResponse, action: Action): SpriteCheckpoint[] {
    const payload = parseUpstreamJson<unknown>(res, {
      provider: "fly-sprites",
      action,
      isWrite: false,
    });
    if (Array.isArray(payload)) return payload as SpriteCheckpoint[];
    throw invalidUpstreamEnvelope(res, "CheckpointList JSON array", {
      provider: "fly-sprites",
      action,
      isWrite: false,
    });
  }

  private async listCheckpoints(spriteName: string, signal?: AbortSignal, action: Action = "checkpoint"): Promise<SpriteCheckpoint[]> {
    const res = await this.apiHttp(action, {
      method: "GET",
      path: `/v1/sprites/${encodeURIComponent(spriteName)}/checkpoints`,
      signal,
    });
    if (res.status === 404) return [];
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, { provider: "fly-sprites", action, resource: spriteName, isWrite: false });
    }
    return this.parseCheckpointsList(res, action);
  }

  private async getCheckpoint(
    spriteName: string,
    checkpointId: string,
    signal?: AbortSignal,
    action: Action = "restore",
  ): Promise<SpriteCheckpoint | undefined> {
    const res = await this.apiHttp(action, {
      method: "GET",
      path: `/v1/sprites/${encodeURIComponent(spriteName)}/checkpoints/${encodeURIComponent(checkpointId)}`,
      signal,
    });
    if (res.status === 404) return undefined;
    if (res.status === 200) {
      const parsed = parseUpstreamJson<unknown>(res, {
        provider: "fly-sprites",
        action,
        resource: `${spriteName}:${checkpointId}`,
        isWrite: false,
      });
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || typeof (parsed as { id?: unknown }).id !== "string") {
        throw invalidUpstreamEnvelope(res, "CheckpointInfo object with string id", {
          provider: "fly-sprites",
          action,
          resource: `${spriteName}:${checkpointId}`,
          isWrite: false,
        });
      }
      return parsed as SpriteCheckpoint;
    }
    throw mapUpstreamHttpError(res, { provider: "fly-sprites", action, resource: checkpointId, isWrite: false });
  }

  private checkpointCommentForKey(key: string): string {
    return `forge:${createHash("sha256").update(`${this.instanceId}\0${key}`).digest("hex").slice(0, 24)}`;
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    const owned = await orUnknown("checkpoint", async () => (await this.listSprites(cx.signal)).owned);
    let found = this.findOwned(owned, target.resource);
    if (!found) {
      found = await this.spriteCache.resolveByName(target.resource, { signal: cx.signal, isWrite: true, action: "checkpoint" });
    }
    if (!found) admitVerb("capture", target.resource, { kind: "unlisted" });
    const curGen = spriteGeneration(found!);
    if (target.generation !== undefined && curGen !== target.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${target.resource} is at generation ${curGen}, not ${target.generation}`)
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const comment = this.checkpointCommentForKey(cx.key);
    const existingCkpts = await this.listCheckpoints(found!.name, cx.signal, "checkpoint");
    const prior = existingCkpts.find((c) => c.comment === comment);
    if (prior) {
      const capture = encodeSpriteCapture(this.instanceId, found!.name, prior.id);
      return {
        action: "checkpoint",
        capture,
        resource: this.toResource(found!),
        repeated: true,
        native: { capture, checkpoint: prior, sprite: found } as unknown as JsonValue,
      };
    }

    // Exact endpoint: POST /v1/sprites/{name}/checkpoint (singular!), returning application/x-ndjson.
    const res = await this.apiHttp("checkpoint", {
      method: "POST",
      path: `/v1/sprites/${encodeURIComponent(found!.name)}/checkpoint`,
      json: { comment },
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, {
        provider: "fly-sprites",
        action: "checkpoint",
        resource: target.resource,
        isWrite: true,
        bytesSent: true,
      });
    }

    parseCheckpointNdjson(res.text(), "checkpoint", target.resource);

    const afterCkpts = await this.listCheckpoints(found!.name, cx.signal, "checkpoint");
    const created = afterCkpts.find((c) => c.comment === comment);
    if (!created) {
      throw new OutcomeUnknown(
        "checkpoint",
        `Fly Sprites checkpoint stream completed for ${found!.name}, but checkpoint with comment ${comment} was not listed`,
      );
    }
    const capture = encodeSpriteCapture(this.instanceId, found!.name, created.id);
    return {
      action: "checkpoint",
      capture,
      resource: this.toResource(found!),
      repeated: false,
      native: { capture, checkpoint: created, sprite: found } as unknown as JsonValue,
    };
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    if ("new" in request.into) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        "Fly Sprites checkpoints are scoped to their source sprite and cannot be restored into a new sprite",
      )
        .withAction("restore")
        .withResource(request.into.new.name);
    }

    const decoded = decodeSpriteCapture(this.instanceId, request.capture, "restore");
    const targetName = request.into.in_place.resource;
    const owned = await orUnknown("restore", async () => (await this.listSprites(cx.signal)).owned);
    let existing = this.findOwned(owned, targetName);
    if (!existing) {
      existing = await this.spriteCache.resolveByName(targetName, { signal: cx.signal, isWrite: true, action: "restore" });
    }
    if (!existing) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Fly Sprite ${targetName}`)
        .withAction("restore")
        .withResource(targetName);
    }
    if (readForgeMeta(spriteMeta(existing), SW_RESTORE_ATTEMPT_META) === cx.key) {
      this.cacheSprite(existing);
      return {
        action: "restore",
        capture: request.capture,
        resource: this.toResource(existing),
        repeated: true,
        native: existing as unknown as JsonValue,
      };
    }

    const curGen = spriteGeneration(existing);
    if (curGen !== request.into.in_place.generation) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${targetName} is at generation ${curGen}, not ${request.into.in_place.generation}`)
        .withAction("restore")
        .withResource(targetName);
    }

    if (decoded.spriteName && decoded.spriteName !== existing.name) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `Fly Sprites checkpoint ${request.capture} belongs to sprite ${decoded.spriteName}, not ${existing.name}`,
      )
        .withAction("restore")
        .withResource(targetName);
    }

    const ckpt = await this.getCheckpoint(existing.name, decoded.checkpointId, cx.signal, "restore");
    if (!ckpt) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `checkpoint ${request.capture} absent`)
        .withAction("restore")
        .withResource(request.capture);
    }

    // Exact endpoint: POST /v1/sprites/{name}/checkpoints/{checkpoint_id}/restore (no body), returning application/x-ndjson.
    const res = await this.apiHttp("restore", {
      method: "POST",
      path: `/v1/sprites/${encodeURIComponent(existing.name)}/checkpoints/${encodeURIComponent(ckpt.id)}/restore`,
      headers: { "Idempotency-Key": cx.key },
      timeoutMs: 120_000,
      signal: cx.signal,
    });
    if (res.status !== 200) {
      throw mapUpstreamHttpError(res, {
        provider: "fly-sprites",
        action: "restore",
        resource: res.status === 404 ? request.capture : targetName,
        isWrite: true,
        bytesSent: true,
      });
    }
    parseCheckpointNdjson(res.text(), "restore", targetName);

    // Persist bumped generation, desired_state, and restore attempt in labels via PUT /v1/sprites/{name}.
    const wasExplicitlyStopped =
      mapSpriteState(existing).kind === "stopped" &&
      readForgeMeta(spriteMeta(existing), SW_DESIRED_STATE_META) === "stopped";
    const nextGen = curGen + 1;
    const mergedMeta: Record<string, string> = {
      ...(spriteMeta(existing) ?? {}),
      [NAME_META]: spriteForgeName(existing),
      [SW_RESOURCE_ID_META]: spriteResourceId(existing),
      [SW_GENERATION_META]: String(nextGen),
      [SW_RESTORE_ATTEMPT_META]: cx.key,
      [SW_DESIRED_STATE_META]: wasExplicitlyStopped ? "stopped" : "running",
    };
    const nextLabels = encodeLabelsFromMeta(mergedMeta);
    const updateRes = await this.apiHttp("restore", {
      method: "PUT",
      path: `/v1/sprites/${encodeURIComponent(existing.name)}`,
      json: { labels: nextLabels },
      timeoutMs: 30_000,
      signal: cx.signal,
    });
    if (updateRes.status !== 200) {
      throw new OutcomeUnknown(
        "restore",
        `Fly Sprite ${existing.name} checkpoint restored, but updating labels via PUT returned HTTP ${updateRes.status}`,
      );
    }
    const parsedUpdated = parseUpstreamJson<unknown>(updateRes, {
      provider: "fly-sprites",
      action: "restore",
      resource: targetName,
      isWrite: true,
    });
    if (!isValidSpriteObject(parsedUpdated)) {
      throw invalidUpstreamEnvelope(updateRes, "SpriteResponse from PUT /v1/sprites/{name}", {
        provider: "fly-sprites",
        action: "restore",
        resource: targetName,
        isWrite: true,
      });
    }
    let updated: SpriteRecord = parsedUpdated;
    if (!updated.labels || updated.labels.length === 0) {
      updated.labels = nextLabels;
    }
    if (!wasExplicitlyStopped && mapSpriteState(updated).kind === "stopped") {
      updated = await this.wakeSprite(updated, targetName, "restore", cx.signal);
      if (!updated.labels || updated.labels.length === 0) {
        updated.labels = nextLabels;
      }
    }
    this.cacheSprite(updated);
    return {
      action: "restore",
      capture: request.capture,
      resource: this.toResource(updated),
      repeated: false,
      native: updated as unknown as JsonValue,
    };
  }

  async retire(_cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    throw new Refusal(
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
      "Fly Sprites does not support deleting checkpoints",
    )
      .withAction("retire")
      .withResource(ref.capture);
  }

  // ---- crash-recovery lookup ----------------------------------------------

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    if (attempted.verb === "start" || attempted.verb === "stop") {
      const target = attempted.request.resource;
      const opKey = `${cx.key}:${attempted.verb}`;
      const opLabel = attempted.verb === "start" ? SW_START_OP_META : SW_STOP_OP_META;
      const desired = attempted.verb === "start" ? "running" : "stopped";
      try {
        const found = await this.resolveOwnedSprite(target, attempted.verb, cx.signal, false);
        if (!found) {
          return FoundResult.unknown(`Fly Sprite ${target} is unlisted in inventory`);
        }
        const state = mapSpriteState(found);
        const recordedOp = readForgeMeta(spriteMeta(found), opLabel);
        if (recordedOp === opKey) {
          if (state.kind === desired) {
            this.cacheSprite(found);
            return FoundResult.completedMoved({
              action: attempted.verb,
              resource: this.toResource(found),
              changed: true,
              repeated: true,
              native: found as unknown as JsonValue,
            });
          }
          if (state.kind === "moving") {
            return FoundResult.pending(1000);
          }
          if (state.kind === "stopped" || state.kind === "running") {
            return FoundResult.absentFromState(
              `Fly Sprite ${target} is currently ${state.kind}, not ${desired}`,
            );
          }
          return FoundResult.unknown(
            `Fly Sprite ${target} recorded ${opLabel}=${opKey} but currently reads ${state.kind}`,
          );
        }
        if (state.kind === "moving") {
          return FoundResult.pending(1000);
        }
        return FoundResult.absent(`Fly Sprite ${target} does not carry ${opLabel}=${opKey}`);
      } catch (err) {
        return FoundResult.unknown(
          `could not inspect Fly Sprite ${target} for ${attempted.verb} lookup: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    let opRes: Awaited<ReturnType<FlySpritesInstance["fetchOperation"]>>;
    try {
      opRes = await this.fetchOperation(cx.key, cx.signal);
    } catch (err) {
      return FoundResult.unknown(`could not read Fly Sprites operation ${cx.key}: ${err instanceof Error ? err.message : String(err)}`);
    }

    if (!opRes.found || opRes.source !== "endpoint") {
      if (attempted.verb === "run") return FoundResult.unknown(`Fly Sprites holds no command ledger for key ${cx.key}`);
      if (attempted.verb === "capture") {
        try {
          const owned = (await this.listSprites(cx.signal)).owned;
          const sprite = this.findOwned(owned, attempted.request.resource);
          if (!sprite) return FoundResult.absent(`Fly Sprites lists no sprite ${attempted.request.resource}`);
          const ckpts = await this.listCheckpoints(sprite.name, cx.signal, "checkpoint");
          const comment = this.checkpointCommentForKey(cx.key);
          const ckpt = ckpts.find((c) => c.comment === comment);
          if (!ckpt) return FoundResult.absent(`Fly Sprites lists no checkpoint for capture key ${cx.key}`);
          const capture = encodeSpriteCapture(this.instanceId, sprite.name, ckpt.id);
          return FoundResult.completedCaptured({
            action: "checkpoint",
            capture,
            resource: this.toResource(sprite),
            repeated: true,
            native: { capture, checkpoint: ckpt, sprite } as unknown as JsonValue,
          });
        } catch (err) {
          return FoundResult.unknown(`could not inspect Fly Sprites checkpoints: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      if (attempted.verb === "restore" && "in_place" in attempted.request.into) {
        try {
          const owned = (await this.listSprites(cx.signal)).owned;
          const matched = owned.find((s) => readForgeMeta(spriteMeta(s), SW_RESTORE_ATTEMPT_META) === cx.key);
          if (matched) {
            return FoundResult.completedCaptured({
              action: "restore",
              capture: attempted.request.capture,
              resource: this.toResource(matched),
              repeated: true,
              native: matched as unknown as JsonValue,
            });
          }
          return FoundResult.absent(`no sprite carries restore attempt ${cx.key}`);
        } catch (err) {
          return FoundResult.unknown(`could not inspect sprites for restore lookup: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      if (!opRes.found && opRes.revision !== undefined) {
        return FoundResult.absent(`Fly Sprites at revision ${opRes.revision} holds no write under key ${cx.key}`);
      }
      return await defaultLookupByAttempt(this, cx, attempted, {
        instanceId: this.instanceId,
        matchAttempt: (r, key) => readAttempt(r.metadata) === key,
      });
    }

    const op = opRes.operation;
    if (op.status >= 400) {
      return attempted.verb === "run"
        ? FoundResult.unknown(`Fly Sprites refused command under key ${cx.key} with HTTP ${op.status}`)
        : FoundResult.absent(`Fly Sprites refused ${op.method} ${op.path} with HTTP ${op.status}`);
    }

    switch (attempted.verb) {
      case "allocate": {
        const sprite = op.response as SpriteRecord;
        this.cacheSprite(sprite);
        return FoundResult.completedAllocated({
          action: "create",
          resource: this.toResource(sprite),
          repeated: true,
          native: sprite as unknown as JsonValue,
        });
      }
      case "delete": {
        const sprite = op.response as SpriteRecord;
        const targetName = sprite?.name ?? attempted.request.id;
        try {
          const probe = await this.probeSprite(targetName, cx.signal, { isWrite: false, action: "delete" });
          if (probe.kind === "present") {
            return FoundResult.unknown(`Fly Sprite ${targetName} is still present in status ${probe.sprite.status} after DELETE`);
          }
          if (probe.kind === "transient") {
            return FoundResult.unknown(`could not confirm Fly Sprite ${targetName} deletion (HTTP ${probe.status})`);
          }
          const stillListed = (await this.listSprites(cx.signal)).owned.some((s) => s.name === targetName);
          if (stillListed) {
            return FoundResult.unknown(`Fly Sprite ${targetName} is still listed in inventory after DELETE`);
          }
        } catch (err) {
          return FoundResult.unknown(`could not confirm Fly Sprite ${targetName} deletion: ${err instanceof Error ? err.message : String(err)}`);
        }
        return FoundResult.completedAllocated({
          action: "delete",
          resource: this.toResource(sprite),
          repeated: true,
          native: sprite as unknown as JsonValue,
        });
      }
      case "run":
      case "capture":
      case "restore":
      case "retire":
        return FoundResult.unknown(`Fly Sprites ${attempted.verb} under key ${cx.key} is not replayed from operation ledger`);
    }
  }

  // ---- economics, preview, readiness --------------------------------------

  async economics(cx: ReadContext): Promise<ProviderEconomics> {
    let runningCount = 0;
    let totalCount = 0;
    let runningLimit = 100;
    let warmLimit: number | undefined;
    try {
      const listed = await this.listSprites(cx.signal);
      totalCount = listed.all.length;
      runningCount = listed.all.filter((s) => mapSpriteState(s).kind === "running").length;
      if (listed.runningLimit !== undefined) runningLimit = listed.runningLimit;
      warmLimit = listed.warmLimit;
    } catch {
      // Static rate card fallback.
    }

    const plan = this.config.plan ?? "payg";
    const isPool = plan === "included_pool";
    const tiers: PriceTier[] = SPRITES_TIERS.map((t) => ({
      size: t.size,
      vcpu: t.vcpu,
      memory_mib: t.memory_mib,
      running_usd_per_hour: isPool ? 0 : t.rate,
      stopped_usd_per_day: 0,
      available: true,
    }));

    const notesParts: string[] = [];
    if (warmLimit !== undefined) notesParts.push(`warm_limit=${warmLimit}`);
    const bench = readBenchmarkNote(this.instanceId, { overridePath: this.config.benchmark_history_path, kind: "fly-sprites" });
    if (bench) notesParts.push(bench);
    notesParts.push(SPRITES_NOTES);

    const region = this.config.region?.trim() ?? "ord";
    return {
      currency: "USD",
      billing_model: isPool ? "included_pool" : "payg",
      source: this.config.plan ? "config_override" : "provider_default",
      as_of: "2026-12-06",
      observed_at: cx.clock.now().toISOString(),
      tiers,
      data_locality: {
        region,
        residency: inferResidencyFromRegion(region) ?? "us",
        jurisdiction: "us_entity",
      },
      quotas: {
        active_sandboxes: { used: runningCount, limit: runningLimit, remaining: Math.max(0, runningLimit - runningCount) },
        saved_snapshots: { used: totalCount, limit: 100, remaining: Math.max(0, 100 - totalCount) },
        can_start: runningCount < runningLimit,
        ...(runningCount >= runningLimit
          ? { start_blocked_reason: `Fly Sprites running limit reached (${runningCount} of ${runningLimit})` }
          : {}),
      },
      ...(isPool ? { server_ttl_exempt: true } : {}),
      notes: notesParts.join(" · "),
    };
  }

  async preview(cx: ReadContext, machine: string, _port: number): Promise<PreviewAccess> {
    const owned = (await this.listSprites(cx.signal)).owned;
    let found = this.findOwned(owned, machine);
    if (!found) {
      found = await this.spriteCache.resolveByName(machine, { signal: cx.signal, isWrite: false, action: "preview" });
    }
    if (!found) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `the instance lists no Fly Sprite ${machine}`)
        .withAction("preview")
        .withResource(machine);
    }
    const url = validatePreviewHttpsUrl(found.url);
    if (!url) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `Fly Sprite ${machine} has no valid HTTPS preview URL`,
      )
        .withAction("preview")
        .withResource(machine);
    }
    // Default url_settings.auth in Fly Sprites OpenAPI is "sprite" (authenticated).
    const tokenProtected = found.url_settings?.auth !== "public";
    return {
      url,
      token_protected: tokenProtected,
    };
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `fly-sprites has no readiness step ${step}`);
    }
    try {
      const { all } = await this.listSprites();
      return { holds: true, detail: `Fly Sprites API reachable (${all.length} sprites visible)` };
    } catch (err) {
      return {
        holds: false,
        detail: err instanceof Error ? err.message : String(err),
        fix: "Set SPRITES_TOKEN in ~/.config/somewhere/secrets.env and verify https://api.sprites.dev reachability.",
      };
    }
  }
}

export function createFlySpritesProvider(options?: FlySpritesProviderOptions): ComputeProviderApp<FlySpritesConfig, FlySpritesInstance> {
  const rawBase = options?.base ?? (process.env.SW_SPRITES_API_BASE?.trim() || DEFAULT_SPRITES_BASE);
  const base = validateFlySpritesBaseUrl(rawBase);
  const runtime: FlySpritesRuntimeOptions = {
    pollIntervalMs: options?.pollIntervalMs,
    stateWaitTimeoutMs: options?.stateWaitTimeoutMs,
    maxConcurrentExecGlobal: options?.maxConcurrentExecGlobal,
    maxConcurrentExecPerSandbox: options?.maxConcurrentExecPerSandbox,
    execSemaphoreWaitMs: options?.execSemaphoreWaitMs,
    guestExecReadyTimeoutMs: options?.guestExecReadyTimeoutMs,
    guestExecReadyPollMs: options?.guestExecReadyPollMs,
    guestExecProbeTimeoutSeconds: options?.guestExecProbeTimeoutSeconds,
    enableOperationsLedger: options?.enableOperationsLedger,
    disableOperationsLedger: options?.disableOperationsLedger,
  };

  return defineComputeProvider<FlySpritesConfig, FlySpritesInstance>({
    kind: "fly-sprites",
    package: { bundle: "sw-kind-fly-sprites", version: "0.1.0", publisher: "forge" },
    // Fly Sprites checkpoints are single-sprite with no DELETE or cross-sprite restore,
    // so declare inventory, allocate, delete, start, stop, and run end-to-end.
    verbs: ["inventory", "allocate", "delete", "start", "stop", "run"],
    defaultTtlSeconds: DEFAULT_TTL_SECONDS,
    configSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        plan: { type: "string", enum: ["included_pool", "payg"] },
        cpus: { type: "integer", minimum: 1, maximum: 16 },
        memory_mb: { type: "integer", minimum: 256, maximum: 65536 },
        storage_gb: { type: "integer", minimum: 1, maximum: 500 },
        region: { type: "string", minLength: 1 },
        org: { type: "string", minLength: 1 },
        max_memory_mib: { type: "integer", minimum: 256, maximum: 65536 },
        benchmark_history_path: { type: "string", minLength: 1 },
      },
    },
    describe: {
      constraints: { architectures: ["amd64"], isolation: "vm", persistence: "persistent", max_memory_mib: 65536, allocation: "allocate" },
      narrowing: { max_memory_mib: "/max_memory_mib" },
      destinations: [{ kind: "https", name: DEST_API, base, account: "SPRITES_TOKEN", credential: { kind: "bearer" } }],
      ready: ["api"],
      economics: true,
      inFlight: 4,
    },
    configure(config, setup) {
      return new FlySpritesInstance(setup.instance, config ?? {}, setup.net, base, runtime);
    },
  });
}
