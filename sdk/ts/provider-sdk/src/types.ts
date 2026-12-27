/**
 * Wire-compatible Forge protocol 2 domain types for compute and role providers.
 */
import type { JsonValue } from "./digest.ts";
import type { Net } from "./broker.ts";

export type Verb =
  | "inventory"
  | "allocate"
  | "start"
  | "stop"
  | "run"
  | "capture"
  | "restore"
  | "delete";

export type LifecycleAction = "start" | "stop";

export type Action =
  | "create"
  | "delete"
  | "start"
  | "stop"
  | "checkpoint"
  | "restore"
  | "retire"
  | "inventory"
  | "exec"
  | (string & {});

export type Isolation = "process" | "container" | "vm";
export type Persistence = "persistent" | "ephemeral";
export type Allocation = "allocate" | "enroll";

export interface Constraints {
  architectures: string[];
  isolation: Isolation;
  persistence: Persistence;
  max_memory_mib?: number;
  allocation: Allocation;
  hosts?: string[];
  channel?: boolean;
}

export interface Spec {
  memory_mib?: number;
  cpus?: number;
  arch?: string;
  source?: string;
  channel?: string;
}

export interface Narrowing {
  architectures?: string;
  max_memory_mib?: string;
}

export interface SocketRule {
  pointer: string;
  default?: string;
}

export interface Sealed {
  pointers: string[];
  pattern: string;
}

export interface Resources {
  memory_mib?: number;
  cpu_percent?: number;
  tasks?: number;
}

export type Credential =
  | { kind: "header"; name: string }
  | { kind: "bearer" }
  | { kind: "gcp_bearer" }
  | { kind: "basic"; user: string };

export type Destination =
  | {
      kind: "unix";
      name: string;
      pointer: string;
      default?: string;
    }
  | {
      kind: "https";
      name: string;
      base: string;
      account: string;
      credential: Credential;
      methods?: string[];
      paths?: string[];
      allowedHosts?: string[];
      configurableBase?: boolean;
    };

export type MachineState =
  | { kind: "stopped" }
  | { kind: "running" }
  | { kind: "paused"; native: string }
  | { kind: "moving"; native: string }
  | { kind: "broken"; native: string };

export const State = {
  stopped: (): MachineState => ({ kind: "stopped" }),
  running: (): MachineState => ({ kind: "running" }),
  paused: (native: string): MachineState => ({ kind: "paused", native }),
  moving: (native: string): MachineState => ({ kind: "moving", native }),
  broken: (native: string): MachineState => ({ kind: "broken", native }),
};

export function machineStateWord(state: MachineState): string {
  switch (state.kind) {
    case "stopped":
      return "stopped";
    case "running":
      return "running";
    case "paused":
    case "moving":
    case "broken":
      return state.native;
  }
}

export function machineStateToWire(state: MachineState): { state: string; state_kind?: string } {
  switch (state.kind) {
    case "stopped":
      return { state: "stopped" };
    case "running":
      return { state: "running" };
    case "paused":
    case "moving":
    case "broken":
      return { state: state.native, state_kind: state.kind };
  }
}

export type Standing =
  | { kind: "unlisted" }
  | { kind: "listed"; state: MachineState };

export interface Platform {
  os: string;
  arch: string;
}

export interface CloneSource {
  publication_id: string;
  candidate_id: string;
  generation_id: string;
  seal_id: string;
  bootstrap_image_sha256: string;
}

export type Provenance =
  | { kind: "configured_import" }
  | ({ kind: "published_clone" } & CloneSource);

export type ReapAction = "stop" | "delete";

export interface Resource {
  id: string;
  name: string;
  external_id?: string;
  generation: number;
  state: MachineState;
  platform: Platform;
  memory_mib?: number;
  actions: LifecycleAction[];
  idle_since?: string;
  provenance?: Provenance;
  channel?: string;
  address?: string;
  /** Optional key-value labels/metadata (omitted from wire JSON when absent or empty). */
  metadata?: Record<string, string>;
}

/** Encodes a `Resource` into its wire JSON representation (`state` + optional `state_kind`). */
export function resourceToWire(r: Resource): Record<string, JsonValue> {
  const { state, state_kind } = machineStateToWire(r.state);
  const out: Record<string, JsonValue> = {
    id: r.id,
    name: r.name,
    generation: r.generation,
    state,
    platform: { os: r.platform.os, arch: r.platform.arch },
    actions: [...r.actions].sort(),
  };
  if (state_kind !== undefined) out.state_kind = state_kind;
  if (r.external_id !== undefined) out.external_id = r.external_id;
  if (r.memory_mib !== undefined) out.memory_mib = r.memory_mib;
  if (r.idle_since !== undefined) out.idle_since = r.idle_since;
  if (r.provenance !== undefined) out.provenance = r.provenance as unknown as JsonValue;
  if (r.channel !== undefined) out.channel = r.channel;
  if (r.address !== undefined) out.address = r.address;
  if (r.metadata !== undefined) {
    const entries = Object.entries(r.metadata).filter(([, v]) => typeof v === "string");
    if (entries.length > 0) {
      entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      const meta: Record<string, JsonValue> = {};
      for (const [k, v] of entries) meta[k] = v;
      out.metadata = meta;
    }
  }
  return out;
}

export interface InventoryQuery {
  names: string[];
  /** Optional `If-None-Match` entity tag for conditional inventory reads (`304 Not Modified`). */
  if_none_match?: string;
}

export type CoverageScope = "inventory" | { resource: string };
export type CoverageStatus = "checked" | "unchecked" | "unsupported" | "unavailable";

export interface PageCoverage {
  scope: CoverageScope;
  status: CoverageStatus;
  complete: boolean;
  detail?: string;
}

export interface InventoryPage {
  resources: Resource[];
  coverage: PageCoverage[];
  /** Optional entity tag returned by the upstream inventory endpoint. */
  etag?: string;
  /** `true` when upstream confirmed `304 Not Modified` for `query.if_none_match`. */
  not_modified?: boolean;
}

export function inventoryPageToWire(page: InventoryPage): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = {
    resources: page.resources.map(resourceToWire),
    coverage: page.coverage.map((c) => {
      const row: Record<string, JsonValue> = {
        scope: c.scope,
        status: c.status,
        complete: c.complete,
      };
      if (c.detail !== undefined) row.detail = c.detail;
      return row;
    }),
  };
  if (page.etag !== undefined && page.etag.length > 0) out.etag = page.etag;
  if (page.not_modified !== undefined) out.not_modified = page.not_modified;
  return out;
}

export interface Attempt {
  operation: string;
  restart: number;
  fence: number;
}

export interface DaemonIdentity {
  [key: string]: JsonValue;
}

export interface Clock {
  /** Current instant observed from the host (or wall clock when not manual). */
  now(): Date;
  /** Whether the host is driving a manual test clock. */
  isManual(): boolean;
}

export interface ReadContext {
  readonly instance: string;
  readonly clock: Clock;
  readonly signal: AbortSignal;
}

export interface EffectContext {
  readonly attempt: Attempt;
  readonly key: string;
  readonly daemon: DaemonIdentity;
  readonly capability: string;
  readonly deadline?: Date;
  readonly signal: AbortSignal;
  /** Canonical Forge labels merged with request metadata (always populated on `allocate`). */
  readonly metadata?: Readonly<Record<string, string>>;
  /** Effective server-side safety ceiling TTL in seconds (populated on `allocate`). */
  readonly ttlSeconds?: number;
}

export interface AllocateContext extends EffectContext {
  /** Canonical Forge labels merged with any request-provided `metadata`. */
  readonly metadata: Readonly<Record<string, string>>;
  /** Effective server-side safety ceiling TTL in seconds (from request or configured default). */
  readonly ttlSeconds?: number;
}

export interface LookupContext {
  readonly attempt: Attempt;
  readonly key: string;
  readonly daemon: DaemonIdentity;
  readonly capability: string;
  readonly signal: AbortSignal;
}

export interface SetupContext {
  readonly instance: string;
  readonly clock: Clock;
  readonly net: Net;
}

export interface AllocateRequest {
  name?: string;
  spec: Spec;
  purpose?: string;
  metadata?: Record<string, string>;
  ttl_seconds?: number;
  reap_action?: ReapAction;
  lease_until?: string;
}

export interface DeleteRequest {
  id: string;
  generation: number;
}

export type WireAllocationRequest =
  | {
      create: {
        name?: string;
        spec: Spec;
        purpose?: string;
        metadata?: Record<string, string>;
        ttl_seconds?: number;
        reap_action?: ReapAction;
        lease_until?: string;
      };
    }
  | { delete: { id: string; generation: number } };

export interface AllocationReceipt {
  action: Action;
  resource: Resource;
  repeated: boolean;
  native: JsonValue;
}

export function allocationReceiptToWire(r: AllocationReceipt): Record<string, JsonValue> {
  return {
    action: r.action,
    resource: resourceToWire(r.resource),
    repeated: r.repeated,
    native: r.native,
  };
}

export interface Target {
  resource: string;
  generation?: number;
  force?: boolean;
}

export interface TransitionRequest {
  resource: string;
  action: LifecycleAction;
  generation?: number;
  force?: boolean;
}

export interface TransitionReceipt {
  action: LifecycleAction;
  resource: Resource;
  changed: boolean;
  repeated: boolean;
  native: JsonValue;
}

export function transitionReceiptToWire(r: TransitionReceipt): Record<string, JsonValue> {
  return {
    action: r.action,
    resource: resourceToWire(r.resource),
    changed: r.changed,
    repeated: r.repeated,
    native: r.native,
  };
}

export type RunDir = "home" | { under_home: string };

export interface TerminalSize {
  cols: number;
  rows: number;
}

export interface Terminal {
  size: TerminalSize;
  term?: string;
}

export interface RunRequest {
  machine: string;
  argv: string[];
  dir: RunDir;
  stdin?: Uint8Array;
  env?: Record<string, string>;
  credentials?: boolean;
  terminal?: Terminal;
  io?: "batch" | "stream";
  /** Timeout parsed in milliseconds from the wire ISO-8601 duration (e.g. "PT30S"). */
  timeoutMs: number;
  /** Original wire timeout string. */
  timeoutRaw: string;
}

export interface RunOutputWriter {
  stdout(chunk: Uint8Array | string): Promise<void>;
  stderr(chunk: Uint8Array | string): Promise<void>;
  truncated(): void;
}

export type RanResult =
  | { kind: "exited"; status: number }
  | { kind: "not_running"; state: MachineState };

export const Ran = {
  exited: (status: number): RanResult => ({ kind: "exited", status }),
  notRunning: (state: MachineState): RanResult => ({ kind: "not_running", state }),
};

export interface RestoreIntoNew {
  name: string;
  spec: Spec;
  metadata?: Record<string, string>;
  reap_action?: ReapAction;
  lease_until?: string;
}

export type RestoreInto =
  | { new: RestoreIntoNew }
  | { in_place: { resource: string; generation: number } };

export interface RestoreRequest {
  capture: string;
  into: RestoreInto;
}

export interface CaptureRef {
  capture: string;
  resource: string;
}

export type WireCaptureRequest =
  | { capture: { resource: string; generation?: number } }
  | { restore: { capture: string; into: RestoreInto } }
  | { retire: { capture: string; resource: string } };

export interface CaptureReceipt {
  action: Action;
  capture: string;
  resource: Resource;
  repeated: boolean;
  native: JsonValue;
}

export function captureReceiptToWire(r: CaptureReceipt): Record<string, JsonValue> {
  return {
    action: r.action,
    capture: r.capture,
    resource: resourceToWire(r.resource),
    repeated: r.repeated,
    native: r.native,
  };
}

export interface ExportedCapture {
  format: string;
}

export interface ImportedCapture {
  from: string;
}

export interface KernelReceipt {
  provider: string;
  native: JsonValue;
  output: Record<string, JsonValue>;
  summary: string;
  resource_generation?: number;
}

export type Done =
  | { kind: "allocated"; receipt: AllocationReceipt }
  | { kind: "moved"; receipt: TransitionReceipt }
  | { kind: "captured"; receipt: CaptureReceipt }
  | { kind: "receipt"; receipt: KernelReceipt };

export function doneToKernelReceipt(done: Done, instance: string): KernelReceipt {
  switch (done.kind) {
    case "allocated": {
      const r = done.receipt;
      return {
        provider: instance,
        native: r.native,
        output: { resource: resourceToWire(r.resource) },
        summary: `${r.action} ${r.resource.name}`,
        resource_generation: r.resource.generation,
      };
    }
    case "moved": {
      const r = done.receipt;
      return {
        provider: instance,
        native: r.native,
        output: {
          resource: resourceToWire(r.resource),
          changed: r.changed,
        },
        summary: `${r.action} ${r.resource.name}`,
        resource_generation: r.resource.generation,
      };
    }
    case "captured": {
      const r = done.receipt;
      return {
        provider: instance,
        native: r.native,
        output: {
          resource: resourceToWire(r.resource),
          capture: r.capture,
        },
        summary: `${r.action} ${r.resource.name}`,
        resource_generation: r.resource.generation,
      };
    }
    case "receipt":
      return { ...done.receipt, provider: instance };
  }
}

export type AbsenceBasis = "attempt_record" | "converging_state";

export type Found =
  | { kind: "completed"; done: Done }
  | { kind: "pending"; retryMs: number }
  | { kind: "absent"; proof: string; basis: AbsenceBasis }
  | { kind: "unknown"; why: string };

export const FoundResult = {
  completedAllocated: (receipt: AllocationReceipt): Found => ({
    kind: "completed",
    done: { kind: "allocated", receipt },
  }),
  completedMoved: (receipt: TransitionReceipt): Found => ({
    kind: "completed",
    done: { kind: "moved", receipt },
  }),
  completedCaptured: (receipt: CaptureReceipt): Found => ({
    kind: "completed",
    done: { kind: "captured", receipt },
  }),
  completedReceipt: (receipt: KernelReceipt): Found => ({
    kind: "completed",
    done: { kind: "receipt", receipt },
  }),
  pending: (retryMs: number): Found => ({ kind: "pending", retryMs }),
  absent: (proof: string): Found => ({ kind: "absent", proof, basis: "attempt_record" }),
  absentFromState: (proof: string): Found => ({
    kind: "absent",
    proof,
    basis: "converging_state",
  }),
  unknown: (why: string): Found => ({ kind: "unknown", why }),
};

export type Attempted =
  | { verb: "allocate"; request: AllocateRequest }
  | { verb: "delete"; request: DeleteRequest }
  | { verb: "start"; request: Target }
  | { verb: "stop"; request: Target }
  | { verb: "run"; request: RunRequest }
  | { verb: "capture"; request: Target }
  | { verb: "restore"; request: RestoreRequest }
  | { verb: "retire"; request: CaptureRef };

export interface ReadinessReading {
  holds: boolean;
  detail: string;
  fix?: string;
}

export type BillingModel = "local_free" | "included_pool" | "payg";
export type EconomicsSource = "api" | "provider_default" | "config_override";

export interface PriceTier {
  size: string;
  vcpu: number;
  memory_mib: number;
  running_usd_per_hour: number;
  stopped_usd_per_day?: number;
  available?: boolean;
  unavailable_reason?: string;
}

export interface ProviderAllowance {
  included_remaining_usd?: number;
  included_total_usd?: number;
  wallet_usd?: number;
  renews_at?: string;
}

export interface QuotaWindow {
  used: number;
  limit: number;
  remaining?: number;
  overage_usd_per_unit?: number;
}

export interface ProviderQuotas {
  active_sandboxes?: QuotaWindow;
  saved_snapshots?: QuotaWindow;
  starts_minute?: QuotaWindow;
  starts_hour?: QuotaWindow;
  starts_day?: QuotaWindow;
  can_start?: boolean;
  start_blocked_reason?: string;
}

export type DataResidency = "local" | "eu" | "us" | "ch" | "uk" | "ap";

export type DataJurisdiction = "local" | "eu_sovereign" | "us_entity" | "ch_sovereign" | "uk_entity";

export interface DataLocality {
  region?: string;
  residency?: DataResidency;
  jurisdiction?: DataJurisdiction;
}

/** Infers a data-residency zone from common cloud region identifiers. */
export function inferResidencyFromRegion(region?: string): DataResidency | undefined {
  if (!region) return undefined;
  const r = region.trim().toLowerCase();
  if (!r) return undefined;
  if (r === "local") return "local";
  if (
    r === "ch" ||
    r.startsWith("ch-") ||
    r === "europe-west6" ||
    r.startsWith("europe-west6-") ||
    r === "eu-central-2" ||
    ["zrh", "zrh1", "gva"].includes(r)
  ) {
    return "ch";
  }
  if (
    r === "uk" ||
    r.startsWith("uk-") ||
    r === "europe-west2" ||
    r.startsWith("europe-west2-") ||
    r === "eu-west-2" ||
    ["lon", "lon1", "lhr", "lhr1"].includes(r)
  ) {
    return "uk";
  }
  if (
    r === "eu" ||
    r.startsWith("eu-") ||
    r.startsWith("europe-") ||
    r.startsWith("fr-par") ||
    r.startsWith("nl-ams") ||
    r.startsWith("pl-waw") ||
    r.startsWith("de-") ||
    r.startsWith("fi-") ||
    ["fra", "fra1", "dub", "dub1", "ams", "ams1", "cdg", "cdg1", "arn", "arn1", "fsn1", "nbg1", "hel1", "mad", "mil", "waw"].includes(r)
  ) {
    return "eu";
  }
  if (
    r === "us" ||
    r.startsWith("us-") ||
    ["iad", "iad1", "sfo", "sfo1", "pdx", "pdx1", "cle1", "nyc", "lax", "dal", "ord", "dfw", "ash", "hil"].includes(r)
  ) {
    return "us";
  }
  if (
    r === "ap" ||
    r.startsWith("ap-") ||
    r.startsWith("asia-") ||
    ["tyo", "hnd1", "sin", "sin1", "syd", "syd1", "bom1", "icn1", "kix1"].includes(r)
  ) {
    return "ap";
  }
  return undefined;
}

export interface ProviderEconomics {
  currency: string;
  billing_model: BillingModel;
  source: EconomicsSource;
  as_of?: string;
  observed_at?: string;
  tiers: PriceTier[];
  allowance?: ProviderAllowance;
  quotas?: ProviderQuotas;
  data_locality?: DataLocality;
  notes?: string;
  /** Deterministic non-secret SHA-256 scope (`sha256("${kind}:${accountId}")`). */
  account_scope?: string;
  /** `true` when this provider/account is exempt from server-side safety TTL enforcement. */
  server_ttl_exempt?: boolean;
}

/** Returns the smallest available tier fitting `memoryMib` (or cheapest available when omitted). */
export function selectPriceTier(econ: ProviderEconomics, memoryMib?: number): PriceTier | undefined {
  const matching = econ.tiers
    .filter((t) => t.available !== false)
    .filter((t) => memoryMib === undefined || t.memory_mib >= memoryMib)
    .sort((a, b) => a.memory_mib - b.memory_mib || a.running_usd_per_hour - b.running_usd_per_hour);
  return matching[0];
}

/** Formats a compact one-line summary of provider pricing, allowance, and live quotas. */
export function formatEconomicsSummary(econ: ProviderEconomics, memoryMib?: number): string {
  const parts: string[] = [];
  if (econ.billing_model === "local_free") {
    parts.push("local ($0/h)");
  } else {
    const tier = selectPriceTier(econ, memoryMib);
    parts.push(tier ? `${tier.size} ($${tier.running_usd_per_hour.toFixed(3)}/h)` : econ.billing_model);
  }
  if (econ.allowance?.included_remaining_usd !== undefined) {
    const wallet = econ.allowance.wallet_usd ?? 0;
    parts.push(`$${econ.allowance.included_remaining_usd.toFixed(2)} pool left, $${wallet.toFixed(2)} wallet`);
  }
  if (econ.quotas?.active_sandboxes) {
    parts.push(`${econ.quotas.active_sandboxes.used}/${econ.quotas.active_sandboxes.limit} running`);
  }
  if (econ.quotas?.saved_snapshots) {
    parts.push(`${econ.quotas.saved_snapshots.used}/${econ.quotas.saved_snapshots.limit} snapshots`);
  }
  if (econ.quotas?.starts_day) {
    parts.push(`${econ.quotas.starts_day.used}/${econ.quotas.starts_day.limit} starts/24h`);
  }
  return parts.join(" · ");
}

export interface PackageMetadata {
  bundle: string;
  version: string;
  publisher?: string;
}

export interface DescribeSpec {
  constraints: Constraints;
  narrowing?: Narrowing;
  destinations?: Destination[];
  ready?: string[];
  /** Declare `true` when the instance implements `economics(cx)` (`economics.observe`). */
  economics?: boolean;
  /** Declare `true` when the instance exposes `fileTransfer` (`transfer.*` RPCs). */
  fileTransfer?: boolean;
  sealed?: Sealed;
  inFlight?: number;
  resources?: Resources;
  platforms?: string[];
}

export type NetworkScope = "local_only" | "existing_control_only" | "approved_network";

export interface TransferCapabilities {
  read_range: boolean;
  write_range: boolean;
  immutable_read: boolean;
  source_digest: boolean;
  staging: boolean;
  atomic_file_replace: boolean;
  atomic_tree_swap: boolean;
  conditional_commit: boolean;
  durable_resume: boolean;
  guest_companion: boolean;
  binary_stream: boolean;
  sparse_extents: boolean;
  max_request_bytes: number;
  max_response_bytes: number;
  max_parallel: number;
  network_scope: NetworkScope;
}

export type TransferEntryKind = "regular" | "directory" | "other";

export type FileTransferReply<T> =
  | { kind: "ok"; value: T }
  | { kind: "not_running"; state: MachineState };

export const TransferReply = {
  ok: <T>(value: T): FileTransferReply<T> => ({ kind: "ok", value }),
  notRunning: <T = never>(state: MachineState): FileTransferReply<T> => ({
    kind: "not_running",
    state,
  }),
};

export interface TransferStatRequest {
  machine: string;
  path: string;
}

export interface TransferStatReply {
  exists: boolean;
  kind?: TransferEntryKind;
  size: number;
  sha256?: string;
  mode?: number;
}

export interface DownloadRangeRequest {
  machine: string;
  path: string;
  offset: number;
  length: number;
}

export interface DownloadRangeReply {
  data: Uint8Array;
  offset: number;
  total_size: number;
  eof: boolean;
  chunk_sha256: string;
}

export interface StageWriteRequest {
  machine: string;
  stage_id: string;
  path: string;
  offset: number;
  data: Uint8Array;
}

export interface StageWriteReply {
  bytes_written: number;
  chunk_sha256: string;
}

export interface CommitStagedRequest {
  machine: string;
  stage_id: string;
  path: string;
  expected_size: number;
  expected_sha256: string;
  mode: number;
}

export interface CommitStagedReply {
  size: number;
  sha256: string;
  mode: number;
}

export interface AbortStagedRequest {
  machine: string;
  stage_id: string;
  path: string;
}

export interface FileTransfer {
  capabilities(): TransferCapabilities;
  statFile(cx: EffectContext, request: TransferStatRequest): Promise<FileTransferReply<TransferStatReply>>;
  downloadRange(cx: EffectContext, request: DownloadRangeRequest): Promise<FileTransferReply<DownloadRangeReply>>;
  stageWriteRange(cx: EffectContext, request: StageWriteRequest): Promise<FileTransferReply<StageWriteReply>>;
  commitStagedFile(cx: EffectContext, request: CommitStagedRequest): Promise<FileTransferReply<CommitStagedReply>>;
  abortStagedFile(cx: EffectContext, request: AbortStagedRequest): Promise<FileTransferReply<void>>;
  /** Optional descriptor-safe mode setter used by Tier B native HTTP uploaders after upload. */
  chmodFile?(cx: EffectContext, machine: string, cleanPath: string, mode: number): Promise<FileTransferReply<void>>;
}

export interface PreviewAccess {
  /** Clean upstream HTTP(S) base URL (never carrying secret query tokens). */
  url: string;
  /** Whether the upstream preview requires token/header authentication. */
  token_protected?: boolean;
  /** Optional tokenized URL used once to exchange for session cookies (e.g. Boat `?_token=...`). */
  launch_url?: string;
  /** Optional authentication headers injected on proxied HTTP requests strictly in daemon memory. */
  headers?: Record<string, string>;
}

export interface AccountIdentity {
  /** Provider kind name (e.g. `"boat"`, `"exe"`, `"gcp"`). */
  kind: string;
  /** Stable, non-secret account/org/project identifier (never an API token or password). */
  accountId: string;
}

export type WatchEventKind = "upsert" | "delete" | "resync";

export interface WatchEvent {
  kind: WatchEventKind;
  resource?: Resource;
  resourceId?: string;
  name?: string;
  observedAt?: string;
}

export interface ComputeInstance {
  /** Optional instance-level default safety TTL ceiling (seconds) injected into `AllocateContext.ttlSeconds`. */
  readonly defaultTtlSeconds?: number;
  list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage>;
  /**
   * Optional crash-recovery attempt lookup. When omitted, `Protocol2Server` automatically
   * uses `defaultLookupByAttempt` backed by `list()` + `forge.attempt` metadata.
   */
  lookup?(cx: LookupContext, attempted: Attempted): Promise<Found>;
  allocate?(cx: AllocateContext, request: AllocateRequest): Promise<AllocationReceipt>;
  delete?(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt>;
  start?(cx: EffectContext, target: Target): Promise<TransitionReceipt>;
  stop?(cx: EffectContext, target: Target): Promise<TransitionReceipt>;
  adopt?(cx: EffectContext, resource: string): Promise<void>;
  run?(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult>;
  capture?(cx: EffectContext, target: Target): Promise<CaptureReceipt>;
  restore?(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt>;
  retire?(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt>;
  exportCapture?(cx: EffectContext, capture: JsonValue, into: string): Promise<ExportedCapture>;
  importCapture?(cx: EffectContext, from: string): Promise<ImportedCapture>;
  checkReady?(step: string): Promise<ReadinessReading>;
  economics?(cx: ReadContext): Promise<ProviderEconomics>;
  preview?(cx: ReadContext, machine: string, port: number): Promise<PreviewAccess>;
  /** Optional verified file transfer adapter (`transfer.*` Protocol 2 RPCs). */
  readonly fileTransfer?: FileTransfer;
  /** True when `stop()` honours `target.force === true` (e.g. stopping without snapshotting). */
  readonly supportsForceStop?: boolean;
  /**
   * Optional account identity resolver used by `Protocol2Server` to derive and cache
   * a non-secret `account_scope` (`sha256("${kind}:${accountId}")`), attached automatically
   * to `economics.observe` results and `cx.metadata["sw.account_scope"]` on `allocate`.
   */
  accountIdentity?(cx: ReadContext): Promise<AccountIdentity | undefined>;
  /**
   * Optional push/watch stream for inventory updates. Started when the instance is configured
   * and cleanly aborted via `cx.signal` on reconfigure or server shutdown.
   */
  watch?(cx: ReadContext, emit: (event: WatchEvent) => void): Promise<void>;
}

export interface ComputeProviderSpec<TConfig = Record<string, unknown>, TInstance extends ComputeInstance = ComputeInstance> {
  /** Provider kind name (e.g. `gcp`, `boat`, `testcloud`). */
  kind: string;
  /** Bundle package metadata (defaults to `sw-kind-<kind>`, version `0.1.0`). */
  package?: Partial<PackageMetadata>;
  /** Supported verbs (`inventory` is always included automatically). */
  verbs: Verb[];
  /** Inline JSON Schema (draft 2019-09, no `$ref`) for the instance configuration. */
  configSchema: Record<string, JsonValue>;
  /** Platform constraints, narrowing rules, destinations, readiness steps, and sealed capture pattern. */
  describe: DescribeSpec;
  /** Optional provider-level default safety TTL ceiling (seconds) injected into `AllocateContext.ttlSeconds`. */
  defaultTtlSeconds?: number;
  /** Validates configuration and returns a configured provider instance. */
  configure(config: TConfig, setup: SetupContext): TInstance | Promise<TInstance>;
}

/**
 * Parses an ISO-8601 duration string produced by Rust `jiff::SignedDuration` (e.g. "PT30S", "PT1M5.5S", "PT0.25S")
 * into milliseconds. Falls back to 30_000 ms if unparseable.
 */
export function parseIsoDurationMs(raw: unknown): number {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return Math.max(0, Math.round(raw));
  }
  if (typeof raw !== "string") {
    return 30_000;
  }
  const match =
    /^(-)?P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$/i.exec(raw.trim());
  if (!match) {
    return 30_000;
  }
  const sign = match[1] ? -1 : 1;
  const days = match[2] ? Number(match[2]) : 0;
  const hours = match[3] ? Number(match[3]) : 0;
  const mins = match[4] ? Number(match[4]) : 0;
  const secs = match[5] ? Number(match[5]) : 0;
  const ms = sign * (((days * 24 + hours) * 60 + mins) * 60 + secs) * 1000;
  return Math.max(0, Math.round(ms));
}
