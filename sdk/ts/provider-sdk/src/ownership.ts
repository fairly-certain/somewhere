/**
 * Canonical Forge resource metadata, account-scope hashing, unified ownership checks
 * (with snapshot-inherited comment collision safety), and default `lookup()` backed by
 * `inventory()` + `forge.attempt`.
 */
import { createHash } from "node:crypto";
import { canonicalDigest } from "./digest.ts";
import {
  FoundResult,
  State,
  type Attempted,
  type Clock,
  type ComputeInstance,
  type DaemonIdentity,
  type Found,
  type InventoryPage,
  type LookupContext,
  type ReapAction,
  type ReadContext,
  type Resource,
} from "./types.ts";

export const SW_META_MANAGED = "sw.managed";
export const SW_META_ATTEMPT = "sw.attempt";
export const SW_META_OWNER_DAEMON = "sw.owner_daemon";
export const SW_META_ACCOUNT_SCOPE = "sw.account_scope";
export const SW_META_LEASE_UNTIL = "sw.lease_until";
export const SW_META_REAP_ACTION = "sw.reap_action";
export const SW_META_INSTANCE = "sw.instance";

/**
 * Extracts the stable daemon ID string from a `DaemonIdentity` object (or raw string).
 * Falls back to a deterministic 32-char canonical digest when `daemon` has no `id` field.
 */
export function extractOwnerDaemonId(daemon?: DaemonIdentity | string): string | undefined {
  if (typeof daemon === "string") {
    const trimmed = daemon.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  if (!daemon || typeof daemon !== "object") return undefined;
  if (typeof daemon.id === "string" && daemon.id.trim().length > 0) {
    return daemon.id.trim();
  }
  if (typeof daemon.daemon_id === "string" && daemon.daemon_id.trim().length > 0) {
    return daemon.daemon_id.trim();
  }
  if (Object.keys(daemon).length === 0) return undefined;
  return canonicalDigest(daemon).slice(0, 32);
}

/** Returns current and earlier daemon IDs from a `DaemonIdentity` (deduplicated). */
export function daemonIdentityIds(daemon?: DaemonIdentity | string): string[] {
  const out: string[] = [];
  const primary = extractOwnerDaemonId(daemon);
  if (primary) out.push(primary);
  if (daemon && typeof daemon === "object" && Array.isArray(daemon.earlier)) {
    for (const prev of daemon.earlier) {
      if (typeof prev === "string") {
        const trimmed = prev.trim();
        if (trimmed && !out.includes(trimmed)) out.push(trimmed);
      }
    }
  }
  return out;
}

/**
 * Derives a deterministic, non-secret `account_scope` identifier:
 * `sha256("${kind}:${accountId}")` as 64 lowercase hex characters.
 * Never pass raw API tokens, bearer secrets, or unhashed PII as `accountId`.
 */
export function deriveAccountScope(kind: string, accountId: string): string {
  const k = kind.trim();
  const id = accountId.trim();
  if (!k || !id) {
    throw new Error("deriveAccountScope requires non-empty kind and accountId");
  }
  return createHash("sha256").update(`${k}:${id}`, "utf8").digest("hex");
}

export interface BuildForgeMetadataInput {
  /** Attempt key (`op.key`). */
  attemptKey: string;
  /** Configured provider instance ID. */
  instanceId: string;
  /** Daemon identity (`op.daemon`) or raw daemon ID string. */
  daemon?: DaemonIdentity | string;
  /** Derived non-secret `account_scope` hash (from `deriveAccountScope`). */
  accountScope?: string;
  /** Optional lease expiry timestamp (`req.lease_until`). */
  leaseUntil?: string;
  /** Reap action (`"stop" | "delete"`), defaulting to `"stop"`. */
  reapAction?: ReapAction;
  /** Additional request-provided metadata merged underneath canonical `forge.*` labels. */
  requestMetadata?: Readonly<Record<string, string>>;
}

/**
 * Builds the canonical Forge metadata map merged with any request-provided labels.
 * Canonical `forge.*` labels always take precedence over caller-provided keys.
 */
export function buildForgeMetadata(input: BuildForgeMetadataInput): Readonly<Record<string, string>> {
  const out: Record<string, string> = {};
  if (input.requestMetadata) {
    for (const [k, v] of Object.entries(input.requestMetadata)) {
      if (k.length > 0 && typeof v === "string") {
        out[k] = v;
      }
    }
  }

  out[SW_META_MANAGED] = "true";
  out[SW_META_ATTEMPT] = input.attemptKey;
  out[SW_META_INSTANCE] = input.instanceId;
  out[SW_META_REAP_ACTION] = input.reapAction ?? "stop";

  const ownerDaemon = extractOwnerDaemonId(input.daemon);
  if (ownerDaemon) {
    out[SW_META_OWNER_DAEMON] = ownerDaemon;
  }
  if (input.accountScope && input.accountScope.trim().length > 0) {
    out[SW_META_ACCOUNT_SCOPE] = input.accountScope.trim();
  }
  if (input.leaseUntil && input.leaseUntil.trim().length > 0) {
    out[SW_META_LEASE_UNTIL] = input.leaseUntil.trim();
  }

  return Object.freeze(out);
}

/**
 * Reads a canonical Forge metadata key from a label map, supporting both dotted
 * (`forge.attempt`) and underscore-normalized (`forge_attempt`) cloud label formats.
 */
export function readForgeMeta(
  metadata: Readonly<Record<string, string | undefined>> | undefined,
  key: string,
): string | undefined {
  if (!metadata) return undefined;
  const direct = metadata[key];
  if (typeof direct === "string" && direct.length > 0) return direct;
  const underscored = key.replace(/\./g, "_");
  if (underscored !== key) {
    const alt = metadata[underscored];
    if (typeof alt === "string" && alt.length > 0) return alt;
  }
  return undefined;
}

/** Attempt label written by provider bundles before `sw.attempt`; still read for idempotency. */
export const LEGACY_ATTEMPT_LABEL = "sw.attempt-key";

/** Reads the attempt key a resource was created under, from current or legacy labels. */
export function readAttempt(metadata?: Record<string, string>): string | undefined {
  return readForgeMeta(metadata, SW_META_ATTEMPT) ?? metadata?.[LEGACY_ATTEMPT_LABEL];
}

/** Drops empty keys and empty or non-string values; returns `undefined` when nothing is left. */
export function cleanMetadata(raw?: Record<string, string>): Record<string, string> | undefined {
  if (!raw) return undefined;
  const entries = Object.entries(raw).filter(([k, v]) => k.length > 0 && typeof v === "string" && v.length > 0);
  return entries.length > 0 ? Object.fromEntries(entries) : undefined;
}

export interface CommentIdentity {
  /** Machine name recorded inside a comment/description string. */
  recordedName?: string;
  /** Actual observed VM/resource name (or ID). */
  actualName: string;
  /** Optional provider name normalizer (e.g. exe.dev `normalizeExeVmName`). */
  normalize?: (name: string) => string;
}

/**
 * Verifies that a comment/description's recorded machine name matches the observed VM
 * name (directly or after optional provider normalization). Prevents VMs cloned from a
 * snapshot from falsely inheriting the snapshot's ownership metadata.
 */
export function commentMatchesVmName(identity: CommentIdentity): boolean {
  const recorded = identity.recordedName?.trim();
  const actual = identity.actualName.trim();
  if (!recorded || !actual) return false;
  if (recorded === actual) return true;
  if (identity.normalize) {
    return identity.normalize(recorded) === actual;
  }
  return false;
}

export interface MachineOwnershipCandidate {
  /** Observed resource/VM name. */
  name: string;
  /** Optional provider-native resource ID when distinct from `name`. */
  id?: string;
  /** Key-value labels/metadata stored on the remote resource. */
  metadata?: Readonly<Record<string, string | undefined>>;
  /** Flat tag list (e.g. exe.dev tags or cloud instance tags). */
  tags?: readonly string[];
  /**
   * Optional ownership fields parsed from a free-text comment/description that may be
   * inherited verbatim when a VM is cloned from a snapshot.
   */
  commentMetadata?: {
    managed?: boolean;
    instance?: string;
    ownerDaemon?: string;
    recordedName?: string;
  };
}

export interface MachineOwnershipPolicy {
  /** Expected Forge instance ID (`forge.instance`). */
  instanceId: string;
  /** Expected owner daemon ID (or list including earlier daemon IDs). */
  ownerDaemonId?: string | readonly string[];
  /** Expected derived `account_scope` (`forge.account_scope`). */
  accountScope?: string;
  /** Optional provider name normalizer for snapshot-inherited comment safety. */
  normalizeName?: (name: string) => string;
  /** Fallback flat tags proving ownership when structured metadata is absent/unavailable (e.g. tag-scoped keys). */
  allowedTags?: readonly string[];
  /** Fallback name prefixes proving ownership (e.g. `fg-boat-`). */
  namePrefixes?: readonly string[];
  /** Prefixes explicitly excluded from owned machines (e.g. snapshot VM prefixes like `fgsnap-`). */
  excludeNamePrefixes?: readonly string[];
  /** Explicit allowlist of IDs/names created in this session (e.g. under a tag-scoped key). */
  knownOwnedIds?: ReadonlySet<string>;
  /**
   * Require `metadata["sw.managed"] === "true"` for structured label ownership
   * (default `true`). An explicit `"false"` is always rejected.
   */
  requireManagedLabel?: boolean;
}

function matchesDaemonPolicy(
  observed: string | undefined,
  policyDaemon: string | readonly string[] | undefined,
): boolean {
  if (!policyDaemon || !observed) return true;
  if (typeof policyDaemon === "string") {
    return observed === policyDaemon;
  }
  return policyDaemon.includes(observed);
}

/**
 * Unified ownership check combining:
 * 1. Explicit exclusions (e.g. snapshot VM prefixes),
 * 2. Session-known tag-scoped key creations,
 * 3. Canonical key-value label/metadata ownership (`forge.managed`, `forge.instance`,
 *    `forge.owner_daemon`, `forge.account_scope`),
 * 4. Snapshot-inherited comment/description collision safety (`commentMatchesVmName`),
 * 5. Flat tag-scoped key and configured name-prefix fallbacks.
 */
export function isOwnedMachine(
  candidate: MachineOwnershipCandidate,
  policy: MachineOwnershipPolicy,
): boolean {
  const names = candidate.id && candidate.id !== candidate.name
    ? [candidate.name, candidate.id]
    : [candidate.name];

  if (policy.excludeNamePrefixes && policy.excludeNamePrefixes.length > 0) {
    for (const prefix of policy.excludeNamePrefixes) {
      if (prefix && names.some((n) => n.startsWith(prefix))) {
        return false;
      }
    }
  }

  if (policy.knownOwnedIds && names.some((n) => policy.knownOwnedIds!.has(n))) {
    return true;
  }

  const meta = candidate.metadata;
  if (meta) {
    const managedRaw = readForgeMeta(meta, SW_META_MANAGED);
    if (managedRaw === "false") {
      return false;
    }

    const metaInstance = readForgeMeta(meta, SW_META_INSTANCE);
    if (metaInstance !== undefined && metaInstance !== policy.instanceId) {
      return false;
    }

    const metaDaemon = readForgeMeta(meta, SW_META_OWNER_DAEMON);
    if (!matchesDaemonPolicy(metaDaemon, policy.ownerDaemonId)) {
      return false;
    }

    const metaScope = readForgeMeta(meta, SW_META_ACCOUNT_SCOPE);
    if (policy.accountScope && metaScope !== undefined && metaScope !== policy.accountScope) {
      return false;
    }

    const requireManaged = policy.requireManagedLabel ?? true;
    const isManaged = managedRaw === "true";
    const prefixMatches = Boolean(
      policy.namePrefixes?.some((p) => p && names.some((n) => n.startsWith(p))),
    );
    const daemonExplicitMatch = Boolean(policy.ownerDaemonId && metaDaemon && matchesDaemonPolicy(metaDaemon, policy.ownerDaemonId));

    if (requireManaged) {
      if (isManaged) {
        if (metaInstance === policy.instanceId) return true;
        if (metaInstance === undefined && (daemonExplicitMatch || prefixMatches)) return true;
      }
    } else if (metaInstance === policy.instanceId) {
      return true;
    }
  }

  if (candidate.commentMetadata) {
    const cm = candidate.commentMetadata;
    const commentValid = names.some((actualName) =>
      commentMatchesVmName({
        recordedName: cm.recordedName,
        actualName,
        normalize: policy.normalizeName,
      }),
    );
    if (commentValid) {
      if (cm.managed === false) return false;
      if (!matchesDaemonPolicy(cm.ownerDaemon, policy.ownerDaemonId)) return false;
      if (cm.instance !== undefined) {
        return cm.instance === policy.instanceId;
      }
    }
    // Stale comment inherited from a snapshot VM: ignore comment metadata and fall through.
  }

  if (candidate.tags && candidate.tags.length > 0 && policy.allowedTags && policy.allowedTags.length > 0) {
    for (const tag of policy.allowedTags) {
      if (tag && candidate.tags.includes(tag)) {
        return true;
      }
    }
  }

  if (policy.namePrefixes && policy.namePrefixes.length > 0) {
    for (const prefix of policy.namePrefixes) {
      if (prefix && names.some((n) => n.startsWith(prefix))) {
        return true;
      }
    }
  }

  return false;
}

export interface DefaultLookupOptions {
  /** Configured instance ID passed in `ReadContext`. Defaults to `"default"`. */
  instanceId?: string;
  /** Host clock passed in `ReadContext` (defaults to system wall clock). */
  clock?: Clock;
  /** Optional fallback attempt matcher when a provider stores `forge.attempt` outside `resource.metadata`. */
  matchAttempt?: (resource: Resource, attemptKey: string) => boolean;
  /** Retry delay returned when a target resource is still in a `"moving"` state (default `1000` ms). */
  pendingRetryMs?: number;
}

const DEFAULT_CLOCK: Clock = {
  now: () => new Date(),
  isManual: () => false,
};

function isInventoryComplete(page: InventoryPage): boolean {
  return (
    page.coverage.length > 0 &&
    page.coverage.every((c) => c.status === "checked" && c.complete)
  );
}

function resourceHasAttempt(
  resource: Resource,
  attemptKey: string,
  matchAttempt?: (resource: Resource, attemptKey: string) => boolean,
): boolean {
  if (readForgeMeta(resource.metadata, SW_META_ATTEMPT) === attemptKey) {
    return true;
  }
  return matchAttempt ? matchAttempt(resource, attemptKey) : false;
}

async function queryWithFallback(
  instance: Pick<ComputeInstance, "list">,
  readCtx: ReadContext,
  name?: string,
): Promise<InventoryPage> {
  if (name) {
    const filtered = await instance.list(readCtx, { names: [name] });
    if (filtered.resources.length > 0) {
      return filtered;
    }
  }
  return await instance.list(readCtx, { names: [] });
}

/**
 * Default crash-safe idempotent `lookup()` implementation backed by `instance.list()`
 * and `resource.metadata["sw.attempt"]`.
 *
 * Used automatically by `Protocol2Server` when a `ComputeInstance` does not implement
 * a custom `lookup()` method.
 */
export async function defaultLookupByAttempt(
  instance: Pick<ComputeInstance, "list">,
  at: LookupContext,
  attempted: Attempted,
  options?: DefaultLookupOptions,
): Promise<Found> {
  const readCtx: ReadContext = {
    instance: options?.instanceId ?? "default",
    clock: options?.clock ?? DEFAULT_CLOCK,
    signal: at.signal,
  };
  const retryMs = options?.pendingRetryMs ?? 1000;

  switch (attempted.verb) {
    case "allocate": {
      const page = await queryWithFallback(instance, readCtx, attempted.request.name);
      const matched = page.resources.find((r) =>
        resourceHasAttempt(r, at.key, options?.matchAttempt),
      );
      if (matched) {
        return FoundResult.completedAllocated({
          action: "create",
          resource: matched,
          repeated: true,
          native: {
            lookup: "inventory",
            attempt: at.key,
          },
        });
      }
      if (!isInventoryComplete(page)) {
        return FoundResult.unknown(
          `inventory read was incomplete while looking up allocate attempt ${at.key}`,
        );
      }
      return FoundResult.absent(
        `complete inventory lists no resource carrying ${SW_META_ATTEMPT}=${at.key}`,
      );
    }

    case "delete": {
      const { id, generation } = attempted.request;
      const page = await queryWithFallback(instance, readCtx, id);
      const found = page.resources.find(
        (r) => r.id === id || r.name === id || r.external_id === id,
      );
      if (!found || found.generation > generation) {
        if (!found && !isInventoryComplete(page)) {
          return FoundResult.unknown(
            `inventory read was incomplete while confirming deletion of ${id}`,
          );
        }
        return FoundResult.completedAllocated({
          action: "delete",
          resource: {
            id,
            name: id,
            generation,
            state: State.stopped(),
            platform: { os: "linux", arch: "amd64" },
            actions: [],
          },
          repeated: true,
          native: {
            lookup: "inventory",
            basis: "converging_state",
            absent: true,
            attempt: at.key,
          },
        });
      }
      if (found.state.kind === "moving") {
        return FoundResult.pending(retryMs);
      }
      return FoundResult.absentFromState(
        `resource ${id} (generation ${found.generation}) is still listed (${found.state.kind})`,
      );
    }

    case "start":
    case "stop": {
      const target = attempted.request.resource;
      const desired = attempted.verb === "start" ? "running" : "stopped";
      const page = await queryWithFallback(instance, readCtx, target);
      const found = page.resources.find(
        (r) => r.id === target || r.name === target || r.external_id === target,
      );
      if (!found) {
        if (!isInventoryComplete(page)) {
          return FoundResult.unknown(
            `inventory read was incomplete while checking ${attempted.verb} for ${target}`,
          );
        }
        return FoundResult.unknown(`resource ${target} is unlisted in inventory`);
      }
      if (found.state.kind === desired) {
        return FoundResult.completedMoved({
          action: attempted.verb,
          resource: found,
          changed: true,
          repeated: true,
          native: {
            lookup: "inventory",
            attempt: at.key,
          },
        });
      }
      if (found.state.kind === "moving") {
        return FoundResult.pending(retryMs);
      }
      return FoundResult.absentFromState(
        `resource ${target} is ${found.state.kind}, not ${desired}`,
      );
    }

    case "restore": {
      if ("new" in attempted.request.into) {
        const page = await queryWithFallback(instance, readCtx, attempted.request.into.new.name);
        const matched = page.resources.find((r) =>
          resourceHasAttempt(r, at.key, options?.matchAttempt),
        );
        if (matched) {
          return FoundResult.completedCaptured({
            action: "restore",
            capture: attempted.request.capture,
            resource: matched,
            repeated: true,
            native: {
              lookup: "inventory",
              attempt: at.key,
            },
          });
        }
        if (!isInventoryComplete(page)) {
          return FoundResult.unknown(
            `inventory read was incomplete while looking up restore attempt ${at.key}`,
          );
        }
        return FoundResult.absent(
          `complete inventory lists no restored resource carrying ${SW_META_ATTEMPT}=${at.key}`,
        );
      }
      return FoundResult.unknown(
        `default inventory lookup cannot determine outcome of in-place restore`,
      );
    }

    case "run":
    case "capture":
    case "retire":
      return FoundResult.unknown(
        `default inventory lookup cannot determine outcome of ${attempted.verb}`,
      );
  }
}
