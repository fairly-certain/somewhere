/**
 * Realistic local HTTPS stand-in for Freestyle Cloud VMs (`api.freestyle.sh` `/v5`)
 * built on `createMockCloudServer` + `portableShellExec`.
 *
 * Strictly validates `/v5` OpenAPI wire schemas (`CreateVmRequest.firewall`,
 * `CreateFirewallRuleRequest` `additionalProperties: false`, metadata 63-char limits,
 * `ExecRequest` `additionalProperties: false`, `CreateSnapshotRequest` `additionalProperties: false`).
 */
import {
  createMockCloudServer,
  portableShellExec,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import type {
  FreestyleSnapshot,
  FreestyleTlsRule,
  FreestyleVm,
} from "../src/provider.ts";

export interface MockFreestyleOptions {
  disableOperationsLedger?: boolean;
  omitFromList?: boolean;
  initialState?: "starting" | "running" | "pausing" | "paused" | "stopped";
  execReadyFailures?: number;
  defaultCpu?: number;
  defaultMemoryMiB?: number;
  defaultStorageMiB?: number;
}

export interface RunningMockFreestyle {
  baseUrl: string;
  token: string;
  caPath: string;
  readonly requests: Array<{ method: string; path: string; status?: number }>;
  seedVm(seed: {
    id?: string;
    name: string;
    slug?: string;
    state?: "starting" | "running" | "pausing" | "paused" | "stopped";
    createdAt?: string;
    resources?: { cpu: number; memory: number; storage: number };
    idleTimeoutSeconds?: number | null;
    ttlSeconds?: number | null;
    metadata?: Record<string, string>;
  }): FreestyleVm;
  seedTlsRule(rule: FreestyleTlsRule): void;
  listTlsRules(vmId?: string): FreestyleTlsRule[];
  getVm(idOrSlug: string): FreestyleVm | undefined;
  listVms(): FreestyleVm[];
  listSnapshots(): FreestyleSnapshot[];
  setOmitFromList(omit: boolean): void;
  deleteVmExternally(id: string): void;
  injectStatus(status: number, body?: unknown, match?: { method?: string; pathPrefix?: string; count?: number }): void;
  close(): Promise<void>;
}

const SLUG_RE = /^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,62}$/;
const ALLOWED_FIREWALL_ENDPOINT_KEYS = new Set(["cidr", "port", "protocol", "public", "tunnelId", "vmId", "vpcId"]);
const ALLOWED_FIREWALL_RULE_KEYS = new Set(["action", "source", "destination", "description"]);
const ALLOWED_TLS_RULE_KEYS = new Set([
  "action",
  "description",
  "destination",
  "domain",
  "forwardAuth",
  "freestyleAuth",
  "match",
  "protocol",
  "source",
  "transform",
]);
const ALLOWED_TLS_ENDPOINT_KEYS = new Set(["host", "port", "public", "vmId", "vpcId"]);
const ALLOWED_EXEC_KEYS = new Set(["command", "env", "linuxUser", "stdin", "timeoutMs"]);
const ALLOWED_SNAPSHOT_CREATE_KEYS = new Set(["autoDeleteSeconds", "displayName", "slug", "ttlSeconds"]);
const ALLOWED_PROTOCOLS = new Set(["tcp", "udp", "icmp"]);

function validateTlsSpec(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "object" || Array.isArray(raw)) return "tls must be an object";
  const obj = raw as Record<string, unknown>;
  for (const k of Object.keys(obj)) {
    if (k !== "rules") return `tls has unknown field ${k}`;
  }
  if (obj.rules !== undefined && !Array.isArray(obj.rules)) return "tls.rules must be an array";
  for (const rule of (obj.rules as unknown[]) ?? []) {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) return "tls rule must be an object";
    const r = rule as Record<string, unknown>;
    for (const k of Object.keys(r)) {
      if (!ALLOWED_TLS_RULE_KEYS.has(k)) return `tls rule has unknown field ${k}`;
    }
    if (r.action !== "allow") return "tls rule action must be 'allow'";
    if (typeof r.domain !== "string" || !r.domain.trim()) return "tls rule domain is required";
    for (const sideName of ["source", "destination"] as const) {
      if (r[sideName] !== undefined && r[sideName] !== null) {
        if (typeof r[sideName] !== "object" || Array.isArray(r[sideName])) {
          return `tls ${sideName} must be an object`;
        }
        for (const k of Object.keys(r[sideName] as Record<string, unknown>)) {
          if (!ALLOWED_TLS_ENDPOINT_KEYS.has(k)) return `tls ${sideName} has unknown field ${k}`;
        }
      }
    }
  }
  return undefined;
}

function bindTlsEndpointToVm(raw: Record<string, unknown> | undefined, vmId: string): FreestyleTlsRule["source"] {
  const ep = raw ? { ...raw } : {};
  const hasIdentity =
    ep.vmId !== undefined ||
    ep.vpcId !== undefined ||
    ep.public === true ||
    typeof ep.host === "string";
  if (!hasIdentity) {
    ep.vmId = vmId;
  }
  return ep as FreestyleTlsRule["source"];
}

function validateMetadata(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "object" || Array.isArray(raw)) return "metadata must be an object";
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length > 64) return `metadata has ${entries.length} entries (max 64)`;
  for (const [k, v] of entries) {
    if (k.length === 0 || k.length > 63) return `metadata key ${JSON.stringify(k)} exceeds 63 chars`;
    if (typeof v !== "string" || v.length > 63) return `metadata value for ${JSON.stringify(k)} exceeds 63 chars`;
  }
  return undefined;
}

function validateFirewall(raw: unknown): string | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return "firewall is required";
  const obj = raw as Record<string, unknown>;
  for (const k of Object.keys(obj)) {
    if (k !== "rules") return `firewall has unknown field ${k}`;
  }
  if (!Array.isArray(obj.rules)) return "firewall.rules must be an array";
  for (const rule of obj.rules) {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) return "firewall rule must be an object";
    const r = rule as Record<string, unknown>;
    for (const k of Object.keys(r)) {
      if (!ALLOWED_FIREWALL_RULE_KEYS.has(k)) return `firewall rule has unknown field ${k}`;
    }
    if (r.action !== "allow") return "firewall rule action must be 'allow'";
    if (!r.source || typeof r.source !== "object" || Array.isArray(r.source)) {
      return "firewall rule source is required";
    }
    if (!r.destination || typeof r.destination !== "object" || Array.isArray(r.destination)) {
      return "firewall rule destination is required";
    }
    for (const sideName of ["source", "destination"] as const) {
      const ep = r[sideName] as Record<string, unknown>;
      for (const k of Object.keys(ep)) {
        if (!ALLOWED_FIREWALL_ENDPOINT_KEYS.has(k)) return `firewall ${sideName} has unknown field ${k}`;
      }
      if (ep.port !== undefined && ep.port !== null) {
        if (typeof ep.protocol !== "string" || !ALLOWED_PROTOCOLS.has(ep.protocol)) {
          return `firewall ${sideName}.port requires valid protocol`;
        }
      }
    }
  }
  return undefined;
}

export async function startMockFreestyle(
  certDir: string,
  port = 0,
  options?: MockFreestyleOptions,
): Promise<RunningMockFreestyle> {
  const vms = new Map<string, FreestyleVm>();
  const snapshots = new Map<string, FreestyleSnapshot>();
  const tlsRules: FreestyleTlsRule[] = [];
  let execReadyFailuresLeft = options?.execReadyFailures ?? 0;
  const baseEpochMs = Date.parse("2026-12-06T00:00:00.000Z");

  const resolveVm = (idOrSlug: string): FreestyleVm | undefined =>
    vms.get(idOrSlug) ?? [...vms.values()].find((v) => v.slug === idOrSlug);

  const resolveSnapshot = (idOrSlug: string): FreestyleSnapshot | undefined =>
    snapshots.get(idOrSlug) ?? [...snapshots.values()].find((s) => s.slug === idOrSlug);

  const srv = await createMockCloudServer({
    certDir,
    port,
    caCommonName: "Forge Mock Freestyle CA",
    auth: { kind: "bearer", tokenPrefix: "fs_mock_" },
    operationsPrefix: "/v1/operations/",
    disableOperationsLedger: options?.disableOperationsLedger,
    omitFromList: options?.omitFromList,
    async handler(ctx) {
      const { method, path, query, jsonBody } = ctx;

      if (method === "GET" && path === "/v5/vms") {
        const allList = ctx.omitFromList ? [] : [...vms.values()];
        const limitParam = query.get("limit");
        const offsetParam = query.get("offset");
        const limit = limitParam !== null ? Math.max(0, Number(limitParam)) : 100;
        const offset = offsetParam !== null ? Math.max(0, Number(offsetParam)) : 0;
        const slice = allList.slice(offset, offset + limit);
        return ctx.send(200, {
          vms: slice,
          totalCount: allList.length,
          runningCount: allList.filter((v) => v.state === "running").length,
          startingCount: allList.filter((v) => v.state === "starting").length,
          pausedCount: allList.filter((v) => v.state === "paused").length,
          pausingCount: allList.filter((v) => v.state === "pausing").length,
          stoppedCount: allList.filter((v) => v.state === "stopped").length,
        });
      }

      if (method === "POST" && path === "/v5/vms") {
        if (ctx.replayOp()) return;
        const fwErr = validateFirewall(jsonBody.firewall);
        if (fwErr) {
          return ctx.send(400, { code: "BAD_REQUEST", message: fwErr });
        }
        const tlsErr = validateTlsSpec(jsonBody.tls);
        if (tlsErr) {
          return ctx.send(400, { code: "BAD_REQUEST", message: tlsErr });
        }
        const metaErr = validateMetadata(jsonBody.metadata);
        if (metaErr) {
          return ctx.send(400, { code: "BAD_REQUEST", message: metaErr });
        }
        const slug = typeof jsonBody.slug === "string" && jsonBody.slug.length > 0 ? jsonBody.slug : undefined;
        if (slug !== undefined && !SLUG_RE.test(slug)) {
          return ctx.send(400, { code: "BAD_REQUEST", message: `invalid slug ${slug}` });
        }
        if (slug !== undefined) {
          const holder = [...vms.values()].find((v) => v.slug === slug);
          if (holder) {
            if (jsonBody.reassignSlug === true) {
              holder.slug = null;
            } else {
              return ctx.send(409, { code: "CONFLICT", message: `slug ${slug} already exists` });
            }
          }
        }
        const snapshotId = typeof jsonBody.snapshotId === "string" && jsonBody.snapshotId.length > 0 ? jsonBody.snapshotId : undefined;
        if (snapshotId && !resolveSnapshot(snapshotId)) {
          return ctx.send(400, { code: "BAD_REQUEST", message: `snapshot ${snapshotId} not found` });
        }

        const rawMeta = (jsonBody.metadata ?? {}) as Record<string, string>;
        const id = `vm-${ctx.nextSeq()}`;
        const rev = ctx.bumpRevision();
        const ts = new Date(baseEpochMs + rev * 1000).toISOString();
        const vm: FreestyleVm = {
          id,
          slug: slug ?? null,
          displayName: typeof jsonBody.displayName === "string" ? jsonBody.displayName : null,
          state: options?.initialState ?? "paused",
          resources: {
            cpu: options?.defaultCpu ?? 2,
            memory: options?.defaultMemoryMiB ?? 4096,
            storage: options?.defaultStorageMiB ?? 20 * 1024,
          },
          snapshotId: snapshotId ?? null,
          idleTimeoutSeconds: typeof jsonBody.idleTimeoutSeconds === "number" ? jsonBody.idleTimeoutSeconds : null,
          ttlSeconds: typeof jsonBody.ttlSeconds === "number" ? jsonBody.ttlSeconds : null,
          metadata: { ...rawMeta },
          createdAt: ts,
          updatedAt: ts,
        };
        vms.set(id, vm);
        const createdTlsRules: FreestyleTlsRule[] = [];
        if (jsonBody.tls && Array.isArray(jsonBody.tls.rules)) {
          for (const rawRule of jsonBody.tls.rules as Array<Record<string, unknown>>) {
            const rule: FreestyleTlsRule = {
              id: `tls-${ctx.nextSeq()}`,
              action: String(rawRule.action ?? "allow"),
              domain: String(rawRule.domain ?? ""),
              protocol: typeof rawRule.protocol === "string" ? rawRule.protocol : "tcp",
              ...(typeof rawRule.description === "string" ? { description: rawRule.description } : {}),
              source: bindTlsEndpointToVm(rawRule.source as Record<string, unknown> | undefined, id),
              destination: bindTlsEndpointToVm(rawRule.destination as Record<string, unknown> | undefined, id),
              forwardAuth: (rawRule.forwardAuth as FreestyleTlsRule["forwardAuth"]) ?? null,
              freestyleAuth: (rawRule.freestyleAuth as FreestyleTlsRule["freestyleAuth"]) ?? null,
              ...(rawRule.match ? { match: rawRule.match as Record<string, unknown> } : {}),
              ...(Array.isArray(rawRule.transform) ? { transform: rawRule.transform } : {}),
            };
            tlsRules.push(rule);
            createdTlsRules.push(rule);
          }
        }
        const responseVm = createdTlsRules.length > 0 ? { ...vm, tlsRules: createdTlsRules } : vm;
        ctx.recordOp({ method: "POST", path: "/v5/vms", status: 201, response: { ...responseVm } });
        return ctx.send(201, responseVm);
      }

      if (method === "GET" && path === "/v5/snapshots") {
        const allSnaps = [...snapshots.values()];
        const limitParam = query.get("limit");
        const offsetParam = query.get("offset");
        const limit = limitParam !== null ? Math.max(0, Number(limitParam)) : 100;
        const offset = offsetParam !== null ? Math.max(0, Number(offsetParam)) : 0;
        return ctx.send(200, {
          snapshots: allSnaps.slice(offset, offset + limit),
          totalCount: allSnaps.length,
        });
      }

      const snapMatch = path.match(/^\/v5\/snapshots\/([^/]+)$/);
      if (snapMatch) {
        const sid = decodeURIComponent(snapMatch[1]!);
        const snap = resolveSnapshot(sid);
        if (method === "GET") {
          return snap ? ctx.send(200, snap) : ctx.send(404, { code: "NOT_FOUND", message: `snapshot ${sid} not found` });
        }
        if (method === "DELETE") {
          if (ctx.replayOp()) return;
          if (!snap) return ctx.send(404, { code: "NOT_FOUND", message: `snapshot ${sid} not found` });
          snapshots.delete(snap.id);
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path: `/v5/snapshots/${sid}`, status: 204, response: { id: snap.id } });
          return ctx.sendRaw(204, new Uint8Array(0), "application/octet-stream");
        }
      }

      if (method === "GET" && path === "/v5/tls") {
        const vmIdFilter = query.get("vmId");
        let filtered = [...tlsRules];
        if (vmIdFilter) {
          const targetVm = resolveVm(vmIdFilter);
          if (!targetVm) {
            return ctx.send(404, { code: "NOT_FOUND", message: `vm ${vmIdFilter} not found` });
          }
          filtered = filtered.filter((r) => r.destination.vmId === targetVm.id || r.source.vmId === targetVm.id);
        }
        const limitParam = query.get("limit");
        const offsetParam = query.get("offset");
        const limit = limitParam !== null ? Math.max(0, Number(limitParam)) : 100;
        const offset = offsetParam !== null ? Math.max(0, Number(offsetParam)) : 0;
        return ctx.send(200, {
          rules: filtered.slice(offset, offset + limit),
          totalCount: filtered.length,
        });
      }

      const vmMatch = path.match(/^\/v5\/vms\/([^/]+)(?:\/(.*))?$/);
      if (vmMatch) {
        const idOrSlug = decodeURIComponent(vmMatch[1]!);
        const sub = vmMatch[2] ?? "";
        const vm = resolveVm(idOrSlug);

        if (method === "GET" && sub === "") {
          return vm ? ctx.send(200, vm) : ctx.send(404, { code: "NOT_FOUND", message: `vm ${idOrSlug} not found` });
        }
        if (method === "DELETE" && sub === "") {
          if (ctx.replayOp()) return;
          if (!vm) return ctx.send(404, { code: "NOT_FOUND", message: `vm ${idOrSlug} not found` });
          vms.delete(vm.id);
          for (let i = tlsRules.length - 1; i >= 0; i--) {
            const r = tlsRules[i]!;
            if (r.destination.vmId === vm.id || r.source.vmId === vm.id) {
              tlsRules.splice(i, 1);
            }
          }
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path: `/v5/vms/${vm.id}`, status: 204, response: { ...vm } });
          return ctx.sendRaw(204, new Uint8Array(0), "application/octet-stream");
        }
        if (method === "PATCH" && sub === "") {
          if (!vm) return ctx.send(404, { code: "NOT_FOUND", message: `vm ${idOrSlug} not found` });
          const metaErr = validateMetadata(jsonBody.metadata);
          if (metaErr) return ctx.send(400, { code: "BAD_REQUEST", message: metaErr });
          if (jsonBody.metadata && typeof jsonBody.metadata === "object") {
            const merged = { ...(vm.metadata ?? {}) };
            for (const [k, v] of Object.entries(jsonBody.metadata as Record<string, string>)) {
              if (v === "") delete merged[k];
              else merged[k] = v;
            }
            vm.metadata = merged;
          }
          if (typeof jsonBody.displayName === "string") vm.displayName = jsonBody.displayName || null;
          if (typeof jsonBody.slug === "string") {
            if (jsonBody.slug === "") {
              vm.slug = null;
            } else {
              if (!SLUG_RE.test(jsonBody.slug)) {
                return ctx.send(400, { code: "BAD_REQUEST", message: `invalid slug ${jsonBody.slug}` });
              }
              const holder = [...vms.values()].find((v) => v.slug === jsonBody.slug && v.id !== vm.id);
              if (holder) {
                if (jsonBody.reassignSlug === true) holder.slug = null;
                else return ctx.send(409, { code: "CONFLICT", message: `slug ${jsonBody.slug} already exists` });
              }
              vm.slug = jsonBody.slug;
            }
          }
          const rev = ctx.bumpRevision();
          vm.updatedAt = new Date(baseEpochMs + rev * 1000).toISOString();
          return ctx.send(200, vm);
        }
        if (method === "POST" && sub === "resize") {
          if (!vm) return ctx.send(404, { code: "NOT_FOUND", message: `vm ${idOrSlug} not found` });
          const nextCpu = typeof jsonBody.cpu === "number" ? jsonBody.cpu : vm.resources.cpu;
          const nextMem = typeof jsonBody.memory === "number" ? jsonBody.memory : vm.resources.memory;
          const nextStorage = typeof jsonBody.storage === "number" ? jsonBody.storage : vm.resources.storage;
          if (nextCpu < vm.resources.cpu || nextMem < vm.resources.memory || nextStorage < vm.resources.storage) {
            return ctx.send(400, { code: "BAD_REQUEST", message: "requested size is below the current size on some axis" });
          }
          if (nextStorage > vm.resources.storage && vm.state !== "running") {
            return ctx.send(409, { code: "CONFLICT", message: "the disk can only grow while the VM is running" });
          }
          vm.resources = { cpu: nextCpu, memory: nextMem, storage: nextStorage };
          const rev = ctx.bumpRevision();
          vm.updatedAt = new Date(baseEpochMs + rev * 1000).toISOString();
          return ctx.send(200, vm);
        }
        if (method === "POST" && (sub === "start" || sub === "pause")) {
          if (ctx.replayOp(undefined, (prev) => ({ body: (prev.response as { vm: FreestyleVm }).vm }))) return;
          if (!vm) return ctx.send(404, { code: "NOT_FOUND", message: `vm ${idOrSlug} not found` });
          const want = sub === "start" ? "running" : "paused";
          if (sub === "pause" && vm.state !== "running") {
            return ctx.send(409, { code: "CONFLICT", message: "the VM is not running" });
          }
          const changed = vm.state !== want;
          vm.state = want;
          const rev = ctx.bumpRevision();
          vm.updatedAt = new Date(baseEpochMs + rev * 1000).toISOString();
          ctx.recordOp({
            method: "POST",
            path: `/v5/vms/${vm.id}/${sub}`,
            status: 200,
            response: { vm: { ...vm }, changed },
          });
          return ctx.send(200, vm);
        }
        if (method === "POST" && sub === "exec-await") {
          if (!vm) return ctx.send(404, { code: "NOT_FOUND", message: `vm ${idOrSlug} not found` });
          for (const k of Object.keys(jsonBody)) {
            if (!ALLOWED_EXEC_KEYS.has(k)) {
              return ctx.send(400, { code: "BAD_REQUEST", message: `unknown ExecRequest field ${k}` });
            }
          }
          if (typeof jsonBody.command !== "string") {
            return ctx.send(400, { code: "BAD_REQUEST", message: "command is required" });
          }
          if (typeof jsonBody.timeoutMs === "number" && (jsonBody.timeoutMs < 1 || jsonBody.timeoutMs > 300_000)) {
            return ctx.send(400, { code: "BAD_REQUEST", message: "invalid timeoutMs" });
          }
          if (vm.state !== "running") {
            return ctx.send(409, { code: "CONFLICT", message: `VM ${vm.id} is not running (${vm.state})` });
          }
          const cmd = jsonBody.command;
          if ((cmd.trim() === "/bin/true" || cmd.trim() === "true") && execReadyFailuresLeft > 0) {
            execReadyFailuresLeft--;
            return ctx.send(409, { code: "CONFLICT", message: "vm exec agent is not ready yet" });
          }
          let stdinBytes: Uint8Array | undefined;
          if (typeof jsonBody.stdin === "string") {
            stdinBytes = Buffer.from(jsonBody.stdin, "base64");
            if (stdinBytes.byteLength > 1024 * 1024) {
              return ctx.send(400, { code: "BAD_REQUEST", message: "stdin exceeds 1 MiB" });
            }
          }
          const env =
            jsonBody.env && typeof jsonBody.env === "object" && !Array.isArray(jsonBody.env)
              ? (jsonBody.env as Record<string, string>)
              : undefined;
          const res = await portableShellExec(cmd, { stdin: stdinBytes, env });
          return ctx.send(200, {
            statusCode: res.exitCode,
            stdout: res.stdout,
            stderr: res.stderr,
          });
        }
        if (method === "POST" && sub === "snapshot") {
          if (ctx.replayOp()) return;
          if (!vm) return ctx.send(404, { code: "NOT_FOUND", message: `vm ${idOrSlug} not found` });
          for (const k of Object.keys(jsonBody)) {
            if (!ALLOWED_SNAPSHOT_CREATE_KEYS.has(k)) {
              return ctx.send(400, { code: "BAD_REQUEST", message: `unknown CreateSnapshotRequest field ${k}` });
            }
          }
          if (vm.state !== "running" && vm.state !== "paused" && vm.state !== "stopped") {
            return ctx.send(409, { code: "CONFLICT", message: "the VM is neither running nor paused" });
          }
          const slug = typeof jsonBody.slug === "string" && jsonBody.slug.length > 0 ? jsonBody.slug : null;
          if (slug && !SLUG_RE.test(slug)) {
            return ctx.send(400, { code: "BAD_REQUEST", message: `invalid snapshot slug ${slug}` });
          }
          const snapId = `snap_${ctx.nextSeq()}`;
          const rev = ctx.bumpRevision();
          const ts = new Date(baseEpochMs + rev * 1000).toISOString();
          const snap: FreestyleSnapshot = {
            id: snapId,
            slug,
            displayName: typeof jsonBody.displayName === "string" ? jsonBody.displayName : null,
            sourceVmId: vm.id,
            public: false,
            createdAt: ts,
            updatedAt: ts,
          };
          snapshots.set(snapId, snap);
          ctx.recordOp({
            method: "POST",
            path: `/v5/vms/${vm.id}/snapshot`,
            status: 200,
            response: { capture: snapId, snapshot: snap, vm: { ...vm } },
          });
          return ctx.send(200, {
            snapshotId: snapId,
            snapshot: snap,
            sourceVmId: vm.id,
          });
        }
      }
    },
  });

  return {
    baseUrl: srv.baseUrl,
    token: srv.token,
    caPath: srv.caPath!,
    requests: srv.requests,
    seedVm(seed) {
      const id = seed.id ?? `vm-seed-${srv.nextSeq()}`;
      const rev = srv.bumpRevision();
      const ts = seed.createdAt ?? new Date(baseEpochMs + rev * 1000).toISOString();
      const vm: FreestyleVm = {
        id,
        slug: seed.slug ?? null,
        displayName: seed.name,
        state: seed.state ?? "paused",
        resources: seed.resources ?? { cpu: 2, memory: 4096, storage: 20 * 1024 },
        idleTimeoutSeconds: seed.idleTimeoutSeconds ?? null,
        ttlSeconds: seed.ttlSeconds ?? null,
        metadata: { ...(seed.metadata ?? {}) },
        createdAt: ts,
        updatedAt: ts,
      };
      vms.set(id, vm);
      return vm;
    },
    seedTlsRule(rule) {
      tlsRules.push(rule);
    },
    listTlsRules: (vmId) =>
      vmId ? tlsRules.filter((r) => r.destination.vmId === vmId || r.source.vmId === vmId) : [...tlsRules],
    getVm: (idOrSlug) => resolveVm(idOrSlug),
    listVms: () => [...vms.values()],
    listSnapshots: () => [...snapshots.values()],
    setOmitFromList: (omit) => srv.setOmitFromList(omit),
    deleteVmExternally: (id) => {
      vms.delete(id);
    },
    injectStatus: (status, body, match) => srv.injectStatus(status, body, match),
    close: () => srv.close(),
  };
}
