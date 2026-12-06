/**
 * Realistic local HTTPS stand-in for Freestyle Cloud VMs (`api.freestyle.sh`)
 * built on `createMockCloudServer` + `portableShellExec`.
 */
import {
  createMockCloudServer,
  portableShellExec,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export interface MockFreestyleVm {
  id: string;
  name: string;
  state: "running" | "stopped" | "creating";
  vcpus: number;
  memory_mb: number;
  disk_gb: number;
  region?: string;
  preview_url: string;
  snapshot_id?: string;
  generation: number;
  metadata: Record<string, string>;
}

export interface MockFreestyleSnapshot {
  id: string;
  name: string;
  status: "ready" | "pending";
  source_vm_id: string;
}

export interface MockFreestyleOptions {
  disableOperationsLedger?: boolean;
  disableAccountEndpoint?: boolean;
  accountId?: string;
  omitFromList?: boolean;
  initialState?: "running" | "stopped";
  execReadyFailures?: number;
}

export interface RunningMockFreestyle {
  baseUrl: string;
  token: string;
  caPath: string;
  readonly requests: Array<{ method: string; path: string; status?: number }>;
  seedVm(seed: {
    id?: string;
    name: string;
    state?: "running" | "stopped";
    generation?: number;
    metadata?: Record<string, string>;
  }): MockFreestyleVm;
  getVm(id: string): MockFreestyleVm | undefined;
  listVms(): MockFreestyleVm[];
  setOmitFromList(omit: boolean): void;
  deleteVmExternally(id: string): void;
  close(): Promise<void>;
}

export async function startMockFreestyle(
  certDir: string,
  port = 0,
  options?: MockFreestyleOptions,
): Promise<RunningMockFreestyle> {
  const vms = new Map<string, MockFreestyleVm>();
  const snapshots = new Map<string, MockFreestyleSnapshot>();
  let execReadyFailuresLeft = options?.execReadyFailures ?? 0;

  const srv = await createMockCloudServer({
    certDir,
    port,
    caCommonName: "Forge Mock Freestyle CA",
    auth: { kind: "bearer", tokenPrefix: "fs_mock_" },
    operationsPrefix: "/v1/operations/",
    disableOperationsLedger: options?.disableOperationsLedger,
    omitFromList: options?.omitFromList,
    async handler(ctx) {
      const { method, path, jsonBody } = ctx;

      if (method === "GET" && path === "/account/v1") {
        if (options?.disableAccountEndpoint) {
          return ctx.send(404, { error: "not found" });
        }
        return ctx.send(200, { accountId: options?.accountId ?? "acct_freestyle_mock" });
      }

      if (method === "GET" && path === "/vms/v1") {
        return ctx.send(200, { vms: ctx.omitFromList ? [] : [...vms.values()] });
      }

      if (method === "POST" && path === "/vms/v1") {
        if (ctx.replayOp()) return;
        const rawMeta = (jsonBody.metadata ?? jsonBody.labels ?? {}) as Record<string, string>;
        const name = String(jsonBody.name ?? rawMeta["sw.name"] ?? `vm-${ctx.nextSeq()}`);
        const inst = rawMeta["sw.instance"];
        const dup = [...vms.values()].find(
          (v) => (v.metadata["sw.name"] ?? v.name) === name && v.metadata["sw.instance"] === inst,
        );
        if (dup) {
          return ctx.send(409, { message: `${name} already exists` });
        }
        const snapId = typeof jsonBody.snapshot_id === "string" ? jsonBody.snapshot_id : undefined;
        if (snapId && !snapshots.has(snapId) && ![...snapshots.values()].some((s) => s.name === snapId)) {
          return ctx.send(404, { message: `snapshot ${snapId} not found` });
        }
        const preserveId = typeof jsonBody.preserve_id === "string" && jsonBody.preserve_id ? jsonBody.preserve_id : undefined;
        const id = preserveId ?? `fsvm-${ctx.nextSeq()}`;
        const rev = ctx.bumpRevision();
        const metaGen = Number(rawMeta["sw.generation"] ?? 0);
        const gen = metaGen > 0 ? metaGen : rev;
        const desiredState = jsonBody.desired_state === "stopped" ? "stopped" : (options?.initialState ?? "stopped");
        const vm: MockFreestyleVm = {
          id,
          name,
          state: desiredState,
          vcpus: typeof jsonBody.vcpus === "number" ? jsonBody.vcpus : 2,
          memory_mb: typeof jsonBody.memory_mb === "number" ? jsonBody.memory_mb : 4096,
          disk_gb: typeof jsonBody.disk_gb === "number" ? jsonBody.disk_gb : 20,
          ...(typeof jsonBody.region === "string" ? { region: jsonBody.region } : {}),
          preview_url: `https://${id}.vm.freestyle.sh`,
          ...(snapId ? { snapshot_id: snapId } : {}),
          generation: gen,
          metadata: { ...rawMeta },
        };
        vms.set(id, vm);
        ctx.recordOp({ method: "POST", path: "/vms/v1", status: 200, response: { ...vm } });
        return ctx.send(201, vm);
      }

      if (method === "GET" && path === "/vms/v1/snapshots") {
        return ctx.send(200, { snapshots: [...snapshots.values()] });
      }

      const snapDeleteMatch = path.match(/^\/vms\/v1\/snapshots\/([^/]+)$/);
      if (snapDeleteMatch) {
        const sid = decodeURIComponent(snapDeleteMatch[1]!);
        const snap = snapshots.get(sid) ?? [...snapshots.values()].find((s) => s.name === sid);
        if (method === "DELETE") {
          if (ctx.replayOp()) return;
          if (!snap) return ctx.send(404, { message: `snapshot ${sid} not found` });
          snapshots.delete(snap.id);
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path: `/vms/v1/snapshots/${sid}`, status: 200, response: snap });
          return ctx.send(200, snap);
        }
      }

      const vmMatch = path.match(/^\/vms\/v1\/([^/]+)(?:\/(.*))?$/);
      if (vmMatch) {
        const id = decodeURIComponent(vmMatch[1]!);
        const sub = vmMatch[2] ?? "";
        const vm = vms.get(id);

        if (method === "GET" && sub === "") {
          return vm ? ctx.send(200, vm) : ctx.send(404, { message: "not found" });
        }
        if (method === "DELETE" && sub === "") {
          if (ctx.replayOp()) return;
          if (!vm) return ctx.send(404, { message: "not found" });
          vms.delete(id);
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path: `/vms/v1/${id}`, status: 200, response: { ...vm } });
          return ctx.send(200, vm);
        }
        if (method === "POST" && (sub === "start" || sub === "pause")) {
          if (ctx.replayOp(undefined, (prev) => ({ body: (prev.response as { vm: MockFreestyleVm }).vm }))) return;
          if (!vm) return ctx.send(404, { message: "not found" });
          const want = sub === "start" ? "running" : "stopped";
          const changed = vm.state !== want;
          vm.state = want;
          if (changed) vm.generation++;
          ctx.bumpRevision();
          ctx.recordOp({
            method: "POST",
            path: `/vms/v1/${id}/${sub}`,
            status: 200,
            response: { vm: { ...vm }, changed },
          });
          return ctx.send(200, vm);
        }
        if (method === "POST" && sub === "exec") {
          if (!vm) return ctx.send(404, { message: "vm not found" });
          if (vm.state !== "running") {
            return ctx.send(409, { message: `VM ${id} is not running (${vm.state})` });
          }
          const cmd = String(jsonBody.command ?? "");
          if ((cmd.trim() === "/bin/true" || cmd.trim() === "true") && execReadyFailuresLeft > 0) {
            execReadyFailuresLeft--;
            return ctx.send(503, { message: "vm exec agent is not ready yet" });
          }
          const res = await portableShellExec(cmd);
          return ctx.send(200, {
            exit_code: res.exitCode,
            stdout: res.stdout,
            stderr: res.stderr,
          });
        }
        if (method === "POST" && sub === "snapshots") {
          if (ctx.replayOp()) return;
          if (!vm) return ctx.send(404, { message: "vm not found" });
          const snapId = `fssnap_${ctx.nextSeq()}`;
          const snapName = String(jsonBody.name ?? snapId);
          const snap: MockFreestyleSnapshot = {
            id: snapId,
            name: snapName,
            status: "ready",
            source_vm_id: vm.id,
          };
          snapshots.set(snapId, snap);
          ctx.bumpRevision();
          ctx.recordOp({
            method: "POST",
            path: `/vms/v1/${id}/snapshots`,
            status: 200,
            response: { capture: snapId, snapshot: snap, vm: { ...vm } },
          });
          return ctx.send(201, { snapshot: snap });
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
      const id = seed.id ?? `fsvm-seed-${srv.nextSeq()}`;
      const gen = seed.generation ?? srv.bumpRevision();
      const vm: MockFreestyleVm = {
        id,
        name: seed.name,
        state: seed.state ?? "stopped",
        vcpus: 2,
        memory_mb: 4096,
        disk_gb: 20,
        preview_url: `https://${id}.vm.freestyle.sh`,
        generation: gen,
        metadata: { ...(seed.metadata ?? {}) },
      };
      vms.set(id, vm);
      return vm;
    },
    getVm: (id) => vms.get(id),
    listVms: () => [...vms.values()],
    setOmitFromList: (omit) => srv.setOmitFromList(omit),
    deleteVmExternally: (id) => {
      vms.delete(id);
    },
    close: () => srv.close(),
  };
}
