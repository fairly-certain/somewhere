/**
 * Realistic local HTTPS stand-in for Google Compute Engine REST API v1 used by
 * unit tests and live `forge provider conform` runs under `bwrap` + `forge-broker`
 * with `credential: "gcp_bearer"`.
 */
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import https from "node:https";
import { join } from "node:path";
import { generateSelfSignedCert } from "../../../../sdk/ts/provider-sdk/src/test-tls.ts";

interface GceVm {
  id: string;
  name: string;
  status: "TERMINATED" | "RUNNING";
  zone: string;
  machineType: string;
  generation: number;
  labels: Record<string, string>;
  metadata?: { items?: Array<{ key: string; value?: string }> };
  disks: Array<{ boot: boolean; autoDelete: boolean; source: string; deviceName: string }>;
  networkInterfaces: Array<{ networkIP: string }>;
  creationTimestamp: string;
}

interface GceSnap {
  id: string;
  name: string;
  status: "READY";
  sourceDisk: string;
  labels: Record<string, string>;
  creationTimestamp: string;
}

interface GceOp {
  id: string;
  name: string;
  operationType: string;
  status: "DONE";
  clientOperationId: string;
  method: string;
  path: string;
  bodyHash: string;
  httpStatus: number;
  httpErrorStatusCode?: number;
  forgeSnapshot?: Record<string, unknown>;
}

export interface RunningMockGcp {
  baseUrl: string;
  token: string;
  caPath: string;
  close(): Promise<void>;
}

function parseFilter(raw: string | null): { key: string; value: string } | undefined {
  if (!raw) return undefined;
  const idx = raw.indexOf("=");
  if (idx < 0) return undefined;
  return { key: raw.slice(0, idx).trim(), value: raw.slice(idx + 1).trim() };
}

export async function startMockGcp(dir: string, port = 0): Promise<RunningMockGcp> {
  const { key, cert, caPath } = generateSelfSignedCert(dir);
  const token = "ya29.mock_" + randomBytes(16).toString("hex");
  writeFileSync(join(dir, "token"), token + "\n", { mode: 0o600 });

  let revision = 1;
  let nextId = 1000001;
  let nextOp = 1;
  const vms = new Map<string, GceVm>(); // keyed by name
  const snaps = new Map<string, GceSnap>(); // keyed by name
  const zoneOps = new Map<string, GceOp>(); // keyed by clientOperationId
  const globalOps = new Map<string, GceOp>(); // keyed by clientOperationId

  const cloneVm = (v: GceVm) => ({
    ...v,
    labels: { ...v.labels, "forge-generation": String(v.generation) },
    disks: v.disks.map((d) => ({ ...d })),
    networkInterfaces: v.networkInterfaces.map((n) => ({ ...n })),
  });

  const server = https.createServer({ key, cert }, (req, res) => {
    const send = (status: number, body: unknown, extraHeaders?: Record<string, string>) => {
      const encoded = JSON.stringify(body);
      res.writeHead(status, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(encoded)),
        ...extraHeaders,
      });
      res.end(encoded);
    };

    if (req.headers.authorization !== `Bearer ${token}`) {
      send(401, { error: { code: 401, message: "Request had invalid authentication credentials." } });
      return;
    }

    const url = new URL(req.url ?? "/", "https://127.0.0.1");
    const method = (req.method ?? "GET").toUpperCase();
    const path = url.pathname;

    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const parsedBody = rawBody.length > 0 ? (JSON.parse(rawBody) as Record<string, unknown>) : {};

      // GET /compute/v1/projects/:project/zones/:zone (readiness check)
      const zoneMatch = /^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)$/.exec(path);
      if (method === "GET" && zoneMatch) {
        send(200, { name: zoneMatch[2], status: "UP", revision });
        return;
      }

      // GET /compute/v1/projects/:project/zones/:zone/instances
      const listInstMatch = /^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/instances$/.exec(path);
      if (method === "GET" && listInstMatch) {
        const filter = parseFilter(url.searchParams.get("filter"));
        let items = [...vms.values()];
        if (filter && filter.key.startsWith("labels.")) {
          const labelKey = filter.key.slice("labels.".length);
          items = items.filter((v) => v.labels[labelKey] === filter.value);
        }
        items.sort((a, b) => a.name.localeCompare(b.name));
        send(200, { revision, items: items.map(cloneVm) });
        return;
      }

      // GET /compute/v1/projects/:project/zones/:zone/instances/:name
      const getInstMatch = /^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/instances\/([^/]+)$/.exec(path);
      if (method === "GET" && getInstMatch) {
        const vm = vms.get(decodeURIComponent(getInstMatch[3]!));
        if (!vm) {
          send(404, { error: { code: 404, message: "instance not found" } });
          return;
        }
        send(200, cloneVm(vm));
        return;
      }

      // GET /compute/v1/projects/:project/global/snapshots
      const listSnapMatch = /^\/compute\/v1\/projects\/([^/]+)\/global\/snapshots$/.exec(path);
      if (method === "GET" && listSnapMatch) {
        const filter = parseFilter(url.searchParams.get("filter"));
        let items = [...snaps.values()];
        if (filter && filter.key.startsWith("labels.")) {
          const labelKey = filter.key.slice("labels.".length);
          items = items.filter((s) => s.labels[labelKey] === filter.value);
        }
        send(200, { revision, items });
        return;
      }

      // GET zone/global operations
      const zoneOpsMatch = /^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/operations$/.exec(path);
      if (method === "GET" && zoneOpsMatch) {
        const filter = parseFilter(url.searchParams.get("filter"));
        let items = [...zoneOps.values()];
        if (filter?.key === "clientOperationId") {
          items = items.filter((o) => o.clientOperationId === filter.value);
        }
        send(200, { revision, items });
        return;
      }
      const globalOpsMatch = /^\/compute\/v1\/projects\/([^/]+)\/global\/operations$/.exec(path);
      if (method === "GET" && globalOpsMatch) {
        const filter = parseFilter(url.searchParams.get("filter"));
        let items = [...globalOps.values()];
        if (filter?.key === "clientOperationId") {
          items = items.filter((o) => o.clientOperationId === filter.value);
        }
        send(200, { revision, items });
        return;
      }

      // Mutating requests use `?requestId=<uuid>` for idempotency.
      const requestId = url.searchParams.get("requestId");
      if (!requestId) {
        send(400, { error: { code: 400, message: "requestId query parameter is required" } });
        return;
      }
      const isGlobal = path.includes("/global/");
      const opStore = isGlobal ? globalOps : zoneOps;
      const existing = opStore.get(requestId);
      if (existing) {
        if (existing.method !== method || existing.path !== path || existing.bodyHash !== rawBody) {
          send(422, { error: { code: 422, message: "requestId conflict", errors: [{ reason: "key_conflict" }] } });
          return;
        }
        if (existing.httpStatus >= 400) {
          send(existing.httpStatus, existing.forgeSnapshot ?? { error: { code: existing.httpStatus } }, {
            "Idempotent-Replayed": "true",
          });
          return;
        }
        send(existing.httpStatus, existing, { "Idempotent-Replayed": "true" });
        return;
      }

      const recordOp = (
        opType: string,
        httpStatus: number,
        forgeSnapshot?: Record<string, unknown>,
      ): GceOp => {
        const op: GceOp = {
          id: String(nextOp++),
          name: `operation-${nextOp}`,
          operationType: opType,
          status: "DONE",
          clientOperationId: requestId,
          method,
          path,
          bodyHash: rawBody,
          httpStatus,
          httpErrorStatusCode: httpStatus >= 400 ? httpStatus : undefined,
          forgeSnapshot,
        };
        opStore.set(requestId, op);
        return op;
      };

      // POST /instances (create or restore-into-new)
      if (method === "POST" && listInstMatch) {
        const project = listInstMatch[1]!;
        const zone = listInstMatch[2]!;
        const name = String(parsedBody.name ?? "");
        const disks = Array.isArray(parsedBody.disks) ? (parsedBody.disks as Array<Record<string, unknown>>) : [];
        const initParams = (disks[0]?.initializeParams ?? {}) as Record<string, unknown>;
        const isRestore = typeof initParams.sourceSnapshot === "string";
        const opType = isRestore ? "restore" : "insert";

        if (vms.has(name)) {
          const errBody = { error: { code: 409, message: `instance ${name} already exists` } };
          recordOp(opType, 409, errBody);
          send(409, errBody);
          return;
        }
        if (isRestore) {
          const snapName = String(initParams.sourceSnapshot).split("/").pop() ?? "";
          if (!snaps.has(snapName)) {
            const errBody = { error: { code: 404, message: `snapshot ${snapName} not found` } };
            recordOp(opType, 404, errBody);
            send(404, errBody);
            return;
          }
        }
        revision++;
        const vm: GceVm = {
          id: String(nextId++),
          name,
          status: "TERMINATED",
          zone: `projects/${project}/zones/${zone}`,
          machineType: String(parsedBody.machineType ?? `zones/${zone}/machineTypes/e2-standard-4`),
          generation: revision,
          labels: { ...((parsedBody.labels as Record<string, string>) ?? {}) },
          metadata: parsedBody.metadata as { items?: Array<{ key: string; value?: string }> } | undefined,
          disks: [
            {
              boot: true,
              autoDelete: true,
              deviceName: name,
              source: `projects/${project}/zones/${zone}/disks/${name}`,
            },
          ],
          networkInterfaces: [{ networkIP: `10.128.0.${(nextId % 200) + 10}` }],
          creationTimestamp: new Date().toISOString(),
        };
        vms.set(name, vm);
        const op = recordOp(opType, 200, { instance: cloneVm(vm) });
        send(200, op);
        return;
      }

      // DELETE /instances/:name
      if (method === "DELETE" && getInstMatch) {
        const name = decodeURIComponent(getInstMatch[3]!);
        const vm = vms.get(name);
        if (!vm) {
          const errBody = { error: { code: 404, message: `instance ${name} not found` } };
          recordOp("delete", 404, errBody);
          send(404, errBody);
          return;
        }
        if (vm.status === "RUNNING") {
          const errBody = { error: { code: 409, message: `${name} is running`, errors: [{ reason: "instance_running" }] } };
          recordOp("delete", 409, errBody);
          send(409, errBody);
          return;
        }
        const genParam = url.searchParams.get("generation");
        if (genParam !== null && Number(genParam) !== vm.generation) {
          const errBody = { error: { code: 409, message: "generation mismatch", errors: [{ reason: "generation_changed" }] } };
          recordOp("delete", 409, errBody);
          send(409, errBody);
          return;
        }
        const snapshot = cloneVm(vm);
        vms.delete(name);
        revision++;
        const op = recordOp("delete", 200, { instance: snapshot });
        send(200, op);
        return;
      }

      // POST /instances/:name/(start|stop)
      const transMatch = /^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/instances\/([^/]+)\/(start|stop)$/.exec(path);
      if (method === "POST" && transMatch) {
        const name = decodeURIComponent(transMatch[3]!);
        const act = transMatch[4]!;
        const vm = vms.get(name);
        if (!vm) {
          const errBody = { error: { code: 404, message: `instance ${name} not found` } };
          recordOp(act, 404, errBody);
          send(404, errBody);
          return;
        }
        const want = act === "start" ? "RUNNING" : "TERMINATED";
        const changed = vm.status !== want;
        if (changed) {
          vm.status = want;
          revision++;
          vm.generation = revision;
        }
        const op = recordOp(act, 200, { instance: cloneVm(vm), changed });
        send(200, op);
        return;
      }

      // POST /disks/:disk/createSnapshot
      const snapCreateMatch = /^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/disks\/([^/]+)\/createSnapshot$/.exec(path);
      if (method === "POST" && snapCreateMatch) {
        const disk = decodeURIComponent(snapCreateMatch[3]!);
        const vm = vms.get(disk);
        if (!vm) {
          const errBody = { error: { code: 404, message: `disk ${disk} not found` } };
          recordOp("createSnapshot", 404, errBody);
          send(404, errBody);
          return;
        }
        if (vm.status === "RUNNING") {
          const errBody = { error: { code: 409, message: `${disk} is running`, errors: [{ reason: "instance_running" }] } };
          recordOp("createSnapshot", 409, errBody);
          send(409, errBody);
          return;
        }
        revision++;
        const snapName = String(parsedBody.name ?? `snap-${revision}`);
        const snap: GceSnap = {
          id: String(nextId++),
          name: snapName,
          status: "READY",
          sourceDisk: disk,
          labels: { ...((parsedBody.labels as Record<string, string>) ?? {}) },
          creationTimestamp: new Date().toISOString(),
        };
        snaps.set(snapName, snap);
        const op = recordOp("createSnapshot", 200, { snapshot: snap });
        send(200, op);
        return;
      }

      // POST /instances/:name/updateDisk (restore in place)
      const updateDiskMatch = /^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/instances\/([^/]+)\/updateDisk$/.exec(path);
      if (method === "POST" && updateDiskMatch) {
        const name = decodeURIComponent(updateDiskMatch[3]!);
        const vm = vms.get(name);
        if (!vm) {
          const errBody = { error: { code: 404, message: `instance ${name} not found` } };
          recordOp("restore", 404, errBody);
          send(404, errBody);
          return;
        }
        if (vm.status === "RUNNING") {
          const errBody = { error: { code: 409, message: `${name} is running`, errors: [{ reason: "instance_running" }] } };
          recordOp("restore", 409, errBody);
          send(409, errBody);
          return;
        }
        if (typeof parsedBody.generation === "number" && vm.generation !== parsedBody.generation) {
          const errBody = { error: { code: 409, message: "generation mismatch", errors: [{ reason: "generation_changed" }] } };
          recordOp("restore", 409, errBody);
          send(409, errBody);
          return;
        }
        const snapName = String(parsedBody.sourceSnapshot ?? "").split("/").pop() ?? "";
        if (!snaps.has(snapName)) {
          const errBody = { error: { code: 404, message: `snapshot ${snapName} not found` } };
          recordOp("restore", 404, errBody);
          send(404, errBody);
          return;
        }
        revision++;
        vm.generation = revision;
        const op = recordOp("restore", 200, { instance: cloneVm(vm) });
        send(200, op);
        return;
      }

      // DELETE /global/snapshots/:name
      const delSnapMatch = /^\/compute\/v1\/projects\/([^/]+)\/global\/snapshots\/([^/]+)$/.exec(path);
      if (method === "DELETE" && delSnapMatch) {
        const snapName = decodeURIComponent(delSnapMatch[2]!);
        const snap = snaps.get(snapName);
        if (!snap) {
          const errBody = { error: { code: 404, message: `snapshot ${snapName} not found` } };
          recordOp("delete", 404, errBody);
          send(404, errBody);
          return;
        }
        snaps.delete(snapName);
        revision++;
        const op = recordOp("delete", 200, { snapshot: snap });
        send(200, op);
        return;
      }

      send(404, { error: { code: 404, message: `no route for ${method} ${path}` } });
    });
  });

  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    baseUrl: `https://127.0.0.1:${actualPort}`,
    token,
    caPath,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

if (import.meta.main) {
  const dir = process.argv[2] ?? "/tmp/forge-mock-gcp";
  const port = Number(process.argv[3] ?? "47103");
  const running = await startMockGcp(dir, port);
  writeFileSync(join(dir, "address"), running.baseUrl + "\n");
  process.stderr.write(`mock-gcp listening on ${running.baseUrl}\n`);
  process.on("SIGTERM", () => {
    void running.close().then(() => process.exit(0));
  });
}
