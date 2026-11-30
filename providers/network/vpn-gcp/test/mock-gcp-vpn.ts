/**
 * Local HTTPS stand-in for Google Compute Engine's VPC, Subnetwork, Firewall,
 * Persistent Disk, and Instance APIs used to verify `vpn-gcp` end-to-end.
 */
import http from "node:http";
import type { AddressInfo } from "node:net";

interface MockNetwork {
  id: string;
  name: string;
  selfLink: string;
  autoCreateSubnetworks: boolean;
  description?: string;
}

interface MockSubnetwork {
  id: string;
  name: string;
  selfLink: string;
  network: string;
  ipCidrRange: string;
  description?: string;
}

interface MockFirewall {
  id: string;
  name: string;
  selfLink: string;
  network: string;
  direction: string;
  priority: number;
  denied: Array<{ IPProtocol: string }>;
  sourceRanges: string[];
  targetTags: string[];
  description?: string;
}

interface MockDisk {
  id: string;
  name: string;
  selfLink: string;
  sizeGb: string;
  status: string;
  users: string[];
  labels: Record<string, string>;
}

interface MockInstance {
  id: string;
  name: string;
  selfLink: string;
  status: "RUNNING" | "TERMINATED";
  canIpForward: boolean;
  serviceAccounts: unknown[];
  shieldedInstanceConfig?: { enableSecureBoot?: boolean };
  tags?: { items?: string[] };
  labels: Record<string, string>;
  metadata: { items: Array<{ key: string; value: string }> };
  disks: Array<{
    source: string;
    deviceName: string;
    boot: boolean;
    autoDelete: boolean;
  }>;
  networkInterfaces: unknown[];
}

export interface MockGcpVpnServer {
  baseUrl: string;
  token: string;
  networks: Map<string, MockNetwork>;
  subnetworks: Map<string, MockSubnetwork>;
  firewalls: Map<string, MockFirewall>;
  disks: Map<string, MockDisk>;
  instances: Map<string, MockInstance>;
  requestLog: Array<{ method: string; path: string }>;
  seedInstance(inst: Partial<MockInstance> & { name: string }): void;
  close(): Promise<void>;
}

export async function startMockGcpVpnServer(opts?: {
  token?: string;
}): Promise<MockGcpVpnServer> {
  const token = opts?.token ?? "mock-gcp-bearer-token";
  const networks = new Map<string, MockNetwork>();
  const subnetworks = new Map<string, MockSubnetwork>();
  const firewalls = new Map<string, MockFirewall>();
  const disks = new Map<string, MockDisk>();
  const instances = new Map<string, MockInstance>();
  const requestIds = new Map<string, { status: number; body: unknown }>();
  const requestLog: Array<{ method: string; path: string }> = [];
  let seq = 1;

  const doneOp = (name: string) => ({
    name,
    status: "DONE",
  });

  const server = http.createServer((req, res) => {
    const auth = req.headers.authorization;
    if (auth !== `Bearer ${token}`) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: { code: 401, message: "unauthorized" } }));
      return;
    }

    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const method = req.method ?? "GET";
    const path = url.pathname;
    requestLog.push({ method, path });

    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
      const requestId = url.searchParams.get("requestId");

      const reply = (status: number, payload: unknown) => {
        if (requestId && method === "POST" && status < 400) {
          requestIds.set(`${method}:${path}:${requestId}`, { status, body: payload });
        }
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(payload));
      };

      if (requestId && method === "POST") {
        const cached = requestIds.get(`${method}:${path}:${requestId}`);
        if (cached) {
          reply(cached.status, cached.body);
          return;
        }
      }

      // Global Networks
      let m = path.match(/^\/compute\/v1\/projects\/([^/]+)\/global\/networks(?:\/([^/]+))?$/);
      if (m) {
        const [, project, name] = m;
        if (method === "GET" && name) {
          const item = networks.get(name);
          if (!item) return reply(404, { error: { code: 404, message: "network not found" } });
          return reply(200, item);
        }
        if (method === "POST" && !name) {
          const n = String(body.name);
          if (networks.has(n)) return reply(409, { error: { code: 409, message: "already exists" } });
          networks.set(n, {
            id: String(seq++),
            name: n,
            selfLink: `projects/${project}/global/networks/${n}`,
            autoCreateSubnetworks: Boolean(body.autoCreateSubnetworks),
            description: typeof body.description === "string" ? body.description : undefined,
          });
          return reply(200, doneOp(`op-net-${seq++}`));
        }
      }

      // Regional Subnetworks
      m = path.match(/^\/compute\/v1\/projects\/([^/]+)\/regions\/([^/]+)\/subnetworks(?:\/([^/]+))?$/);
      if (m) {
        const [, project, region, name] = m;
        if (method === "GET" && name) {
          const item = subnetworks.get(name);
          if (!item) return reply(404, { error: { code: 404, message: "subnet not found" } });
          return reply(200, item);
        }
        if (method === "POST" && !name) {
          const n = String(body.name);
          if (subnetworks.has(n)) return reply(409, { error: { code: 409, message: "already exists" } });
          subnetworks.set(n, {
            id: String(seq++),
            name: n,
            selfLink: `projects/${project}/regions/${region}/subnetworks/${n}`,
            network: String(body.network),
            ipCidrRange: String(body.ipCidrRange),
            description: typeof body.description === "string" ? body.description : undefined,
          });
          return reply(200, doneOp(`op-sub-${seq++}`));
        }
      }

      // Global Firewalls
      m = path.match(/^\/compute\/v1\/projects\/([^/]+)\/global\/firewalls(?:\/([^/]+))?$/);
      if (m) {
        const [, project, name] = m;
        if (method === "GET" && name) {
          const item = firewalls.get(name);
          if (!item) return reply(404, { error: { code: 404, message: "firewall not found" } });
          return reply(200, item);
        }
        if (method === "POST" && !name) {
          const n = String(body.name);
          if (firewalls.has(n)) return reply(409, { error: { code: 409, message: "already exists" } });
          firewalls.set(n, {
            id: String(seq++),
            name: n,
            selfLink: `projects/${project}/global/firewalls/${n}`,
            network: String(body.network),
            direction: String(body.direction),
            priority: Number(body.priority),
            denied: (body.denied as Array<{ IPProtocol: string }>) ?? [],
            sourceRanges: (body.sourceRanges as string[]) ?? [],
            targetTags: (body.targetTags as string[]) ?? [],
            description: typeof body.description === "string" ? body.description : undefined,
          });
          return reply(200, doneOp(`op-fw-${seq++}`));
        }
      }

      // Zonal Disks
      m = path.match(/^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/disks(?:\/([^/]+))?$/);
      if (m) {
        const [, project, zone, name] = m;
        if (method === "GET" && name) {
          const item = disks.get(name);
          if (!item) return reply(404, { error: { code: 404, message: "disk not found" } });
          return reply(200, item);
        }
        if (method === "POST" && !name) {
          const n = String(body.name);
          if (disks.has(n)) return reply(409, { error: { code: 409, message: "already exists" } });
          disks.set(n, {
            id: String(seq++),
            name: n,
            selfLink: `projects/${project}/zones/${zone}/disks/${n}`,
            sizeGb: String(body.sizeGb ?? "10"),
            status: "READY",
            users: [],
            labels: (body.labels as Record<string, string>) ?? {},
          });
          return reply(200, doneOp(`op-disk-${seq++}`));
        }
      }

      // Zonal Instance Actions
      m = path.match(
        /^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/instances\/([^/]+)\/(setDiskAutoDelete|start|stop)$/,
      );
      if (m && method === "POST") {
        const [, , , name, action] = m;
        const inst = instances.get(name!);
        if (!inst) return reply(404, { error: { code: 404, message: "instance not found" } });
        if (action === "setDiskAutoDelete") {
          const autoDelete = url.searchParams.get("autoDelete") === "true";
          const devName = url.searchParams.get("deviceName");
          for (const d of inst.disks) {
            if (!devName || d.deviceName === devName) {
              d.autoDelete = autoDelete;
            }
          }
        } else if (action === "start") {
          inst.status = "RUNNING";
        } else if (action === "stop") {
          inst.status = "TERMINATED";
        }
        return reply(200, doneOp(`op-${action}-${seq++}`));
      }

      // Zonal Instances
      m = path.match(/^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/instances(?:\/([^/]+))?$/);
      if (m) {
        const [, project, zone, name] = m;
        if (method === "GET" && !name) {
          return reply(200, { items: [...instances.values()] });
        }
        if (method === "GET" && name) {
          const item = instances.get(name);
          if (!item) return reply(404, { error: { code: 404, message: "instance not found" } });
          return reply(200, item);
        }
        if (method === "POST" && !name) {
          const n = String(body.name);
          if (instances.has(n)) return reply(409, { error: { code: 409, message: "already exists" } });
          const instDisks = (body.disks as MockInstance["disks"]) ?? [];
          const selfLink = `projects/${project}/zones/${zone}/instances/${n}`;
          for (const d of instDisks) {
            const diskObj = disks.get(d.deviceName);
            if (diskObj && !diskObj.users.includes(selfLink)) {
              diskObj.users.push(selfLink);
            }
          }
          instances.set(n, {
            id: String(seq++),
            name: n,
            selfLink,
            status: "RUNNING",
            canIpForward: Boolean(body.canIpForward),
            serviceAccounts: (body.serviceAccounts as unknown[]) ?? [],
            shieldedInstanceConfig: body.shieldedInstanceConfig as { enableSecureBoot?: boolean },
            tags: body.tags as { items?: string[] },
            labels: (body.labels as Record<string, string>) ?? {},
            metadata: (body.metadata as { items: Array<{ key: string; value: string }> }) ?? {
              items: [],
            },
            disks: instDisks,
            networkInterfaces: (body.networkInterfaces as unknown[]) ?? [],
          });
          return reply(200, doneOp(`op-vm-create-${seq++}`));
        }
        if (method === "DELETE" && name) {
          const inst = instances.get(name);
          if (!inst) return reply(404, { error: { code: 404, message: "instance not found" } });
          for (const d of inst.disks) {
            const diskObj = disks.get(d.deviceName);
            if (diskObj) {
              diskObj.users = diskObj.users.filter((u) => u !== inst.selfLink);
              if (d.autoDelete) {
                disks.delete(d.deviceName);
              }
            }
          }
          instances.delete(name);
          return reply(200, doneOp(`op-vm-delete-${seq++}`));
        }
      }

      reply(404, { error: { code: 404, message: `unhandled route ${method} ${path}` } });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as AddressInfo;

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token,
    networks,
    subnetworks,
    firewalls,
    disks,
    instances,
    requestLog,
    seedInstance(inst) {
      const name = inst.name;
      instances.set(name, {
        id: inst.id ?? String(seq++),
        name,
        selfLink: inst.selfLink ?? `projects/test-proj/zones/europe-west1-b/instances/${name}`,
        status: inst.status ?? "RUNNING",
        canIpForward: inst.canIpForward ?? true,
        serviceAccounts: inst.serviceAccounts ?? [],
        labels: inst.labels ?? { "managed-by": "forge", "forge-component": "work-vpn" },
        metadata: inst.metadata ?? { items: [] },
        disks: inst.disks ?? [
          {
            source: `projects/test-proj/zones/europe-west1-b/disks/${name}-boot`,
            deviceName: `${name}-boot`,
            boot: true,
            autoDelete: false,
          },
        ],
        networkInterfaces: inst.networkInterfaces ?? [],
      });
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
