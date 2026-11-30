/**
 * Local HTTP stand-in for the Tailscale v2 API (`/api/v2/tailnet/-/keys`,
 * `/api/v2/tailnet/-/devices`, `/api/v2/device/:id`, `/api/v2/tailnet/-/dns/split-dns`)
 * used to verify `vpn-boat` end-to-end.
 */
import http from "node:http";
import type { AddressInfo } from "node:net";
import type { TailnetDevice } from "../src/provider.ts";

export interface MintedAuthKey {
  key: string;
  tags: string[];
  reusable: boolean;
  ephemeral: boolean;
  preauthorized: boolean;
  expirySeconds: number;
  description: string;
  used: boolean;
}

export interface MockTailscaleServer {
  baseUrl: string;
  token: string;
  devices: Map<string, TailnetDevice>;
  mintedKeys: Map<string, MintedAuthKey>;
  splitDns: Record<string, string[]>;
  enrolDevice(opts: { hostname: string; authKey: string }): TailnetDevice;
  seedDevice(device: TailnetDevice): void;
  close(): Promise<void>;
}

export async function startMockTailscaleServer(opts?: {
  token?: string;
}): Promise<MockTailscaleServer> {
  const token = opts?.token ?? "mock-tailscale-token";
  const devices = new Map<string, TailnetDevice>();
  const mintedKeys = new Map<string, MintedAuthKey>();
  const splitDns: Record<string, string[]> = {};
  let seq = 1;

  const enrolDevice = (enrol: { hostname: string; authKey: string }): TailnetDevice => {
    const key = mintedKeys.get(enrol.authKey);
    if (!key) {
      throw new Error(`unknown auth key ${enrol.authKey}`);
    }
    if (key.used && !key.reusable) {
      throw new Error(`single-use auth key ${enrol.authKey} already consumed`);
    }
    key.used = true;
    const nodeId = `node-${seq++}`;
    const dev: TailnetDevice = {
      nodeId,
      name: `${enrol.hostname}.tailnet.ts.net`,
      hostname: enrol.hostname,
      tags: [...key.tags],
      connectedToControl: true,
      lastSeen: new Date().toISOString(),
      addresses: [`100.64.0.${seq}`],
    };
    devices.set(nodeId, dev);
    return dev;
  };

  const server = http.createServer((req, res) => {
    if (req.headers.authorization !== `Bearer ${token}`) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ message: "unauthorized" }));
      return;
    }

    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const method = req.method ?? "GET";
    const path = url.pathname;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};

      const reply = (status: number, payload?: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(payload === undefined ? "" : JSON.stringify(payload));
      };

      // POST /api/v2/tailnet/:tailnet/keys
      if (method === "POST" && /^\/api\/v2\/tailnet\/[^/]+\/keys$/.test(path)) {
        const caps = body.capabilities as
          | {
              devices?: {
                create?: {
                  reusable?: boolean;
                  ephemeral?: boolean;
                  preauthorized?: boolean;
                  tags?: string[];
                };
              };
            }
          | undefined;
        const create = caps?.devices?.create ?? {};
        const keyStr = `tskey-auth-mock-${seq++}-secret`;
        mintedKeys.set(keyStr, {
          key: keyStr,
          tags: create.tags ?? [],
          reusable: Boolean(create.reusable),
          ephemeral: Boolean(create.ephemeral),
          preauthorized: Boolean(create.preauthorized),
          expirySeconds: Number(body.expirySeconds ?? 600),
          description: String(body.description ?? ""),
          used: false,
        });
        return reply(200, { id: `k-${seq}`, key: keyStr });
      }

      // GET /api/v2/tailnet/:tailnet/devices
      if (method === "GET" && /^\/api\/v2\/tailnet\/[^/]+\/devices$/.test(path)) {
        return reply(200, { devices: [...devices.values()] });
      }

      // DELETE /api/v2/device/:nodeId
      const delMatch = path.match(/^\/api\/v2\/device\/([^/]+)$/);
      if (method === "DELETE" && delMatch) {
        const nodeId = decodeURIComponent(delMatch[1]!);
        if (!devices.has(nodeId)) {
          return reply(404, { message: "device not found" });
        }
        devices.delete(nodeId);
        return reply(200, {});
      }

      // GET/PATCH /api/v2/tailnet/:tailnet/dns/split-dns
      if (/^\/api\/v2\/tailnet\/[^/]+\/dns\/split-dns$/.test(path)) {
        if (method === "GET") return reply(200, splitDns);
        if (method === "PATCH") {
          for (const [domain, servers] of Object.entries(body)) {
            splitDns[domain] = servers as string[];
          }
          return reply(200, splitDns);
        }
      }

      reply(404, { message: `unhandled route ${method} ${path}` });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as AddressInfo;

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token,
    devices,
    mintedKeys,
    splitDns,
    enrolDevice,
    seedDevice(device) {
      devices.set(device.nodeId, device);
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
