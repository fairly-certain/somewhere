import { randomUUID } from "node:crypto";

export const APP = "somewhere-test";
export const IDS = ["00000000000001", "00000000000002", "00000000000003"];
export const VERSION = "01H00000000000000000000000";
export const TOKEN = "loopback-fixture-token";

export function mockFly() {
  const machines = new Map(IDS.map((id) => [id, {
    id, name: "same-fly-name", version: VERSION, state: "stopped",
    events: [{ timestamp: 1690000000000 }],
    config: {
      auto_destroy: false, restart: { policy: "no" }, rootfs: { persist: "restart" }, guest: { memory_mb: 512 },
    },
  }]));
  const leases = new Map<string, { nonce: string; version: string; expires_at: number }>();
  const requests: string[] = [];
  let versionAtAcquire: string | undefined;

  const json = (body: object, status = 200) => Response.json(body, { status });
  const refusal = (error: string, status: number) => json({ error }, status);

  return {
    machines,
    leases,
    requests,
    replaceDuringAcquire(version: string) { versionAtAcquire = version; },
    async fetch(request: Request) {
      const url = new URL(request.url);
      requests.push(`${request.method} ${url.pathname}`);
      if (request.headers.get("authorization") !== `Bearer ${TOKEN}`) return refusal("unauthorised", 401);
      const [, v1, apps, app, group, id, action, ...extra] = url.pathname.split("/");
      const machine = id && machines.get(id);
      if (v1 !== "v1" || apps !== "apps" || app !== APP || group !== "machines" || extra.length || !machine) {
        return refusal("no Machine", 404);
      }

      const lease = leases.get(id);
      const nonce = request.headers.get("fly-machine-lease-nonce");
      if (!action && request.method === "GET") {
        return json({
          ...machine,
          ...(url.searchParams.get("include_leases") === "true" && lease ?
            { lease: { expires_at: lease.expires_at } } : {}),
        });
      }
      if (action === "lease" && request.method === "POST") {
        if (lease) return refusal("leased", 409);
        const { ttl } = await request.json() as { ttl: number };
        if (versionAtAcquire) machine.version = versionAtAcquire;
        const data = {
          nonce: randomUUID(), version: machine.version,
          expires_at: Math.floor(Date.now() / 1000) + ttl,
        };
        leases.set(id, data);
        return json({ status: "success", data }, 201);
      }
      if (action === "lease" && request.method === "DELETE") {
        if (!lease || lease.nonce !== nonce) return refusal("wrong lease nonce", 403);
        leases.delete(id);
        return json({ status: "success", data: { ok: true } });
      }
      if (request.method === "POST" && (action === "start" || action === "stop")) {
        if (!lease || lease.nonce !== nonce || lease.version !== machine.version) {
          return refusal("lease mismatch", 409);
        }
        const previous = machine.state;
        machine.state = action === "start" ? "started" : "stopped";
        machine.events = [{ timestamp: machine.events[0]!.timestamp + 1 }];
        return action === "start" ? json({ migrated: false, previous_state: previous }) : json({ ok: true });
      }
      if (action === "wait" && request.method === "GET" &&
          url.searchParams.get("instance_id") === machine.version &&
          !url.searchParams.has("version") &&
          url.searchParams.get("state") === machine.state) return json({ ok: true });
      return refusal("unsupported fixture request", 400);
    },
  };
}
