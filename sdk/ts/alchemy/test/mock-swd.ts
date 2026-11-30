/**
 * Realistic local Unix-socket `swd` HTTP stand-in speaking contract v8
 * (`X-Sw-API: 1`, `/v1/daemon`, `/v1/views/registry`, `/v1/views/machines`,
 * `/v1/intents`, `/v1/operations/:id`) for testing `@somewhere/alchemy` and blueprints.
 */
import http from "node:http";
import { join } from "node:path";
import { canonicalDigest, type JsonValue } from "../../provider-sdk/src/index.ts";
import { CONTRACT_VERSION, SW_API_HEADER } from "@somewhere/client";

export interface RecordedIntent {
  key: string;
  capability: string;
  arguments: Record<string, unknown>;
  payload_digest: string;
}

export interface MockForgedServer {
  socketPath: string;
  authority: string;
  machines: Map<string, { machine: string; name: string; provider: string; state: string }>;
  grants: Set<string>;
  vpns: Set<string>;
  files: Map<string, string>;
  runningServices: Set<string>;
  intents: RecordedIntent[];
  execHandler: (
    machine: string,
    argv: string[],
    stdin?: string,
  ) => { status: number; stdout: string; stderr: string };
  close(): Promise<void>;
}

const CAPABILITIES = [
  "machine.create.v1",
  "machine.start.v1",
  "machine.stop.v1",
  "machine.delete.v1",
  "machine.exec.v1",
  "vpn.on.v1",
  "network.verify.v1",
  "access.grant.v1",
  "access.revoke.v1",
];

export async function startMockForged(dir: string): Promise<MockForgedServer> {
  const socketPath = join(dir, "swd.sock");
  const authority = "daemon-test-1";
  const machines = new Map<string, { machine: string; name: string; provider: string; state: string }>();
  const grants = new Set<string>();
  const vpns = new Set<string>();
  const files = new Map<string, string>();
  const runningServices = new Set<string>();
  const runningPorts = new Map<string, string>();
  const intents: RecordedIntent[] = [];
  const operations = new Map<string, Record<string, unknown>>();
  let opSeq = 1;

  const mock: MockForgedServer = {
    socketPath,
    authority,
    machines,
    grants,
    vpns,
    files,
    runningServices,
    intents,
    execHandler(machine, argv, stdin) {
      const joined = argv.join(" ");
      // File write helper script
      if (argv[0] === "sh" && argv[1] === "-c" && joined.includes("base64 -d")) {
        const target = argv[4] ?? "";
        const decoded = Buffer.from(stdin ?? "", "base64").toString("utf8");
        files.set(`${machine}:${target}`, decoded);
        return { status: 0, stdout: "", stderr: "" };
      }
      // File remove
      if (argv[0] === "rm" && argv[1] === "-f") {
        files.delete(`${machine}:${argv[2]}`);
        return { status: 0, stdout: "", stderr: "" };
      }
      // Service start script
      if (argv[0] === "sh" && argv[1] === "-c" && joined.includes("nohup ")) {
        const pidMatch = joined.match(/\/tmp\/forge-svc-([^\s']+)\.pid/);
        const portMatch = joined.match(/(?:--port['"]?\s+['"]?|:)(\d{2,5})/);
        if (pidMatch) {
          const svcKey = `${machine}:${pidMatch[1]}`;
          runningServices.add(svcKey);
          if (portMatch) runningPorts.set(`${machine}:${portMatch[1]}`, svcKey);
        }
        return { status: 0, stdout: "", stderr: "" };
      }
      // Service stop script
      if (argv[0] === "sh" && argv[1] === "-c" && joined.includes("kill ")) {
        const pidMatch = joined.match(/\/tmp\/forge-svc-([^\s']+)\.pid/);
        if (pidMatch) {
          const svcKey = `${machine}:${pidMatch[1]}`;
          runningServices.delete(svcKey);
          for (const [pKey, owner] of runningPorts.entries()) {
            if (owner === svcKey) runningPorts.delete(pKey);
          }
        }
        return { status: 0, stdout: "", stderr: "" };
      }
      // Health checks
      if (joined.includes("curl -fsS --max-time") || argv[0] === "nc") {
        const portMatch = joined.match(/:(\d{2,5})/) ?? (argv[0] === "nc" ? [argv[5] ?? "", argv[5] ?? ""] : null);
        const portKey = portMatch?.[1] ? `${machine}:${portMatch[1]}` : "";
        const running =
          portKey && runningPorts.size > 0
            ? runningPorts.has(portKey)
            : [...runningServices].some((k) => k.startsWith(`${machine}:`));
        return { status: running ? 0 : 1, stdout: running ? "ok\n" : "", stderr: "" };
      }
      // Idempotent checks default to 1 (needs run) unless customized by test
      if (
        (joined.includes("command -v") && !joined.includes("if ")) ||
        argv[0] === "test" ||
        (joined.includes("pg_isready") && !joined.includes("systemctl"))
      ) {
        return { status: 1, stdout: "", stderr: "" };
      }
      return { status: 0, stdout: "ok\n", stderr: "" };
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };

  const server = http.createServer((req, res) => {
    if (req.headers[SW_API_HEADER.toLowerCase()] !== "1") {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: { code: "forbidden", message: "missing X-Sw-API header" } }));
      return;
    }
    const url = new URL(req.url ?? "/", "http://swd");
    const method = req.method ?? "GET";
    const path = url.pathname;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const reply = (status: number, payload: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(payload));
      };

      if (method === "GET" && path === "/v1/daemon") {
        return reply(200, { arguments: { daemon: authority } });
      }

      if (method === "GET" && path === "/v1/views/registry") {
        return reply(200, {
          cursor: "c1",
          rows: CAPABILITIES.map((cap) => ({
            capability: cap,
            schema_in: canonicalDigest({ type: "object", title: cap }),
          })),
        });
      }

      if (method === "GET" && path === "/v1/views/machines") {
        return reply(200, {
          cursor: "c1",
          rows: [...machines.values()].map((m) => ({
            key: `res_${m.machine.replace("/", "_")}`,
            current: {
              machine: m.machine,
              observed: m.state,
              provider_instance: m.provider,
              fleet: { name: m.name, provider: m.provider, state: m.state },
            },
          })),
        });
      }

      if (method === "GET" && path === "/v1/views/providers") {
        return reply(200, {
          cursor: "c1",
          rows: ["firecracker", "apple", "boat", "gcp"].map((p) => ({
            current: { instance: p, kind: p, health: "ok" },
          })),
        });
      }

      const opMatch = path.match(/^\/v1\/operations\/([^/]+)$/);
      if (method === "GET" && opMatch) {
        const op = operations.get(decodeURIComponent(opMatch[1]!));
        if (!op) return reply(404, { error: { code: "not-found", message: "operation not found" } });
        return reply(200, op);
      }

      if (method === "POST" && path === "/v1/intents") {
        const body = JSON.parse(raw) as {
          contract_version: number;
          key: string;
          capability: string;
          authority: string;
          arguments: Record<string, JsonValue>;
          payload_digest: string;
        };
        if (body.contract_version !== CONTRACT_VERSION) {
          return reply(400, { error: { code: "bad-version", message: "wrong contract_version" } });
        }
        const expectedDigest = canonicalDigest(body.arguments);
        if (body.payload_digest !== expectedDigest) {
          return reply(400, { error: { code: "bad-digest", message: "payload_digest mismatch" } });
        }

        intents.push({
          key: body.key,
          capability: body.capability,
          arguments: body.arguments,
          payload_digest: body.payload_digest,
        });

        const id = `op_${opSeq++}`;
        let result: Record<string, unknown> = {};

        switch (body.capability) {
          case "machine.create.v1": {
            const name = String(body.arguments.machine);
            const provider = String(body.arguments.instance ?? "firecracker");
            const qualified = `${provider}/${name}`;
            machines.set(qualified, { machine: qualified, name, provider, state: "stopped" });
            result = { machine: qualified, state: "stopped" };
            break;
          }
          case "machine.start.v1": {
            const m = String(body.arguments.machine);
            const row = machines.get(m);
            if (row) row.state = "running";
            result = { machine: m, state: "running" };
            break;
          }
          case "machine.stop.v1": {
            const m = String(body.arguments.machine);
            const row = machines.get(m);
            if (row) row.state = "stopped";
            result = { machine: m, state: "stopped" };
            break;
          }
          case "machine.delete.v1": {
            const m = String(body.arguments.machine);
            machines.delete(m);
            result = { machine: m, deleted: true };
            break;
          }
          case "vpn.on.v1": {
            vpns.add(String(body.arguments.vpn ?? "default"));
            result = { vpn: body.arguments.vpn ?? "default", active: true };
            break;
          }
          case "network.verify.v1": {
            result = { verified: body.arguments.services ?? [] };
            break;
          }
          case "access.grant.v1": {
            grants.add(`${String(body.arguments.machine)}:${String(body.arguments.destination)}`);
            result = { granted: true };
            break;
          }
          case "access.revoke.v1": {
            grants.delete(`${String(body.arguments.machine)}:${String(body.arguments.destination)}`);
            result = { revoked: true };
            break;
          }
          case "machine.exec.v1": {
            const m = String(body.arguments.machine);
            const argv = (body.arguments.argv as string[]) ?? [];
            const stdin = typeof body.arguments.stdin === "string" ? body.arguments.stdin : undefined;
            const execRes = mock.execHandler(m, argv, stdin);
            result = execRes;
            break;
          }
          default:
            return reply(404, { error: { code: "unknown-capability", message: body.capability } });
        }

        const op = {
          id,
          state: "succeeded",
          capability: body.capability,
          key: body.key,
          result,
        };
        operations.set(id, op);
        return reply(202, op);
      }

      reply(404, { error: { code: "not-found", message: `unhandled ${method} ${path}` } });
    });
  });

  await new Promise<void>((resolve) => server.listen(socketPath, resolve));
  return mock;
}
