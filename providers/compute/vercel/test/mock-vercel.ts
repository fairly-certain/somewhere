/**
 * Realistic local HTTPS stand-in for Vercel Sandbox `/v2/sandboxes` API.
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import https from "node:https";
import { join } from "node:path";

export interface MockVercelSandbox {
  name: string;
  status: "running" | "stopped";
  currentSessionId: string;
  currentSnapshotId: string | null;
  vcpus: number;
  memory: number;
  runtime: string;
  timeout?: number;
  generation: number;
  routes: Array<{ url: string; subdomain: string; port: number }>;
  metadata?: Record<string, string>;
}

interface MockCmd {
  id: string;
  exitCode: number;
  stdout: string;
  stderr: string;
}

interface MockSnap {
  id: string;
  status: "created" | "deleted";
  sourceSessionId: string;
}

interface MockOp {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export interface MockVercelOptions {
  disableOperationsLedger?: boolean;
}

export interface RunningMockVercel {
  baseUrl: string;
  token: string;
  caPath: string;
  seedSandbox(seed: { name: string; status?: "running" | "stopped"; metadata?: Record<string, string> }): void;
  getSandbox(name: string): MockVercelSandbox | undefined;
  close(): Promise<void>;
}

function generateCert(dir: string): { key: string; cert: string; caPath: string } {
  mkdirSync(dir, { recursive: true });
  const caKey = join(dir, "ca-key.pem");
  const caPath = join(dir, "ca.pem");
  const leafKey = join(dir, "server-key.pem");
  const csr = join(dir, "server.csr");
  const leafCert = join(dir, "server.pem");
  const ext = join(dir, "leaf.ext");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", caKey, "-out", caPath, "-days", "1", "-subj", "/CN=Forge Mock Vercel CA",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
  ], { stdio: "ignore" });
  execFileSync("openssl", [
    "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", leafKey, "-out", csr, "-subj", "/CN=127.0.0.1",
  ], { stdio: "ignore" });
  writeFileSync(ext, "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n");
  execFileSync("openssl", [
    "x509", "-req", "-in", csr, "-CA", caPath, "-CAkey", caKey, "-CAcreateserial",
    "-out", leafCert, "-days", "1", "-extfile", ext,
  ], { stdio: "ignore" });
  return { key: readFileSync(leafKey, "utf8"), cert: readFileSync(leafCert, "utf8"), caPath };
}

export async function startMockVercel(certDir: string, port = 0, options?: MockVercelOptions): Promise<RunningMockVercel> {
  const { key, cert, caPath } = generateCert(certDir);
  const token = `vercel_mock_${randomBytes(12).toString("hex")}`;
  const sandboxes = new Map<string, MockVercelSandbox>();
  const cmds = new Map<string, MockCmd>();
  const snapshots = new Map<string, MockSnap>();
  const ops = new Map<string, MockOp>();
  let revision = 1;
  let seq = 1;

  const server = https.createServer({ key, cert }, async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const rawBody = Buffer.concat(chunks).toString("utf8");
    const jsonBody = rawBody ? JSON.parse(rawBody) : {};

    const send = (status: number, body: unknown, extra: Record<string, string> = {}) => {
      res.writeHead(status, { "Content-Type": "application/json", ...extra });
      res.end(JSON.stringify(body));
    };

    if (req.headers.authorization !== `Bearer ${token}`) {
      return send(401, { error: { code: "unauthorized", message: "invalid token" } });
    }

    const url = new URL(req.url ?? "/", "https://127.0.0.1");
    const method = req.method ?? "GET";
    const path = url.pathname;
    const idemKey = typeof req.headers["idempotency-key"] === "string" ? req.headers["idempotency-key"] : undefined;

    if (method === "GET" && path.startsWith("/v2/sandboxes/operations/")) {
      if (options?.disableOperationsLedger) return send(404, { error: { message: "not found" } });
      const k = decodeURIComponent(path.slice("/v2/sandboxes/operations/".length));
      const found = ops.get(k);
      return found ? send(200, found) : send(404, { revision });
    }

    if (method === "GET" && path === "/v2/sandboxes/snapshots") {
      return send(200, { snapshots: [...snapshots.values()] });
    }

    if (method === "DELETE" && path.startsWith("/v2/sandboxes/snapshots/")) {
      const sid = decodeURIComponent(path.slice("/v2/sandboxes/snapshots/".length));
      const snap = snapshots.get(sid);
      if (!snap || snap.status === "deleted") return send(404, { error: { message: "snapshot not found" } });
      snap.status = "deleted";
      revision++;
      if (idemKey) ops.set(idemKey, { key: idemKey, method: "DELETE", path, status: 200, response: { snapshot: snap } });
      return send(200, { snapshot: snap });
    }

    if (method === "GET" && path === "/v2/sandboxes") {
      return send(200, { sandboxes: [...sandboxes.values()] });
    }

    if (method === "POST" && path === "/v2/sandboxes") {
      if (idemKey && ops.has(idemKey)) {
        const prev = ops.get(idemKey)!;
        return send(prev.status, prev.response, { "idempotent-replayed": "true" });
      }
      const name = String(jsonBody.name ?? `sb-${seq}`);
      if (sandboxes.has(name)) {
        return send(409, { error: { code: "conflict", message: `${name} exists` } });
      }
      if (jsonBody.source?.type === "snapshot") {
        const sn = snapshots.get(jsonBody.source.snapshotId);
        if (!sn || sn.status === "deleted") {
          return send(404, { error: { message: "snapshot not found" } });
        }
      }
      const sessId = `sbx_${seq++}`;
      const vcpus = jsonBody.resources?.vcpus ?? 2;
      const ports: number[] = jsonBody.ports ?? [];
      const routes = ports.map((p) => ({ url: `https://sb-${sessId}.vercel.run`, subdomain: `sb-${sessId}`, port: p }));
      revision++;
      const sb: MockVercelSandbox = {
        name,
        status: "stopped",
        currentSessionId: sessId,
        currentSnapshotId: null,
        vcpus,
        memory: vcpus * 2048,
        runtime: jsonBody.runtime ?? "node24",
        timeout: typeof jsonBody.timeout === "number" ? jsonBody.timeout : undefined,
        generation: revision,
        routes,
        ...(jsonBody.metadata && typeof jsonBody.metadata === "object" ? { metadata: { ...jsonBody.metadata } } : {}),
      };
      sandboxes.set(name, sb);
      const payload = { sandbox: { ...sb }, session: { id: sessId, status: "stopped", vcpus, memory: sb.memory }, routes };
      if (idemKey) ops.set(idemKey, { key: idemKey, method: "POST", path, status: 200, response: payload });
      return send(200, payload);
    }

    // Session endpoints
    const sessMatch = path.match(/^\/v2\/sandboxes\/sessions\/([^/]+)(?:\/(.*))?$/);
    if (sessMatch) {
      const sid = decodeURIComponent(sessMatch[1]!);
      const sub = sessMatch[2] ?? "";
      const sb = [...sandboxes.values()].find((s) => s.currentSessionId === sid);

      if (method === "GET" && sub === "") {
        if (!sb) return send(404, { error: { message: "session not found" } });
        return send(200, { session: { id: sid, status: sb.status, vcpus: sb.vcpus, memory: sb.memory } });
      }
      if (method === "POST" && sub === "stop") {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          return send(prev.status, prev.response, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { error: { message: "session not found" } });
        const changed = sb.status !== "stopped";
        sb.status = "stopped";
        if (changed) sb.generation++;
        const snapId = `snap_${seq++}`;
        snapshots.set(snapId, { id: snapId, status: "created", sourceSessionId: sid });
        sb.currentSnapshotId = snapId;
        revision++;
        if (idemKey) ops.set(idemKey, { key: idemKey, method: "POST", path, status: 200, response: { sandbox: { ...sb }, changed } });
        return send(200, { sandbox: sb });
      }
      if (method === "POST" && sub === "snapshot") {
        if (!sb) return send(404, { error: { message: "session not found" } });
        const snapId = `snap_${seq++}`;
        const snap: MockSnap = { id: snapId, status: "created", sourceSessionId: sid };
        snapshots.set(snapId, snap);
        sb.currentSnapshotId = snapId;
        revision++;
        if (idemKey) ops.set(idemKey, { key: idemKey, method: "POST", path, status: 200, response: { capture: snapId, sandbox: { ...sb } } });
        return send(200, { snapshot: snap });
      }
      if (method === "POST" && sub === "cmd") {
        if (!sb) return send(404, { error: { message: "session not found" } });
        const args: string[] = Array.isArray(jsonBody.args) ? jsonBody.args : [];
        const proc = Bun.spawnSync([String(jsonBody.command ?? "sh"), ...args], { stdout: "pipe", stderr: "pipe" });
        const cid = `cmd_${seq++}`;
        cmds.set(cid, {
          id: cid,
          exitCode: proc.exitCode,
          stdout: proc.stdout.toString(),
          stderr: proc.stderr.toString(),
        });
        return send(200, { command: { id: cid } });
      }
      const cmdMatch = sub.match(/^cmd\/([^/]+)(?:\/(.*))?$/);
      if (cmdMatch) {
        const cid = decodeURIComponent(cmdMatch[1]!);
        const csub = cmdMatch[2] ?? "";
        const c = cmds.get(cid);
        if (!c) return send(404, { error: { message: "cmd not found" } });
        if (method === "GET" && csub === "") {
          return send(200, { command: { id: cid, exitCode: c.exitCode } });
        }
        if (method === "GET" && csub === "logs") {
          const lines: string[] = [];
          if (c.stdout) lines.push(JSON.stringify({ data: c.stdout, stream: "stdout" }));
          if (c.stderr) lines.push(JSON.stringify({ data: c.stderr, stream: "stderr" }));
          res.writeHead(200, { "Content-Type": "application/x-ndjson" });
          res.end(lines.join("\n") + (lines.length ? "\n" : ""));
          return;
        }
      }
    }

    // Named sandbox GET (including ?resume=true) / DELETE
    const nameMatch = path.match(/^\/v2\/sandboxes\/([^/]+)$/);
    if (nameMatch) {
      const name = decodeURIComponent(nameMatch[1]!);
      const sb = sandboxes.get(name);
      if (method === "GET") {
        if (!sb) return send(404, { error: { message: "not found" } });
        if (url.searchParams.get("resume") === "true") {
          if (idemKey && ops.has(idemKey)) {
            const prev = ops.get(idemKey)!;
            return send(prev.status, prev.response, { "idempotent-replayed": "true" });
          }
          const changed = sb.status !== "running";
          sb.status = "running";
          sb.currentSessionId = `sbx_${seq++}`;
          if (changed) sb.generation++;
          revision++;
          const payload = { sandbox: { ...sb }, session: { id: sb.currentSessionId, status: "running" }, routes: sb.routes, changed };
          if (idemKey) ops.set(idemKey, { key: idemKey, method: "GET", path: `${path}?resume=true`, status: 200, response: payload });
          return send(200, payload);
        }
        return send(200, { sandbox: sb });
      }
      if (method === "DELETE") {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          return send(prev.status, prev.response, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { error: { message: "not found" } });
        sandboxes.delete(name);
        revision++;
        if (idemKey) ops.set(idemKey, { key: idemKey, method: "DELETE", path, status: 200, response: sb });
        return send(200, { sandbox: sb });
      }
    }

    return send(404, { error: { message: `unhandled ${method} ${path}` } });
  });

  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", () => resolve()));
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    baseUrl: `https://127.0.0.1:${actualPort}`,
    token,
    caPath,
    seedSandbox(seed) {
      const sessId = `sbx_${seq++}`;
      revision++;
      sandboxes.set(seed.name, {
        name: seed.name,
        status: seed.status ?? "stopped",
        currentSessionId: sessId,
        currentSnapshotId: null,
        vcpus: 2,
        memory: 4096,
        runtime: "node24",
        generation: revision,
        routes: [],
        ...(seed.metadata ? { metadata: { ...seed.metadata } } : {}),
      });
    },
    getSandbox(name) {
      return sandboxes.get(name);
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}
