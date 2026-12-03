/**
 * Realistic local HTTPS stand-in for the Forge Modal REST bridge (`bridge/app.py`).
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import https from "node:https";
import { join } from "node:path";

export interface MockModalSandbox {
  id: string;
  modal_id: string;
  name: string;
  state: "running" | "stopped";
  cpu: number;
  memory_mib: number;
  timeout_seconds?: number;
  generation: number;
  labels: Record<string, string>;
  snapshot_image_id: string | null;
  tunnels: Record<string, string>;
}

interface MockOp {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export interface MockModalOptions {
  disableOperationsLedger?: boolean;
  ignoreInstanceFilter?: boolean;
}

export interface RunningMockModal {
  baseUrl: string;
  token: string;
  caPath: string;
  seedSandbox(seed: { id?: string; name: string; state?: "running" | "stopped"; labels?: Record<string, string> }): void;
  getSandbox(nameOrId: string): MockModalSandbox | undefined;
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
    "-nodes", "-keyout", caKey, "-out", caPath, "-days", "1", "-subj", "/CN=Forge Mock Modal CA",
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

export async function startMockModal(certDir: string, port = 0, options?: MockModalOptions): Promise<RunningMockModal> {
  const { key, cert, caPath } = generateCert(certDir);
  const token = `modal_bridge_mock_${randomBytes(12).toString("hex")}`;
  const sandboxes = new Map<string, MockModalSandbox>();
  const snapshots = new Set<string>();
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
      return send(401, { detail: "unauthorized" });
    }

    const url = new URL(req.url ?? "/", "https://127.0.0.1");
    const method = req.method ?? "GET";
    const path = url.pathname;
    const idemKey = typeof req.headers["idempotency-key"] === "string" ? req.headers["idempotency-key"] : undefined;

    if (method === "GET" && path === "/v1/health") {
      return send(200, { ok: true, sandboxes: sandboxes.size });
    }
    if (method === "GET" && path.startsWith("/v1/operations/")) {
      if (options?.disableOperationsLedger) return send(404, { detail: "not found" });
      const k = decodeURIComponent(path.slice("/v1/operations/".length));
      const found = ops.get(k);
      return found ? send(200, found) : send(404, { revision });
    }
    if (method === "GET" && path === "/v1/sandboxes") {
      const inst = url.searchParams.get("instance");
      const list = [...sandboxes.values()].filter(
        (s) => options?.ignoreInstanceFilter || !inst || s.labels["sw.instance"] === inst,
      );
      return send(200, { sandboxes: list, revision });
    }
    if (method === "POST" && path === "/v1/sandboxes") {
      if (idemKey && ops.has(idemKey)) {
        const prev = ops.get(idemKey)!;
        return send(prev.status, prev.response, { "idempotent-replayed": "true" });
      }
      const name = String(jsonBody.name ?? `modal-${seq}`);
      const inst = jsonBody.labels?.["sw.instance"];
      const dup = [...sandboxes.values()].find((s) => s.name === name && s.labels["sw.instance"] === inst);
      if (dup) return send(409, { detail: `${name} already exists` });
      if (jsonBody.from_snapshot_id && !snapshots.has(jsonBody.from_snapshot_id)) {
        return send(404, { detail: `snapshot ${jsonBody.from_snapshot_id} not found` });
      }
      const id = typeof jsonBody.preserve_id === "string" && jsonBody.preserve_id ? jsonBody.preserve_id : `sb-mock-${seq++}`;
      revision++;
      const ports: number[] = jsonBody.encrypted_ports ?? [];
      const tunnels: Record<string, string> = {};
      for (const p of ports) tunnels[String(p)] = `https://ta-${id}-${p}.w.modal.host`;
      const sb: MockModalSandbox = {
        id,
        modal_id: id,
        name,
        state: "stopped",
        cpu: jsonBody.cpu ?? 1,
        memory_mib: jsonBody.memory_mib ?? 1024,
        timeout_seconds: typeof jsonBody.timeout_seconds === "number" ? jsonBody.timeout_seconds : undefined,
        generation: revision,
        labels: { ...(jsonBody.labels ?? {}) },
        snapshot_image_id: jsonBody.from_snapshot_id ?? null,
        tunnels,
      };
      sandboxes.set(id, sb);
      if (idemKey) ops.set(idemKey, { key: idemKey, method: "POST", path, status: 201, response: { ...sb } });
      return send(201, sb);
    }

    const sbMatch = path.match(/^\/v1\/sandboxes\/([^/]+)(?:\/(.*))?$/);
    if (sbMatch) {
      const id = decodeURIComponent(sbMatch[1]!);
      const sub = sbMatch[2] ?? "";
      const sb = sandboxes.get(id);
      if (method === "DELETE" && sub === "") {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          return send(prev.status, prev.response, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { detail: "not found" });
        sandboxes.delete(id);
        revision++;
        if (idemKey) ops.set(idemKey, { key: idemKey, method: "DELETE", path, status: 200, response: { ...sb } });
        return send(200, sb);
      }
      if (method === "POST" && (sub === "start" || sub === "stop")) {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          return send(prev.status, prev.response, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { detail: "not found" });
        const want = sub === "start" ? "running" : "stopped";
        const changed = sb.state !== want;
        sb.state = want;
        if (want === "stopped") {
          sb.tunnels = {};
        } else if (want === "running") {
          const reqPorts: number[] = Array.isArray(jsonBody.encrypted_ports) ? jsonBody.encrypted_ports : [];
          if (reqPorts.length > 0) {
            const restored: Record<string, string> = {};
            for (const p of reqPorts) restored[String(p)] = `https://ta-${sb.id}-${p}.w.modal.host`;
            sb.tunnels = restored;
          }
        }
        if (changed) sb.generation = ++revision;
        const payload = { sandbox: { ...sb }, changed };
        if (idemKey) ops.set(idemKey, { key: idemKey, method: "POST", path, status: 200, response: payload });
        return send(200, payload);
      }
      if (method === "POST" && sub === "exec") {
        if (!sb || sb.state !== "running") return send(409, { detail: "not running" });
        const argv: string[] = Array.isArray(jsonBody.argv) ? jsonBody.argv : ["sh", "-c", "true"];
        const stdin = jsonBody.stdin_b64 ? Buffer.from(String(jsonBody.stdin_b64), "base64") : undefined;
        const proc = Bun.spawnSync(argv, { stdin, stdout: "pipe", stderr: "pipe" });
        return send(200, {
          exitCode: proc.exitCode,
          stdout_b64: Buffer.from(proc.stdout).toString("base64"),
          stderr_b64: Buffer.from(proc.stderr).toString("base64"),
        });
      }
      if (method === "POST" && sub === "snapshot") {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          return send(prev.status, prev.response, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { detail: "not found" });
        const snapId = `im-mock-${seq++}`;
        snapshots.add(snapId);
        sb.snapshot_image_id = snapId;
        revision++;
        const payload = { snapshot_id: snapId, sandbox: { ...sb } };
        if (idemKey) ops.set(idemKey, { key: idemKey, method: "POST", path, status: 201, response: payload });
        return send(201, payload);
      }
    }

    if (method === "DELETE" && path.startsWith("/v1/snapshots/")) {
      const sid = decodeURIComponent(path.slice("/v1/snapshots/".length));
      if (!snapshots.has(sid)) return send(404, { detail: "snapshot not found" });
      snapshots.delete(sid);
      revision++;
      const payload = { snapshot_id: sid, deleted: true };
      if (idemKey) ops.set(idemKey, { key: idemKey, method: "DELETE", path, status: 200, response: payload });
      return send(200, payload);
    }

    return send(404, { detail: `unhandled ${method} ${path}` });
  });

  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", () => resolve()));
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    baseUrl: `https://127.0.0.1:${actualPort}`,
    token,
    caPath,
    seedSandbox(seed) {
      const id = seed.id ?? `sb-seed-${seq++}`;
      revision++;
      sandboxes.set(id, {
        id,
        modal_id: id,
        name: seed.name,
        state: seed.state ?? "stopped",
        cpu: 1,
        memory_mib: 1024,
        generation: revision,
        labels: { ...(seed.labels ?? {}) },
        snapshot_image_id: null,
        tunnels: {},
      });
    },
    getSandbox(nameOrId) {
      return sandboxes.get(nameOrId) ?? [...sandboxes.values()].find((s) => s.name === nameOrId);
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}
