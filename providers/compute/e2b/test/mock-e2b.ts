/**
 * Realistic local HTTPS stand-in for E2B Control Plane (`api.e2b.app`) and
 * `envd` ConnectRPC Data Plane (`sandbox.e2b.app`).
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import https from "node:https";
import { join } from "node:path";
import { encodeConnectFrame } from "../src/provider.ts";

export interface MockE2bSandbox {
  sandboxID: string;
  templateID: string;
  cpuCount: number;
  memoryMB: number;
  timeout?: number;
  state: "running" | "paused";
  domain: string;
  envdAccessToken: string;
  metadata: Record<string, string>;
  generation: number;
}

interface MockOp {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export interface MockE2bOptions {
  disableOperationsLedger?: boolean;
  teamId?: string;
}

export interface RunningMockE2b {
  apiBase: string;
  envdBase: string;
  apiKey: string;
  caPath: string;
  seedSandbox(seed: { sandboxID?: string; state?: "running" | "paused"; metadata?: Record<string, string> }): void;
  getSandbox(id: string): MockE2bSandbox | undefined;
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
    "-nodes", "-keyout", caKey, "-out", caPath, "-days", "1", "-subj", "/CN=Forge Mock E2B CA",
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

export async function startMockE2b(certDir: string, port = 0, options?: MockE2bOptions): Promise<RunningMockE2b> {
  const { key, cert, caPath } = generateCert(certDir);
  const apiKey = `e2b_mock_${randomBytes(12).toString("hex")}`;
  const sandboxes = new Map<string, MockE2bSandbox>();
  const snapshots = new Set<string>();
  const ops = new Map<string, MockOp>();
  let revision = 1;
  let seq = 1;

  const server = https.createServer({ key, cert }, async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const rawBuf = Buffer.concat(chunks);

    const send = (status: number, body: unknown, extra: Record<string, string> = {}) => {
      res.writeHead(status, { "Content-Type": "application/json", ...extra });
      res.end(JSON.stringify(body));
    };

    if (req.headers["x-api-key"] !== apiKey) {
      return send(401, { message: "invalid api key" });
    }

    const url = new URL(req.url ?? "/", "https://127.0.0.1");
    const method = req.method ?? "GET";
    const path = url.pathname;
    const idemKey = typeof req.headers["idempotency-key"] === "string" ? req.headers["idempotency-key"] : undefined;

    // envd ConnectRPC data plane
    if (path === "/envd/process.Process/Start" && method === "POST") {
      const sid = String(req.headers["e2b-sandbox-id"] ?? "");
      const tok = String(req.headers["x-access-token"] ?? "");
      const sb = sandboxes.get(sid);
      if (!sb) return send(404, { message: "sandbox not found" });
      if (sb.envdAccessToken !== tok) return send(401, { message: "invalid access token" });
      const msgLen = rawBuf.readUInt32BE(1);
      const body = JSON.parse(rawBuf.subarray(5, 5 + msgLen).toString("utf8")) as {
        process: { cmd: string; args?: string[] };
      };
      const proc = Bun.spawnSync([body.process.cmd, ...(body.process.args ?? [])], { stdout: "pipe", stderr: "pipe" });
      const frames: Uint8Array[] = [];
      if (proc.stdout.byteLength > 0) {
        frames.push(encodeConnectFrame({ event: { data: { stdout: Buffer.from(proc.stdout).toString("base64") } } }));
      }
      if (proc.stderr.byteLength > 0) {
        frames.push(encodeConnectFrame({ event: { data: { stderr: Buffer.from(proc.stderr).toString("base64") } } }));
      }
      frames.push(encodeConnectFrame({ event: { end: { exitCode: proc.exitCode } } }));
      frames.push(encodeConnectFrame({}, 0x02));
      res.writeHead(200, { "Content-Type": "application/connect+json" });
      res.end(Buffer.concat(frames.map((f) => Buffer.from(f))));
      return;
    }

    // Control plane API (/api/...)
    const apiPath = path.startsWith("/api") ? path.slice(4) : path;
    const jsonBody = rawBuf.byteLength > 0 ? JSON.parse(rawBuf.toString("utf8")) : {};

    if (method === "GET" && apiPath === "/teams") {
      return send(200, [{ teamID: options?.teamId ?? "team_e2b_mock", name: "Forge Mock Team" }]);
    }

    if (method === "GET" && apiPath.startsWith("/operations/")) {
      if (options?.disableOperationsLedger) return send(404, { message: "not found" });
      const k = decodeURIComponent(apiPath.slice("/operations/".length));
      const found = ops.get(k);
      return found ? send(200, found) : send(404, { revision });
    }

    if (method === "GET" && (apiPath === "/sandboxes" || apiPath === "/v2/sandboxes")) {
      return send(200, [...sandboxes.values()]);
    }

    if (method === "POST" && apiPath === "/sandboxes") {
      if (idemKey && ops.has(idemKey)) {
        const prev = ops.get(idemKey)!;
        return send(prev.status, prev.response, { "idempotent-replayed": "true" });
      }
      const tmpl = String(jsonBody.templateID ?? "base");
      if (tmpl !== "base" && !snapshots.has(tmpl)) {
        return send(404, { message: `template ${tmpl} not found` });
      }
      const meta: Record<string, string> = { ...(jsonBody.metadata ?? {}) };
      const dup = [...sandboxes.values()].find(
        (s) => s.metadata["sw.name"] === meta["sw.name"] && s.metadata["sw.instance"] === meta["sw.instance"],
      );
      if (dup) return send(409, { message: "sandbox already exists" });
      const id = typeof jsonBody.preserveId === "string" && jsonBody.preserveId ? jsonBody.preserveId : `e2b${seq++}mock`;
      revision++;
      const sb: MockE2bSandbox = {
        sandboxID: id,
        templateID: tmpl,
        cpuCount: 2,
        memoryMB: 512,
        timeout: typeof jsonBody.timeout === "number" ? jsonBody.timeout : undefined,
        state: "paused",
        domain: "e2b.app",
        envdAccessToken: `envdtok_${id}_${randomBytes(6).toString("hex")}`,
        metadata: meta,
        generation: revision,
      };
      sandboxes.set(id, sb);
      if (idemKey) ops.set(idemKey, { key: idemKey, method: "POST", path: "/sandboxes", status: 201, response: { ...sb } });
      return send(201, sb);
    }

    const sbMatch = apiPath.match(/^\/sandboxes\/([^/]+)(?:\/(.*))?$/);
    if (sbMatch) {
      const id = decodeURIComponent(sbMatch[1]!);
      const sub = sbMatch[2] ?? "";
      const sb = sandboxes.get(id);
      if (method === "GET" && sub === "") {
        return sb ? send(200, sb) : send(404, { message: "not found" });
      }
      if (method === "DELETE" && sub === "") {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          return send(prev.status, prev.response, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { message: "not found" });
        sandboxes.delete(id);
        revision++;
        if (idemKey) ops.set(idemKey, { key: idemKey, method: "DELETE", path: `/sandboxes/${id}`, status: 200, response: sb });
        return send(204, {});
      }
      if (method === "POST" && (sub === "pause" || sub === "resume")) {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          const r = prev.response as { sandbox: MockE2bSandbox };
          return send(200, r.sandbox, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { message: "not found" });
        const want = sub === "pause" ? "paused" : "running";
        const changed = sb.state !== want;
        sb.state = want;
        if (changed) sb.generation++;
        revision++;
        if (idemKey) {
          ops.set(idemKey, { key: idemKey, method: "POST", path: `/sandboxes/${id}/${sub}`, status: 200, response: { sandbox: { ...sb }, changed } });
        }
        return send(sub === "pause" ? 204 : 201, sb);
      }
      if (method === "POST" && sub === "snapshots") {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          return send(201, prev.response, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { message: "not found" });
        const snapId = `snap${seq++}:default`;
        snapshots.add(snapId);
        revision++;
        if (idemKey) {
          ops.set(idemKey, { key: idemKey, method: "POST", path: `/sandboxes/${id}/snapshots`, status: 201, response: { capture: snapId, sandbox: { ...sb }, snapshotID: snapId } });
        }
        return send(201, { snapshotID: snapId, names: [] });
      }
    }

    if (method === "DELETE" && apiPath.startsWith("/templates/")) {
      const tid = decodeURIComponent(apiPath.slice("/templates/".length));
      const full = [...snapshots].find((s) => s.split(":")[0] === tid);
      if (!full) return send(404, { message: "snapshot not found" });
      snapshots.delete(full);
      revision++;
      if (idemKey) ops.set(idemKey, { key: idemKey, method: "DELETE", path: apiPath, status: 204, response: { snapshotID: full } });
      return send(204, {});
    }

    return send(404, { message: `unhandled ${method} ${path}` });
  });

  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", () => resolve()));
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    apiBase: `https://127.0.0.1:${actualPort}/api`,
    envdBase: `https://127.0.0.1:${actualPort}/envd`,
    apiKey,
    caPath,
    seedSandbox(seed) {
      const id = seed.sandboxID ?? `e2bseed${seq++}`;
      revision++;
      sandboxes.set(id, {
        sandboxID: id,
        templateID: "base",
        cpuCount: 2,
        memoryMB: 512,
        state: seed.state ?? "paused",
        domain: "e2b.app",
        envdAccessToken: `envdtok_${id}`,
        metadata: { ...(seed.metadata ?? {}) },
        generation: revision,
      });
    },
    getSandbox(id) {
      return sandboxes.get(id);
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}
