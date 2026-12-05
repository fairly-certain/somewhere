/**
 * Realistic local HTTPS stand-in for Daytona's REST API + Toolbox proxy
 * used by unit tests and full 54-part `forge-conform` runs.
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import https from "node:https";
import { join } from "node:path";

export interface MockSandbox {
  id: string;
  name: string;
  state: "started" | "stopped";
  target: string;
  snapshot: string;
  cpu: number;
  memory: number;
  disk: number;
  autoStopInterval?: number;
  generation: number;
  labels: Record<string, string>;
  toolboxProxyUrl: string;
}

interface MockSnapshot {
  id: string;
  name: string;
  state: "active";
  sourceId: string;
}

interface MockOp {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

export interface MockDaytonaOptions {
  disableOperationsLedger?: boolean;
  orgId?: string;
  omitFromList?: boolean;
  initialState?: "started" | "stopped";
}

export interface RunningMockDaytona {
  apiBase: string;
  toolboxBase: string;
  token: string;
  caPath: string;
  seedSandbox(seed: { id?: string; name: string; state?: "started" | "stopped"; labels?: Record<string, string> }): void;
  getSandbox(id: string): MockSandbox | undefined;
  setOmitFromList(omit: boolean): void;
  deleteSandboxExternally(id: string): void;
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
    "-nodes", "-keyout", caKey, "-out", caPath, "-days", "1", "-subj", "/CN=Forge Mock Daytona CA",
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

export async function startMockDaytona(certDir: string, port = 0, options?: MockDaytonaOptions): Promise<RunningMockDaytona> {
  const { key, cert, caPath } = generateCert(certDir);
  const token = `daytona_mock_${randomBytes(12).toString("hex")}`;
  const sandboxes = new Map<string, MockSandbox>();
  const snapshots = new Map<string, MockSnapshot>();
  const ops = new Map<string, MockOp>();
  let revision = 1;
  let seq = 1;
  let omitFromList = Boolean(options?.omitFromList);

  const server = https.createServer({ key, cert }, async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const rawBody = Buffer.concat(chunks).toString("utf8");
    const jsonBody = rawBody ? JSON.parse(rawBody) : {};

    const send = (status: number, body: unknown, extra: Record<string, string> = {}) => {
      const text = JSON.stringify(body);
      res.writeHead(status, { "Content-Type": "application/json", ...extra });
      res.end(text);
    };

    if (req.headers.authorization !== `Bearer ${token}`) {
      return send(401, { message: "unauthorized" });
    }

    const url = new URL(req.url ?? "/", "https://127.0.0.1");
    const method = req.method ?? "GET";
    const path = url.pathname;
    const idemKey = typeof req.headers["idempotency-key"] === "string" ? req.headers["idempotency-key"] : undefined;

    if (method === "GET" && path === "/api/organizations") {
      return send(200, [{ id: options?.orgId ?? "org_daytona_mock", name: "Forge Mock Org" }]);
    }

    // Operation ledger
    if (method === "GET" && path.startsWith("/api/operations/")) {
      if (options?.disableOperationsLedger) return send(404, { message: "not found" });
      const k = decodeURIComponent(path.slice("/api/operations/".length));
      const found = ops.get(k);
      if (!found) return send(404, { revision });
      return send(200, found);
    }

    // List sandboxes
    if (method === "GET" && path === "/api/sandbox") {
      return send(200, { items: omitFromList ? [] : [...sandboxes.values()], nextCursor: null });
    }

    // Create sandbox
    if (method === "POST" && path === "/api/sandbox") {
      if (idemKey && ops.has(idemKey)) {
        const prev = ops.get(idemKey)!;
        return send(prev.status, prev.response, { "idempotent-replayed": "true" });
      }
      const name = String(jsonBody.name ?? `sb-${seq}`);
      const inst = jsonBody.labels?.["sw.instance"];
      const dup = [...sandboxes.values()].find((s) => (s.labels["sw.name"] ?? s.name) === name && s.labels["sw.instance"] === inst);
      if (dup) {
        return send(409, { message: `${name} already exists` });
      }
      if (jsonBody.snapshot && (jsonBody.cpu !== undefined || jsonBody.memory !== undefined || jsonBody.disk !== undefined)) {
        return send(400, { message: "Cannot specify Sandbox resources when using a snapshot." });
      }
      if (jsonBody.snapshot && String(jsonBody.snapshot).startsWith("forge-") && !snapshots.has(jsonBody.snapshot)) {
        return send(404, { message: `snapshot ${jsonBody.snapshot} not found` });
      }
      const id = typeof jsonBody.preserveId === "string" && jsonBody.preserveId ? jsonBody.preserveId : `dt-${seq++}`;
      revision++;
      const snapshot = String(jsonBody.snapshot ?? "daytona-small");
      const tierDefaults =
        snapshot === "daytona-large"
          ? { cpu: 4, memory: 8, disk: 10 }
          : snapshot === "daytona-medium"
            ? { cpu: 2, memory: 4, disk: 8 }
            : { cpu: 1, memory: 1, disk: 3 };
      const sb: MockSandbox = {
        id,
        name,
        state: options?.initialState ?? "stopped",
        target: jsonBody.target ?? "eu",
        snapshot,
        cpu: jsonBody.cpu ?? tierDefaults.cpu,
        memory: jsonBody.memory ?? tierDefaults.memory,
        disk: jsonBody.disk ?? tierDefaults.disk,
        autoStopInterval: typeof jsonBody.autoStopInterval === "number" ? jsonBody.autoStopInterval : undefined,
        generation: revision,
        labels: { ...(jsonBody.labels ?? {}) },
        toolboxProxyUrl: "https://proxy.app-eu.daytona.io/toolbox",
      };
      sandboxes.set(id, sb);
      if (idemKey) ops.set(idemKey, { key: idemKey, method: "POST", path: "/sandbox", status: 200, response: { ...sb } });
      return send(200, sb);
    }

    // Single sandbox GET / DELETE / start / stop / snapshot / preview
    const sbMatch = path.match(/^\/api\/sandbox\/([^/]+)(?:\/(.*))?$/);
    if (sbMatch) {
      const id = decodeURIComponent(sbMatch[1]!);
      const sub = sbMatch[2] ?? "";
      const sb = sandboxes.get(id);

      if (method === "GET" && sub === "") {
        if (!sb) return send(404, { message: "not found" });
        return send(200, sb);
      }
      if (method === "DELETE" && sub === "") {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          return send(prev.status, prev.response, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { message: "not found" });
        sandboxes.delete(id);
        revision++;
        if (idemKey) ops.set(idemKey, { key: idemKey, method: "DELETE", path: `/sandbox/${id}`, status: 200, response: sb });
        return send(200, sb);
      }
      if (method === "POST" && (sub === "start" || sub === "stop")) {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          const r = prev.response as { sandbox: MockSandbox };
          return send(prev.status, r.sandbox, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { message: "not found" });
        const want = sub === "start" ? "started" : "stopped";
        const changed = sb.state !== want;
        sb.state = want;
        if (changed) sb.generation++;
        revision++;
        if (idemKey) {
          ops.set(idemKey, { key: idemKey, method: "POST", path: `/sandbox/${id}/${sub}`, status: 200, response: { sandbox: { ...sb }, changed } });
        }
        return send(200, sb);
      }
      if (method === "POST" && sub === "snapshot") {
        if (idemKey && ops.has(idemKey)) {
          const prev = ops.get(idemKey)!;
          return send(prev.status, prev.response, { "idempotent-replayed": "true" });
        }
        if (!sb) return send(404, { message: "not found" });
        const snapName = String(jsonBody.name ?? `snap-${seq++}`);
        const snap: MockSnapshot = { id: `snap-${seq++}`, name: snapName, state: "active", sourceId: sb.id };
        snapshots.set(snapName, snap);
        revision++;
        if (idemKey) {
          ops.set(idemKey, { key: idemKey, method: "POST", path: `/sandbox/${id}/snapshot`, status: 200, response: { capture: snapName, sandbox: { ...sb } } });
        }
        return send(200, sb);
      }
      const portMatch = sub.match(/^ports\/(\d+)\/preview-url$/);
      if (method === "GET" && portMatch) {
        if (!sb) return send(404, { message: "not found" });
        return send(200, {
          url: `https://${portMatch[1]}-${sb.id}.daytonaproxy01.eu`,
          token: `tok_${sb.id}`,
        });
      }
    }

    // Snapshots list / delete
    if (method === "GET" && path === "/api/snapshots") {
      return send(200, { items: [...snapshots.values()] });
    }
    if (method === "DELETE" && path.startsWith("/api/snapshots/")) {
      const id = decodeURIComponent(path.slice("/api/snapshots/".length));
      const found = [...snapshots.values()].find((s) => s.id === id || s.name === id);
      if (!found) return send(404, { message: "snapshot not found" });
      snapshots.delete(found.name);
      revision++;
      if (idemKey) ops.set(idemKey, { key: idemKey, method: "DELETE", path: `/snapshots/${id}`, status: 200, response: found });
      return send(200, found);
    }

    // Toolbox process execute
    const tbMatch = path.match(/^\/toolbox\/([^/]+)\/process\/execute$/);
    if (method === "POST" && tbMatch) {
      const id = decodeURIComponent(tbMatch[1]!);
      const sb = sandboxes.get(id);
      if (!sb) return send(404, { message: "sandbox not found" });
      // A real toolbox runs every exec as its own process, so execs on one sandbox overlap.
      // A synchronous spawn here would run them one at a time and hide any state they share.
      const proc = Bun.spawn(["sh", "-c", String(jsonBody.command ?? "")], { stdout: "pipe", stderr: "pipe" });
      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
        proc.exited,
      ]);
      return send(200, { exitCode, result: stdout + stderr });
    }

    return send(404, { message: `unhandled ${method} ${path}` });
  });

  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", () => resolve()));
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    apiBase: `https://127.0.0.1:${actualPort}/api`,
    toolboxBase: `https://127.0.0.1:${actualPort}/toolbox`,
    token,
    caPath,
    seedSandbox(seed) {
      const id = seed.id ?? `dt-seed-${seq++}`;
      revision++;
      sandboxes.set(id, {
        id,
        name: seed.name,
        state: seed.state ?? "stopped",
        target: "eu",
        snapshot: "daytona-small",
        cpu: 1,
        memory: 1,
        disk: 3,
        generation: revision,
        labels: { ...(seed.labels ?? {}) },
        toolboxProxyUrl: "https://proxy.app-eu.daytona.io/toolbox",
      });
    },
    getSandbox(id) {
      return sandboxes.get(id);
    },
    setOmitFromList(omit) {
      omitFromList = omit;
    },
    deleteSandboxExternally(id) {
      sandboxes.delete(id);
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
