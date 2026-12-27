/**
 * Realistic local HTTPS stand-in for the `boat.dev` REST API used by unit tests
 * and live `forge provider conform` runs under `bwrap` + `forge-broker`.
 */
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import https from "node:https";
import { join } from "node:path";
import { generateSelfSignedCert } from "../../../../sdk/ts/provider-sdk/src/test-tls.ts";

export { generateSelfSignedCert };

export interface Sandbox {
  id: string;
  name: string;
  /** `archiving` is boat.dev's moving state between a stop and `stopped`. */
  state: "stopped" | "running" | "archiving";
  generation: number;
  type: string;
  memory_mib: number;
  ttlSeconds?: number;
  labels: Record<string, string>;
  created_at: string;
  files: Record<string, string>;
}

interface SavedSnapshot {
  name: string;
  status: "ready" | "saving" | "failed";
  sourceSandboxId: string;
  sandbox_name: string;
  snapshotId: string;
  type: string;
  createdAt: string;
  files: Record<string, string>;
}

interface OpRecord {
  key: string;
  method: string;
  path: string;
  bodyHash: string;
  status: number;
  response: unknown;
  at: string;
}

export interface MockBoatOptions {
  disableOperationsLedger?: boolean;
  accountId?: string;
  ignoreLabelFilter?: boolean;
  token?: string;
  /**
   * Reads by id an `archiving` sandbox answers before it reads `stopped`. With it set, a
   * stop leaves the sandbox `archiving`. Unset, an `archiving` sandbox never settles.
   */
  archivingReads?: number;
  /**
   * DELETE requests for a stopped sandbox refused with 409 `sandbox_busy` before one is accepted;
   * each refusal puts the sandbox back to `archiving`.
   */
  deleteConflicts?: number;
  /**
   * Simulates an `emergency_ro` sandbox that cannot snapshot on a graceful stop: normal
   * `POST /sandboxes/{id}/stop` answers 200 while leaving it `running`, whereas
   * `POST /sandboxes/{id}/stop` with `{"force":true}` stops it.
   */
  unstoppableUntilForce?: boolean;
}

export interface RunningMockBoat {
  baseUrl: string;
  token: string;
  caPath: string;
  seedSandbox(seed: { id?: string; name: string; state?: Sandbox["state"]; labels?: Record<string, string> }): void;
  seedSavedSnapshot(seed: {
    name: string;
    status?: SavedSnapshot["status"];
    sourceSandboxId?: string;
    sandbox_name?: string;
    type?: string;
    files?: Record<string, string>;
  }): void;
  getSandbox(nameOrId: string): Sandbox | undefined;
  /** Every request received, as `METHOD /path`, with its idempotency key and parsed body when present. */
  requests(): Array<{ method: string; path: string; key?: string; body?: unknown }>;
  close(): Promise<void>;
}

/**
 * Runs `cmd` with host `bash -c` isolated from the developer's shell setup: `--norc --noprofile`
 * skips ~/.bashrc, which bash built with SSH_SOURCE_BASHRC (Debian, Ubuntu) sources for
 * non-interactive shells under SSH, and dropping BASH_ENV, SSH_CLIENT and SSH_CONNECTION stops
 * the startup file and SSH detection that would otherwise run.
 */
export function spawnIsolatedBash(cmd: string) {
  const { BASH_ENV: _bashEnv, SSH_CLIENT: _sshClient, SSH_CONNECTION: _sshConnection, ...env } = process.env;
  return Bun.spawnSync(["bash", "--norc", "--noprofile", "-c", cmd], { env, stdout: "pipe", stderr: "pipe" });
}

export async function startMockBoat(dir: string, port = 0, options?: MockBoatOptions): Promise<RunningMockBoat> {
  const { key, cert, caPath } = generateSelfSignedCert(dir);
  const token = options?.token ?? ("boat_test_" + randomBytes(16).toString("hex"));
  writeFileSync(join(dir, "token"), token + "\n", { mode: 0o600 });

  let revision = 1;
  let nextSandboxNum = 1;
  let nextSnapNum = 1;
  const sandboxes = new Map<string, Sandbox>(); // keyed by id
  const savedSnapshots = new Map<string, SavedSnapshot>(); // keyed by name
  const ops = new Map<string, OpRecord>();

  const archivingReadsLeft = new Map<string, number>();
  let deleteConflictsLeft = options?.deleteConflicts ?? 0;
  const seen: Array<{ method: string; path: string; key?: string; body?: unknown }> = [];
  const beginArchiving = (sb: Sandbox) => {
    sb.state = "archiving";
    if (options?.archivingReads !== undefined) archivingReadsLeft.set(sb.id, options.archivingReads);
  };

  const findByName = (name: string): Sandbox | undefined => {
    for (const sb of sandboxes.values()) {
      if (sb.name === name) return sb;
    }
    return undefined;
  };

  const publicSandbox = (sb: Sandbox) => ({
    id: sb.id,
    name: sb.name,
    state: sb.state,
    generation: sb.generation,
    type: sb.type,
    memory_mib: sb.memory_mib,
    ...(sb.ttlSeconds !== undefined ? { ttlSeconds: sb.ttlSeconds } : {}),
    labels: { ...sb.labels },
    created_at: sb.created_at,
  });

  const publicSavedSnapshot = (s: SavedSnapshot) => ({
    name: s.name,
    status: s.status,
    sourceSandboxId: s.sourceSandboxId,
    sandbox_name: s.sandbox_name,
    snapshotId: s.snapshotId,
    type: s.type,
    createdAt: s.createdAt,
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
      send(401, { error: "unauthorized", message: "missing or invalid bearer token" });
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

      const sentKey = req.headers["idempotency-key"];
      seen.push({
        method,
        path: path.replace(/^\/api\/v1/, ""),
        ...(typeof sentKey === "string" ? { key: sentKey } : {}),
        ...(rawBody.length > 0 ? { body: parsedBody } : {}),
      });

      // GET /api/v1/sandboxes/:id
      const getSbMatch = /^\/api\/v1\/sandboxes\/([^/]+)$/.exec(path);
      if (method === "GET" && getSbMatch) {
        const sb = sandboxes.get(decodeURIComponent(getSbMatch[1]!));
        if (!sb) {
          send(404, { error: "sandbox_absent", message: "sandbox not found" });
          return;
        }
        if (sb.state === "archiving" && archivingReadsLeft.has(sb.id)) {
          const left = archivingReadsLeft.get(sb.id)! - 1;
          if (left <= 0) {
            archivingReadsLeft.delete(sb.id);
            sb.state = "stopped";
          } else {
            archivingReadsLeft.set(sb.id, left);
          }
        }
        send(200, { sandbox: publicSandbox(sb) });
        return;
      }

      // GET /api/v1/sandboxes
      if (method === "GET" && path === "/api/v1/sandboxes") {
        const labelFilters = options?.ignoreLabelFilter ? [] : url.searchParams.getAll("label");
        const list = [...sandboxes.values()]
          .filter((sb) =>
            labelFilters.every((lf) => {
              const eq = lf.indexOf("=");
              if (eq < 0) return true;
              return sb.labels[lf.slice(0, eq)] === lf.slice(eq + 1);
            }),
          )
          .sort((a, b) => a.name.localeCompare(b.name))
          .map(publicSandbox);
        send(200, { revision, sandboxes: list });
        return;
      }

      // GET /api/v1/limits
      if (method === "GET" && path === "/api/v1/limits") {
        const running = [...sandboxes.values()].filter((sb) => sb.state === "running").length;
        send(200, {
          ok: true,
          type: "limits.info",
          accountId: options?.accountId ?? "acct_boat_mock",
          activeSandboxes: running,
          maxActiveSandboxes: 100,
          canStart: true,
          sandboxPlanDollars: 20,
          subscriptionRemainingSeconds: 1_998_000,
          creditSecondsPerDollar: 100_000,
          subscriptionCurrentPeriodEnd: "2026-12-05T11:37:44.000Z",
          wallet: { balanceDollars: 0 },
          overagePrices: { vmHourDollars: 0.036, savedSnapshotDayDollars: 0.056 },
          starts: {
            minute: { used: 0, limit: 12, remaining: 12 },
            hour: { used: 1, limit: 60, remaining: 59 },
            day: { used: 2, limit: 200, remaining: 198 },
          },
          machineTypes: [
            { type: "small", available: true, reason: null },
            { type: "default", available: true, reason: null },
            { type: "large", available: true, reason: null },
            { type: "xlarge", available: false, reason: "needs the $100/month plan or higher" },
          ],
        });
        return;
      }

      // GET /api/v1/saved-snapshots
      if (method === "GET" && path === "/api/v1/saved-snapshots") {
        const prefix = url.searchParams.get("namePrefix");
        const exact = url.searchParams.get("name");
        const list = [...savedSnapshots.values()]
          .filter((s) => (!prefix || s.name.startsWith(prefix)) && (!exact || s.name === exact))
          .map(publicSavedSnapshot);
        send(200, { ok: true, type: "snapshot.saved.list", revision, snapshots: list });
        return;
      }

      // GET /api/v1/saved-snapshots/:name
      const getSavedMatch = /^\/api\/v1\/saved-snapshots\/([^/]+)$/.exec(path);
      if (method === "GET" && getSavedMatch) {
        const name = decodeURIComponent(getSavedMatch[1]!);
        const snap = savedSnapshots.get(name);
        if (!snap) {
          send(404, { ok: false, error: "snapshot_absent", code: "not_found", message: `saved snapshot ${name} not found` });
          return;
        }
        send(200, { ok: true, type: "snapshot.saved.info", snapshot: publicSavedSnapshot(snap) });
        return;
      }

      // GET /api/v1/operations/:key
      const opMatch = /^\/api\/v1\/operations\/([^/]+)$/.exec(path);
      if (method === "GET" && opMatch) {
        if (options?.disableOperationsLedger) {
          send(404, { error: "not_found" });
          return;
        }
        const k = decodeURIComponent(opMatch[1]!);
        const rec = ops.get(k);
        if (!rec) {
          send(404, { error: "operation_absent", revision });
          return;
        }
        send(200, {
          key: rec.key,
          method: rec.method,
          path: rec.path,
          status: rec.status,
          response: rec.response,
          at: rec.at,
        });
        return;
      }

      // Mutating requests require Idempotency-Key.
      const idemKey = req.headers["idempotency-key"];
      if (typeof idemKey !== "string" || idemKey.length === 0) {
        send(400, { error: "key_required", message: "Idempotency-Key header is required" });
        return;
      }
      const relPath = path.replace(/^\/api\/v1/, "");
      const existingOp = ops.get(idemKey);
      if (existingOp) {
        if (existingOp.method !== method || existingOp.path !== relPath || existingOp.bodyHash !== rawBody) {
          send(422, { error: "key_conflict", message: "idempotency key reused for a different request" });
          return;
        }
        send(existingOp.status, existingOp.response, { "Idempotent-Replayed": "true" });
        return;
      }

      const recordAndSend = (status: number, body: unknown) => {
        ops.set(idemKey, {
          key: idemKey,
          method,
          path: relPath,
          bodyHash: rawBody,
          status,
          response: body,
          at: new Date().toISOString(),
        });
        send(status, body);
      };

      // POST /api/v1/sandboxes (supports optional `from` saved snapshot name)
      if (method === "POST" && path === "/api/v1/sandboxes") {
        const name = String(parsedBody.name ?? "");
        if (!name) {
          recordAndSend(400, { error: "bad_request", message: "name is required" });
          return;
        }
        if (findByName(name)) {
          recordAndSend(409, { error: "name_taken", message: `${name} already exists` });
          return;
        }
        let initialFiles: Record<string, string> = {};
        if (typeof parsedBody.from === "string" && parsedBody.from.length > 0) {
          const sourceSnap = savedSnapshots.get(parsedBody.from);
          if (!sourceSnap) {
            recordAndSend(404, { error: "snapshot_absent", message: `saved snapshot ${parsedBody.from} not found` });
            return;
          }
          initialFiles = { ...sourceSnap.files };
        }
        revision++;
        const id = `bx_${(nextSandboxNum++).toString(36).padStart(6, "0")}`;
        const sb: Sandbox = {
          id,
          name,
          state: "stopped",
          generation: revision,
          type: String(parsedBody.type ?? "default"),
          memory_mib: typeof parsedBody.memory_mib === "number" ? parsedBody.memory_mib : 8192,
          ...(typeof parsedBody.ttlSeconds === "number" ? { ttlSeconds: parsedBody.ttlSeconds } : {}),
          labels: (parsedBody.labels as Record<string, string>) ?? {},
          created_at: new Date().toISOString(),
          files: initialFiles,
        };
        sandboxes.set(id, sb);
        recordAndSend(202, { ok: true, type: "sandbox.created", sandbox: publicSandbox(sb) });
        return;
      }

      // DELETE /api/v1/sandboxes/:id
      const delMatch = /^\/api\/v1\/sandboxes\/([^/]+)$/.exec(path);
      if (method === "DELETE" && delMatch) {
        const id = decodeURIComponent(delMatch[1]!);
        const sb = sandboxes.get(id);
        if (!sb) {
          recordAndSend(404, { error: "sandbox_absent", message: `sandbox ${id} not found` });
          return;
        }
        if (sb.state === "running") {
          recordAndSend(409, { error: "sandbox_running", message: `${sb.name} is running` });
          return;
        }
        if (sb.state === "stopped" && deleteConflictsLeft > 0) {
          deleteConflictsLeft--;
          beginArchiving(sb);
        }
        if (sb.state === "archiving") {
          recordAndSend(409, { error: "sandbox_busy", message: `${sb.name} is archiving` });
          return;
        }
        const genParam = url.searchParams.get("generation");
        if (genParam !== null && Number(genParam) !== sb.generation) {
          recordAndSend(409, { error: "generation_changed", message: "generation mismatch" });
          return;
        }
        const snap = publicSandbox(sb);
        sandboxes.delete(id);
        revision++;
        recordAndSend(200, snap);
        return;
      }

      // POST /api/v1/sandboxes/:id/resume or /stop
      const transMatch = /^\/api\/v1\/sandboxes\/([^/]+)\/(resume|stop)$/.exec(path);
      if (method === "POST" && transMatch) {
        const id = decodeURIComponent(transMatch[1]!);
        const act = transMatch[2]!;
        const sb = sandboxes.get(id);
        if (!sb) {
          recordAndSend(404, { error: "sandbox_absent", message: `sandbox ${id} not found` });
          return;
        }
        const want = act === "resume" ? "running" : "stopped";
        const forceStop = act === "stop" && parsedBody.force === true;
        if (want === "stopped" && options?.unstoppableUntilForce && !forceStop) {
          recordAndSend(200, { sandbox: publicSandbox(sb), changed: true });
          return;
        }
        const changed = sb.state !== want;
        if (changed) {
          if (want === "stopped" && options?.archivingReads !== undefined && !forceStop) beginArchiving(sb);
          else {
            archivingReadsLeft.delete(sb.id);
            sb.state = want;
          }
          revision++;
          sb.generation = revision;
        }
        recordAndSend(200, { sandbox: publicSandbox(sb), changed });
        return;
      }

      // POST /api/v1/sandboxes/:id/commands (and legacy /command)
      const cmdMatch = /^\/api\/v1\/sandboxes\/([^/]+)\/commands?$/.exec(path);
      if (method === "POST" && cmdMatch) {
        const id = decodeURIComponent(cmdMatch[1]!);
        const sb = sandboxes.get(id);
        if (!sb) {
          recordAndSend(404, { error: "sandbox_absent", message: `sandbox ${id} not found` });
          return;
        }
        if (sb.state !== "running") {
          recordAndSend(409, { error: "not_running", code: "machine_not_running", state: sb.state });
          return;
        }
        const runDir = join(dir, "sandboxes", sb.id);
        mkdirSync(runDir, { recursive: true });
        const timeoutMs = Math.max(
          1000,
          Number(parsedBody.timeoutSeconds ?? parsedBody.timeout_seconds ?? 30) * 1000,
        );
        const LINUX_MAX_ARG_STRLEN = 131_072;
        const e2bigReply = () => {
          // What boat.dev answered live (5 December 2026) for a command of 128 KiB or more:
          // it runs the command as one `bash -c` argument on Linux (`MAX_ARG_STRLEN = 131072`),
          // and the guest kernel refuses the exec even when this mock runs on macOS.
          const stderr = "ascii-exec-spare: line 1: /usr/bin/bash: Argument list too long\n";
          recordAndSend(200, { exitCode: 126, exit_code: 126, stdout: "", stderr });
        };
        let proc: ReturnType<typeof spawnSync>;
        if (typeof parsedBody.command === "string" && parsedBody.command.trim().length > 0) {
          const trimmedCmd = parsedBody.command.trim();
          if (trimmedCmd === "/bin/true" || trimmedCmd === "true") {
            recordAndSend(200, { exitCode: 0, exit_code: 0, stdout: "", stderr: "" });
            return;
          }
          if (Buffer.byteLength(parsedBody.command, "utf8") >= LINUX_MAX_ARG_STRLEN) {
            e2bigReply();
            return;
          }
          if (parsedBody.stdin !== undefined && typeof parsedBody.stdin !== "string") {
            recordAndSend(400, { error: "invalid_request", message: "stdin must be a string" });
            return;
          }
          if (Buffer.byteLength(parsedBody.stdin ?? "", "utf8") > 5_000_000) {
            recordAndSend(413, { error: "stdin_too_large", message: "stdin is over 5 MB" });
            return;
          }
          proc = spawnSync("sh", ["-c", parsedBody.command], {
            input: parsedBody.stdin ?? "",
            maxBuffer: 8 * 1024 * 1024,
            cwd: runDir,
            timeout: timeoutMs,
          });
        } else {
          const argv = Array.isArray(parsedBody.argv) ? (parsedBody.argv as string[]) : [];
          if (argv.length === 0) {
            recordAndSend(400, { error: "bad_request", message: "command/argv is empty" });
            return;
          }
          if (argv.some((arg) => Buffer.byteLength(arg, "utf8") >= LINUX_MAX_ARG_STRLEN)) {
            e2bigReply();
            return;
          }
          const stdin =
            typeof parsedBody.stdin_base64 === "string"
              ? Buffer.from(parsedBody.stdin_base64, "base64")
              : undefined;
          proc = spawnSync(argv[0]!, argv.slice(1), {
            cwd: runDir,
            input: stdin,
            timeout: timeoutMs,
          });
        }
        if ((proc.error as NodeJS.ErrnoException | undefined)?.code === "E2BIG") {
          e2bigReply();
          return;
        }
        recordAndSend(200, {
          exitCode: proc.status ?? 1,
          exit_code: proc.status ?? 1,
          stdout: proc.stdout ? proc.stdout.toString("utf8") : "",
          stderr: proc.stderr ? proc.stderr.toString("utf8") : "",
        });
        return;
      }

      // POST /api/v1/sandboxes/:id/host
      const hostMatch = /^\/api\/v1\/sandboxes\/([^/]+)\/host$/.exec(path);
      if (method === "POST" && hostMatch) {
        const sb = sandboxes.get(decodeURIComponent(hostMatch[1]!));
        if (!sb) {
          send(404, { error: "not_found", message: "sandbox not found" });
          return;
        }
        if (sb.state !== "running") {
          send(409, { error: "not_running", code: "sandbox_not_ready", state: sb.state });
          return;
        }
        const portNum = Number(parsedBody.port ?? 30000);
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
          send(400, { error: "bad_request", message: "invalid port" });
          return;
        }
        send(200, {
          ok: true,
          port: portNum,
          url: `https://${sb.id}-${portNum}.on.boat.dev?_token=mock_secret_tok`,
        });
        return;
      }

      // POST /api/v1/saved-snapshots
      if (method === "POST" && path === "/api/v1/saved-snapshots") {
        const sandboxId = String(parsedBody.sandboxId ?? "");
        const snapName = String(parsedBody.name ?? "");
        const sb = sandboxes.get(sandboxId);
        if (!sb) {
          recordAndSend(404, { error: "sandbox_absent", message: `sandbox ${sandboxId} not found` });
          return;
        }
        if (sb.state === "running") {
          recordAndSend(409, { error: "sandbox_running", message: "sandbox must be stopped to snapshot" });
          return;
        }
        if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(snapName)) {
          recordAndSend(400, { error: "invalid_name", message: `invalid saved snapshot name ${snapName}` });
          return;
        }
        revision++;
        const snap: SavedSnapshot = {
          name: snapName,
          status: "ready",
          sourceSandboxId: sb.id,
          sandbox_name: sb.name,
          snapshotId: `00000000-0000-4000-8000-${String(nextSnapNum++).padStart(12, "0")}`,
          type: sb.type,
          createdAt: new Date().toISOString(),
          files: { ...sb.files },
        };
        savedSnapshots.set(snapName, snap);
        recordAndSend(202, {
          ok: true,
          type: "snapshot.saved.saving",
          status: "ready",
          snapshot: publicSavedSnapshot(snap),
        });
        return;
      }

      // POST /api/v1/saved-snapshots/:name/restore (in-place conformance hook)
      const restoreMatch = /^\/api\/v1\/saved-snapshots\/([^/]+)\/restore$/.exec(path);
      if (method === "POST" && restoreMatch) {
        const snapName = decodeURIComponent(restoreMatch[1]!);
        const snap = savedSnapshots.get(snapName);
        if (!snap) {
          recordAndSend(404, { error: "snapshot_absent", message: `saved snapshot ${snapName} not found` });
          return;
        }
        const name = String(parsedBody.name ?? "");
        const target = findByName(name);
        if (!target) {
          recordAndSend(404, { error: "sandbox_absent", message: `sandbox ${name} not found` });
          return;
        }
        if (target.state === "running") {
          recordAndSend(409, { error: "sandbox_running", message: `${name} is running` });
          return;
        }
        if (typeof parsedBody.generation === "number" && target.generation !== parsedBody.generation) {
          recordAndSend(409, { error: "generation_changed", message: "generation mismatch" });
          return;
        }
        revision++;
        target.generation = revision;
        target.files = { ...snap.files };
        recordAndSend(200, { ok: true, sandbox: publicSandbox(target) });
        return;
      }

      // DELETE /api/v1/saved-snapshots/:name
      const retireMatch = /^\/api\/v1\/saved-snapshots\/([^/]+)$/.exec(path);
      if (method === "DELETE" && retireMatch) {
        const snapName = decodeURIComponent(retireMatch[1]!);
        const snap = savedSnapshots.get(snapName);
        if (!snap) {
          recordAndSend(404, { error: "snapshot_absent", message: `saved snapshot ${snapName} not found` });
          return;
        }
        savedSnapshots.delete(snapName);
        revision++;
        recordAndSend(200, { ok: true, type: "snapshot.saved.deleted", name: snapName, status: "deleted" });
        return;
      }

      send(404, { error: "not_found", message: `no route for ${method} ${path}` });
    });
  });

  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    baseUrl: `https://127.0.0.1:${actualPort}/api/v1`,
    token,
    caPath,
    seedSandbox(seed) {
      revision++;
      const id = seed.id ?? `bx_seed_${(nextSandboxNum++).toString(36).padStart(4, "0")}`;
      if (seed.state === "archiving" && options?.archivingReads !== undefined) archivingReadsLeft.set(id, options.archivingReads);
      sandboxes.set(id, {
        id,
        name: seed.name,
        state: seed.state ?? "stopped",
        generation: revision,
        type: "default",
        memory_mib: 8192,
        labels: { ...(seed.labels ?? {}) },
        created_at: new Date().toISOString(),
        files: {},
      });
    },
    seedSavedSnapshot(seed) {
      revision++;
      savedSnapshots.set(seed.name, {
        name: seed.name,
        status: seed.status ?? "ready",
        sourceSandboxId: seed.sourceSandboxId ?? "bx_preseeded",
        sandbox_name: seed.sandbox_name ?? "preseeded-box",
        snapshotId: `00000000-0000-4000-8000-${String(nextSnapNum++).padStart(12, "0")}`,
        type: seed.type ?? "large",
        createdAt: new Date().toISOString(),
        files: { ...(seed.files ?? {}) },
      });
    },
    getSandbox(nameOrId) {
      return sandboxes.get(nameOrId) ?? findByName(nameOrId);
    },
    requests: () => seen.slice(),
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

if (import.meta.main) {
  const dir = process.argv[2] ?? "/tmp/forge-mock-boat";
  const port = Number(process.argv[3] ?? "47102");
  const running = await startMockBoat(dir, port);
  writeFileSync(join(dir, "address"), running.baseUrl + "\n");
  process.stderr.write(`mock-boat listening on ${running.baseUrl}\n`);
  process.on("SIGTERM", () => {
    void running.close().then(() => process.exit(0));
  });
}
