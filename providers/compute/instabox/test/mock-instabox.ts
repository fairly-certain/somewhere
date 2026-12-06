/**
 * Local stand-in for the InstaBox REST API (`api.instabox.sh/v1`): machines with
 * asynchronous Operations, Idempotency-Key replay, X-Confirm-Delete, exec,
 * snapshots, ports and the Free plan's one-machine cap.
 */
import type { InstaboxMachine, InstaboxOperation, InstaboxSnapshot } from "../src/provider.ts";

export interface MockOptions {
  maxMachines?: number;
  tier?: string;
  /** Polls an Operation answers `running` before it succeeds. */
  operationPolls?: number;
}

export interface RunningMock {
  base: string;
  apiKey: string;
  machines: Map<string, InstaboxMachine>;
  snapshots: Map<string, InstaboxSnapshot>;
  execs: Array<{ id: string; cmd?: string; stdin?: string; timeoutSeconds?: number }>;
  seed(m: Partial<InstaboxMachine> & { id: string }): void;
  close(): void;
}

export function startMockInstabox(options: MockOptions = {}): RunningMock {
  const apiKey = "ibk_mock_" + "x".repeat(43);
  const machines = new Map<string, InstaboxMachine>();
  const snapshots = new Map<string, InstaboxSnapshot>();
  const ops = new Map<string, { op: InstaboxOperation; polls: number; finalState: string }>();
  const idem = new Map<string, { status: number; body: unknown; fingerprint: string }>();
  const ports = new Map<string, Array<{ port: number; url: string; access: string }>>();
  const execs: RunningMock["execs"] = [];
  let seq = 1;

  const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
    new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
  const err = (status: number, code: string, message: string) => json(status, { error: { code, message, requestId: "req_mock", retryable: false, operationId: null } });

  const startOp = (machineId: string, type: string, finalState: string): InstaboxOperation => {
    const op: InstaboxOperation = { id: `op_${seq++}`, machineId, type, state: "queued", error: null };
    ops.set(op.id, { op, polls: options.operationPolls ?? 1, finalState });
    return op;
  };

  const withIdem = async (req: Request, path: string, body: string, fn: () => Promise<Response> | Response): Promise<Response> => {
    const key = req.headers.get("idempotency-key");
    if (!key) return fn();
    const fp = `${req.method} ${path} ${body}`;
    const prev = idem.get(key);
    if (prev) {
      if (prev.fingerprint !== fp) return err(409, "idempotency_conflict", "key reused for another request");
      return json(prev.status, prev.body, { "idempotent-replayed": "true" });
    }
    const res = await fn();
    if (res.status < 300) {
      const text = await res.clone().text();
      idem.set(key, { status: res.status, body: text ? JSON.parse(text) : null, fingerprint: fp });
    }
    return res;
  };

  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(req) {
      if (req.headers.get("x-api-key") !== apiKey) return err(401, "invalid_key", "invalid API key");
      const url = new URL(req.url);
      const path = url.pathname;
      const raw = req.method === "GET" || req.method === "DELETE" ? "" : await req.text();
      const body = raw ? JSON.parse(raw) : {};

      if (req.method === "GET" && path === "/v1/me") return json(200, { orgId: "org_mock", org: { id: "org_mock", tier: options.tier ?? "free" } });
      if (req.method === "GET" && path === "/v1/usage") {
        return json(200, {
          machines: machines.size,
          snapshots: snapshots.size,
          limits: { maxMachines: options.maxMachines ?? 1, maxSnapshots: 5, machineSpecs: [{ vcpus: 4, memMiB: 8192, persistentDiskGiB: 20 }] },
          org: { id: "org_mock", tier: options.tier ?? "free" },
        });
      }
      if (req.method === "GET" && path === "/v1/machines") return json(200, { machines: [...machines.values()], nextCursor: null });
      if (req.method === "POST" && path === "/v1/machines") {
        return withIdem(req, path, raw, () => {
          if (machines.size >= (options.maxMachines ?? 1)) return err(403, "permission_denied", "free plan allows one machine");
          if (body.name && [...machines.values()].some((m) => m.name === body.name)) return err(409, "operation_conflict", "name taken");
          const id = `m_${seq++}`;
          if (body.snapshotId && !snapshots.has(body.snapshotId)) return err(404, "not_found", "snapshot not found");
          machines.set(id, {
            id,
            name: body.name ?? `box-${id}`,
            state: "creating",
            revision: 1,
            spec: { vcpus: 4, memMiB: 8192, persistentDiskGiB: 20 },
            metadata: body.metadata ?? {},
            ...(body.snapshotId ? { snapshot: { id: body.snapshotId } } : {}),
            free: true,
          });
          return json(202, startOp(id, "create", "running"));
        });
      }
      if (req.method === "GET" && path.startsWith("/v1/operations/")) {
        const rec = ops.get(decodeURIComponent(path.slice("/v1/operations/".length)));
        if (!rec) return err(404, "not_found", "operation not found");
        if (rec.polls > 0) {
          rec.polls--;
          rec.op.state = "running";
          return json(200, rec.op);
        }
        rec.op.state = "succeeded";
        const m = machines.get(rec.op.machineId);
        if (rec.finalState === "deleted") machines.delete(rec.op.machineId);
        else if (m) m.state = rec.finalState;
        return json(200, { ...rec.op, ...(m && rec.finalState !== "deleted" ? { machine: m } : {}) });
      }
      if (req.method === "GET" && path === "/v1/snapshots") return json(200, { snapshots: [...snapshots.values()] });
      const snap = path.match(/^\/v1\/snapshots\/([^/]+)$/);
      if (snap) {
        const id = decodeURIComponent(snap[1]!);
        const s = snapshots.get(id);
        if (req.method === "GET") return s ? json(200, s) : err(404, "not_found", "snapshot not found");
        if (req.method === "DELETE") {
          return withIdem(req, path, raw, () => {
            if (req.headers.get("x-confirm-delete") !== id) return err(409, "delete_confirmation_required", "confirm");
            if (!s) return err(404, "not_found", "snapshot not found");
            snapshots.delete(id);
            return json(204, null);
          });
        }
      }

      const mm = path.match(/^\/v1\/machines\/([^/]+)(?:\/(.+))?$/);
      if (!mm) return err(404, "not_found", "route not found");
      const id = decodeURIComponent(mm[1]!);
      const sub = mm[2] ?? "";
      const m = machines.get(id) ?? [...machines.values()].find((x) => x.name === id);
      if (!m) return err(404, "not_found", "machine not found");

      if (req.method === "GET" && sub === "") return json(200, m);
      if (req.method === "DELETE" && sub === "") {
        return withIdem(req, path, raw, () => {
          if (req.headers.get("x-confirm-delete") !== m.id) return err(409, "delete_confirmation_required", "confirm");
          m.state = "deleting";
          return json(202, startOp(m.id, "delete", "deleted"));
        });
      }
      if (req.method === "POST" && ["start", "stop", "suspend", "resume", "restore"].includes(sub)) {
        return withIdem(req, path, raw, () => {
          if (sub === "stop" && m.state === "suspended") return err(409, "operation_conflict", "paused");
          if (sub === "restore" && !snapshots.has(body.snapshotId)) return err(404, "not_found", "snapshot not found");
          const final = sub === "suspend" ? "suspended" : sub === "stop" ? "stopped" : sub === "restore" && body.desiredState === "stopped" ? "stopped" : "running";
          m.state = sub === "suspend" ? "suspending" : sub === "stop" ? "stopping" : "starting";
          return json(202, startOp(m.id, sub, final));
        });
      }
      if (req.method === "POST" && sub === "exec") {
        if (m.state !== "running") return err(409, "machine_not_running", "machine is not running");
        execs.push({ id: m.id, cmd: body.cmd, stdin: body.stdin, timeoutSeconds: body.timeoutSeconds });
        // `--norc --noprofile` and the curated env keep ~/.bashrc (sourced under SSH by bash built
        // with SSH_SOURCE_BASHRC), BASH_ENV and SSH detection out of the guest command.
        const proc = Bun.spawnSync(["bash", "--norc", "--noprofile", "-c", body.cmd], {
          stdin: body.stdin !== undefined ? Buffer.from(body.stdin, "utf8") : undefined,
          env: { HOME: process.env.TMPDIR ?? "/tmp", PATH: process.env.PATH ?? "/usr/bin:/bin" },
          stdout: "pipe",
          stderr: "pipe",
        });
        return json(200, { stdout: proc.stdout.toString(), stderr: proc.stderr.toString(), exitCode: proc.exitCode ?? 255, timedOut: false, truncated: false });
      }
      if (req.method === "POST" && sub === "snapshots") {
        return withIdem(req, path, raw, () => {
          if (m.state === "suspended") return err(409, "operation_conflict", "machine is suspended; resume it, then save the snapshot");
          if ([...snapshots.values()].some((s) => s.name === body.name)) return err(409, "operation_conflict", "snapshot name taken");
          const s: InstaboxSnapshot = { id: `sn_${seq++}`, name: body.name, status: m.state === "running" ? "pending" : "ready", sourceMachineId: m.id };
          snapshots.set(s.id, s);
          const answer = { ...s };
          if (s.status === "pending") setTimeout(() => (s.status = "ready"), 5);
          return json(m.state === "running" ? 202 : 201, answer);
        });
      }
      if (sub === "ports") {
        const list = ports.get(m.id) ?? [];
        if (req.method === "GET") return json(200, { enabled: true, ports: list });
        if (req.method === "POST") {
          const existing = list.find((p) => p.port === body.port);
          const p = existing ?? { port: body.port, url: `https://${body.port}-${m.id.slice(2)}.instabox.test`, access: "public" };
          p.access = body.access ?? p.access;
          if (!existing) list.push(p);
          ports.set(m.id, list);
          const token = p.access === "private" && (!existing || body.rotateToken || existing.access !== "private") ? `ibp_tok_${seq++}` : undefined;
          return json(existing ? 200 : 201, { ...p, ...(token ? { token } : {}) });
        }
      }
      return err(404, "not_found", `unhandled ${req.method} ${path}`);
    },
  });

  return {
    base: `http://127.0.0.1:${server.port}`,
    apiKey,
    machines,
    snapshots,
    execs,
    seed(m) {
      machines.set(m.id, { name: m.id, state: "running", metadata: {}, ...m } as InstaboxMachine);
    },
    close: () => server.stop(true),
  };
}
