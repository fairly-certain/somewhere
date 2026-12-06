/**
 * Portable local HTTPS stand-in for the Unikraft Cloud `/v1` API (`{ status, data }` envelope)
 * using `@somewhere/provider-sdk`'s `createMockCloudServer` and `portableShellExec`.
 */
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import {
  createMockCloudServer,
  portableShellExec,
  type MockCloudServer,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import type { UnikraftInstanceRecord, UnikraftSnapshotRecord } from "../src/provider.ts";

export interface MockUnikraftOptions {
  metro?: string;
  disableOperationsLedger?: boolean;
}

export interface RunningMockUnikraft {
  baseUrl: string;
  token: string;
  caPath: string;
  server: MockCloudServer;
  instances: Map<string, UnikraftInstanceRecord>;
  snapshots: Map<string, UnikraftSnapshotRecord>;
  execLog: Array<{ uuid: string; command: string; workingDir?: string }>;
  seedInstance(inst: UnikraftInstanceRecord): void;
  close(): Promise<void>;
}

function parseUuidFromBody(textBody: string): string | undefined {
  if (!textBody.trim()) return undefined;
  try {
    const parsed = JSON.parse(textBody) as unknown;
    if (Array.isArray(parsed)) {
      const first = parsed[0] as { uuid?: unknown } | undefined;
      return typeof first?.uuid === "string" ? first.uuid : undefined;
    }
    if (parsed && typeof parsed === "object") {
      const obj = parsed as { uuid?: unknown };
      return typeof obj.uuid === "string" ? obj.uuid : undefined;
    }
  } catch {
    // Ignore invalid JSON.
  }
  return undefined;
}

export async function startMockUnikraftCloud(
  certDir: string,
  port = 0,
  options?: MockUnikraftOptions,
): Promise<RunningMockUnikraft> {
  const metro = options?.metro ?? "fra0";
  const instances = new Map<string, UnikraftInstanceRecord>();
  const homes = new Map<string, string>();
  const snapshots = new Map<string, UnikraftSnapshotRecord>();
  const execLog: RunningMockUnikraft["execLog"] = [];

  const homeFor = (uuid: string): string => {
    let dir = homes.get(uuid);
    if (!dir) {
      dir = join(certDir, `ukc-home-${uuid.replace(/[^a-zA-Z0-9._-]/g, "_")}`);
      mkdirSync(dir, { recursive: true });
      homes.set(uuid, dir);
    }
    return dir;
  };

  const srv = await createMockCloudServer({
    certDir,
    port,
    caCommonName: "Somewhere Mock Unikraft Cloud CA",
    auth: {
      kind: "bearer",
      tokenPrefix: "ukc_mock_",
      unauthorizedBody: { status: "error", message: "invalid UKC_TOKEN" },
    },
    operationsPrefix: "/v1/operations/",
    disableOperationsLedger: options?.disableOperationsLedger,
    async handler(ctx) {
      const { method, path, textBody, jsonBody } = ctx;
      if (!path.startsWith("/v1/")) return;
      const apiPath = path.slice("/v1".length);

      if (method === "GET" && apiPath === "/users/quotas") {
        return ctx.send(200, {
          status: "success",
          data: { quotas: [{ uuid: "acct_ukc_mock", account_id: "acct_ukc_mock" }] },
        });
      }

      if (method === "GET" && apiPath === "/images") {
        return ctx.send(200, {
          status: "success",
          data: { images: [...snapshots.values()] },
        });
      }

      const imgMatch = apiPath.match(/^\/images\/([^/]+)$/);
      if (imgMatch && method === "DELETE") {
        if (ctx.replayOp()) return;
        const id = decodeURIComponent(imgMatch[1]!);
        const snap = snapshots.get(id);
        if (!snap) return ctx.send(404, { status: "error", message: "image not found" });
        snapshots.delete(id);
        ctx.bumpRevision();
        ctx.recordOp({ method: "DELETE", path: apiPath, status: 200, response: snap });
        return ctx.send(200, { status: "success", data: { images: [snap] } });
      }

      if (method === "GET" && apiPath === "/instances") {
        const list = ctx.omitFromList ? [] : [...instances.values()];
        return ctx.send(
          200,
          { status: "success", data: { instances: list } },
          { ETag: `"rev-${ctx.revision}"` },
        );
      }

      if (method === "POST" && apiPath === "/instances") {
        if (ctx.replayOp()) return;
        const name = String(jsonBody.name ?? `ukc-${ctx.nextSeq()}`);
        if ([...instances.values()].some((i) => i.name === name)) {
          return ctx.send(409, { status: "error", message: `instance ${name} already exists` });
        }
        const image = typeof jsonBody.image === "string" ? jsonBody.image : "official/base:latest";
        if (image.startsWith("ukcsnap_") && !snapshots.has(image)) {
          return ctx.send(404, { status: "error", message: `snapshot image ${image} not found` });
        }
        const uuid = `ukc-${ctx.nextSeq()}-${Math.random().toString(16).slice(2, 8)}`;
        const envObj =
          jsonBody.env && typeof jsonBody.env === "object" && !Array.isArray(jsonBody.env)
            ? { ...(jsonBody.env as Record<string, string>) }
            : {};
        let gen = 1;
        if (typeof envObj.SW_FORGE_META === "string") {
          try {
            const m = JSON.parse(envObj.SW_FORGE_META) as Record<string, string>;
            const parsedGen = Number(m["sw.generation"] ?? 0);
            if (parsedGen > 0) gen = parsedGen;
          } catch {
            // ignore
          }
        }
        const rec: UnikraftInstanceRecord = {
          uuid,
          name,
          state: jsonBody.autostart === false ? "stopped" : "running",
          image,
          memory_mb: typeof jsonBody.memory_mb === "number" ? jsonBody.memory_mb : 512,
          vcpus: typeof jsonBody.vcpus === "number" ? jsonBody.vcpus : 1,
          env: envObj,
          generation: gen,
          scale_to_zero: jsonBody.scale_to_zero,
          service_group: {
            uuid: `sg-${uuid}`,
            name: `${name}-sg`,
            domains: [{ fqdn: `${name}.${metro}.kraft.host` }],
          },
          created_at: new Date().toISOString(),
        };
        instances.set(uuid, rec);
        homeFor(uuid);
        ctx.bumpRevision();
        ctx.recordOp({ method: "POST", path: apiPath, status: 201, response: rec });
        return ctx.send(201, { status: "success", data: { instances: [rec] } });
      }

      if (method === "PUT" && (apiPath === "/instances/start" || apiPath === "/instances/stop")) {
        if (ctx.replayOp()) return;
        const uuid = parseUuidFromBody(textBody);
        const inst = uuid ? instances.get(uuid) : undefined;
        if (!inst) return ctx.send(404, { status: "error", message: "instance not found" });
        const wantState = apiPath.endsWith("/start") ? "running" : "stopped";
        const changed = inst.state !== wantState;
        inst.state = wantState;
        if (changed) inst.generation = (inst.generation ?? 1) + 1;
        ctx.bumpRevision();
        ctx.recordOp({
          method: "PUT",
          path: apiPath,
          status: 200,
          response: { instance: { ...inst }, changed },
        });
        return ctx.send(200, { status: "success", data: { instances: [inst] } });
      }

      if (method === "DELETE" && apiPath === "/instances") {
        if (ctx.replayOp()) return;
        const uuid = parseUuidFromBody(textBody);
        const inst = uuid ? instances.get(uuid) : undefined;
        if (!inst) return ctx.send(404, { status: "error", message: "instance not found" });
        instances.delete(inst.uuid);
        ctx.bumpRevision();
        ctx.recordOp({ method: "DELETE", path: apiPath, status: 200, response: inst });
        return ctx.send(200, { status: "success", data: { instances: [inst] } });
      }

      const instMatch = apiPath.match(/^\/instances\/([^/]+)(?:\/(.+))?$/);
      if (!instMatch) return;
      const uuid = decodeURIComponent(instMatch[1]!);
      const sub = instMatch[2] ?? "";
      const inst = instances.get(uuid);

      if (method === "GET" && sub === "") {
        if (!inst) return ctx.send(404, { status: "error", message: "instance not found" });
        return ctx.send(200, { status: "success", data: { instances: [inst] } });
      }
      if (method === "DELETE" && sub === "") {
        if (ctx.replayOp()) return;
        if (!inst) return ctx.send(404, { status: "error", message: "instance not found" });
        instances.delete(uuid);
        ctx.bumpRevision();
        ctx.recordOp({ method: "DELETE", path: apiPath, status: 200, response: inst });
        return ctx.send(200, { status: "success", data: { instances: [inst] } });
      }
      if (method === "POST" && sub === "exec") {
        if (!inst) return ctx.send(404, { status: "error", message: "instance not found" });
        if ((inst.state ?? "").toLowerCase() !== "running") {
          return ctx.send(409, { status: "error", message: `instance ${uuid} is ${inst.state}` });
        }
        const command = String(jsonBody.command ?? "");
        const workingDir = typeof jsonBody.working_dir === "string" ? jsonBody.working_dir : undefined;
        execLog.push({ uuid, command, workingDir });
        const home = homeFor(uuid);
        const env: Record<string, string> = { HOME: home };
        if (jsonBody.env && typeof jsonBody.env === "object" && !Array.isArray(jsonBody.env)) {
          for (const [k, v] of Object.entries(jsonBody.env as Record<string, unknown>)) {
            if (typeof v === "string") env[k] = v;
          }
        }
        const timeoutMs =
          typeof jsonBody.timeout_ms === "number" && jsonBody.timeout_ms > 0
            ? jsonBody.timeout_ms
            : 30_000;
        const ran = await portableShellExec(command, { cwd: home, env, timeoutMs });
        return ctx.send(200, {
          status: "success",
          data: {
            exit_code: ran.exitCode,
            stdout: ran.stdout,
            stderr: ran.stderr,
          },
        });
      }
      if (method === "POST" && sub === "snapshots") {
        if (ctx.replayOp()) return;
        if (!inst) return ctx.send(404, { status: "error", message: "instance not found" });
        const snapId = `ukcsnap_${ctx.nextSeq()}`;
        const snap: UnikraftSnapshotRecord = {
          id: snapId,
          name: typeof jsonBody.name === "string" ? jsonBody.name : snapId,
          image: snapId,
          instance_uuid: uuid,
          status: "ready",
          created_at: new Date().toISOString(),
        };
        snapshots.set(snapId, snap);
        ctx.bumpRevision();
        ctx.recordOp({
          method: "POST",
          path: apiPath,
          status: 201,
          response: { capture: snapId, instance: { ...inst } },
        });
        return ctx.send(201, { status: "success", data: { snapshots: [snap] } });
      }
    },
  });

  return {
    baseUrl: `${srv.baseUrl}/v1`,
    token: srv.token,
    caPath: srv.caPath!,
    server: srv,
    instances,
    snapshots,
    execLog,
    seedInstance(inst: UnikraftInstanceRecord) {
      instances.set(inst.uuid, inst);
      homeFor(inst.uuid);
    },
    close: () => srv.close(),
  };
}
