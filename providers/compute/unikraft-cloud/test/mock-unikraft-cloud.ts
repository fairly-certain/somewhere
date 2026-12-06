/**
 * Portable local HTTPS stand-in for the Unikraft Cloud `/v1` API (`@unikraft/cloud@0.3.0`)
 * and Sandbox Plugin API (`@unikraft/cloud-plugin-sandbox-api`) using `createMockCloudServer`
 * and `portableShellExec`.
 */
import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import {
  createMockCloudServer,
  portableShellExec,
  type MockCloudServer,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import type {
  UnikraftCheckpointRecord,
  UnikraftInstanceRecord,
} from "../src/provider.ts";

export interface MockUnikraftOptions {
  metro?: string;
  disableOperationsLedger?: boolean;
  inlineLogCapBytes?: number;
}

interface MockCommandSession {
  uuid: string;
  instanceUuid: string;
  cmdline: string;
  env: Record<string, string>;
  stdinChunks: Buffer[];
  stdinClosed: boolean;
  exitcode: number | null;
  stdout: Buffer;
  stderr: Buffer;
  finished: Promise<void>;
  triggerRun?: () => void;
}

export interface RunningMockUnikraft {
  baseUrl: string;
  token: string;
  caPath: string;
  server: MockCloudServer;
  instances: Map<string, UnikraftInstanceRecord>;
  checkpoints: Map<string, UnikraftCheckpointRecord>;
  createPayloads: Array<Record<string, unknown>>;
  execLog: Array<{ uuid: string; plugin: string; cmd: string; env?: Record<string, string> }>;
  signaledCommands: Array<{ instanceUuid: string; cmdUuid: string; signal?: unknown }>;
  deletedCommands: Array<{ instanceUuid: string; cmdUuid: string }>;
  seedInstance(inst: UnikraftInstanceRecord): void;
  close(): Promise<void>;
}

export async function startMockUnikraftCloud(
  certDir: string,
  port = 0,
  options?: MockUnikraftOptions,
): Promise<RunningMockUnikraft> {
  const metro = options?.metro ?? "fra";
  const instances = new Map<string, UnikraftInstanceRecord>();
  const homes = new Map<string, string>();
  const checkpoints = new Map<string, UnikraftCheckpointRecord>();
  const checkpointDirs = new Map<string, string>();
  const checkpointMeta = new Map<
    string,
    {
      memory_mb: number;
      vcpus: number;
      image: string;
      plugins?: UnikraftInstanceRecord["plugins"];
      annotations?: Record<string, string>;
      env?: Record<string, string>;
    }
  >();
  const commands = new Map<string, MockCommandSession>();
  const createPayloads: Array<Record<string, unknown>> = [];
  const execLog: RunningMockUnikraft["execLog"] = [];
  const signaledCommands: RunningMockUnikraft["signaledCommands"] = [];
  const deletedCommands: RunningMockUnikraft["deletedCommands"] = [];

  const homeFor = (uuid: string): string => {
    let dir = homes.get(uuid);
    if (!dir) {
      dir = join(certDir, `ukc-home-${uuid.replace(/[^a-zA-Z0-9._-]/g, "_")}`);
      mkdirSync(dir, { recursive: true });
      homes.set(uuid, dir);
    }
    return dir;
  };

  const cpDirFor = (uuid: string): string => {
    let dir = checkpointDirs.get(uuid);
    if (!dir) {
      dir = join(certDir, `ukc-cp-${uuid.replace(/[^a-zA-Z0-9._-]/g, "_")}`);
      mkdirSync(dir, { recursive: true });
      checkpointDirs.set(uuid, dir);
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

      // ---- Checkpoints API: /v1/instances/checkpoints... ----
      if (method === "GET" && apiPath === "/instances/checkpoints") {
        return ctx.send(200, {
          status: "success",
          data: { instances: [...checkpoints.values()] },
        });
      }

      if (method === "POST" && apiPath === "/instances/checkpoints") {
        if (ctx.replayOp()) return;
        let items: Array<{ from?: { uuid?: string; name?: string }; name?: string }> = [];
        try {
          const parsed = JSON.parse(textBody) as unknown;
          items = Array.isArray(parsed) ? parsed : [parsed as { from?: { uuid?: string; name?: string }; name?: string }];
        } catch {
          return ctx.send(400, { status: "error", message: "invalid JSON body" });
        }
        const item = items[0];
        const srcUuid = item?.from?.uuid;
        const srcName = item?.from?.name;
        const src =
          (srcUuid ? instances.get(srcUuid) : undefined) ??
          (srcName ? [...instances.values()].find((i) => i.name === srcName) : undefined);
        if (!src) {
          return ctx.send(200, {
            status: "error",
            message: "Failed to perform all operations",
            data: { instances: [{ status: "error", error: 8, message: "instance not found" }] },
          });
        }
        const cpUuid = `ukccp-${ctx.nextSeq()}-${Math.random().toString(16).slice(2, 8)}`;
        const cpDir = cpDirFor(cpUuid);
        rmSync(cpDir, { recursive: true, force: true });
        mkdirSync(cpDir, { recursive: true });
        const srcHome = homeFor(src.uuid);
        if (existsSync(srcHome)) {
          cpSync(srcHome, cpDir, { recursive: true });
        }
        const cp: UnikraftCheckpointRecord = {
          status: "success",
          uuid: cpUuid,
          name: typeof item?.name === "string" && item.name ? item.name : cpUuid,
          state: "checkpoint",
          created_at: new Date().toISOString(),
        };
        checkpoints.set(cpUuid, cp);
        checkpointMeta.set(cpUuid, {
          memory_mb: src.memory_mb ?? 2048,
          vcpus: src.vcpus ?? 1,
          image: src.image ?? "debian-slim:latest",
          plugins: src.plugins ? [...src.plugins] : [{ name: "sandbox", image: "plugins/sandbox:latest" }],
          annotations: src.annotations ? { ...src.annotations } : undefined,
          env: src.env ? { ...src.env } : undefined,
        });
        ctx.bumpRevision();
        ctx.recordOp({
          method: "POST",
          path: apiPath,
          status: 200,
          response: { capture: cpUuid, instance: { ...src } },
        });
        return ctx.send(200, { status: "success", data: { instances: [cp] } });
      }

      const cpItemMatch = apiPath.match(/^\/instances\/checkpoints\/([^/]+)$/);
      if (cpItemMatch) {
        const cpUuid = decodeURIComponent(cpItemMatch[1]!);
        const cp = checkpoints.get(cpUuid);
        if (method === "GET") {
          if (!cp) {
            return ctx.send(200, {
              status: "error",
              message: "Failed to perform all operations",
              data: { instances: [{ status: "error", error: 8, message: "checkpoint not found" }] },
            });
          }
          return ctx.send(200, { status: "success", data: { instances: [cp] } });
        }
        if (method === "DELETE") {
          if (ctx.replayOp()) return;
          if (!cp) {
            return ctx.send(404, { status: "error", message: "checkpoint not found" });
          }
          checkpoints.delete(cpUuid);
          checkpointMeta.delete(cpUuid);
          const dir = checkpointDirs.get(cpUuid);
          if (dir) rmSync(dir, { recursive: true, force: true });
          checkpointDirs.delete(cpUuid);
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path: apiPath, status: 200, response: cp });
          return ctx.send(200, { status: "success", data: { instances: [cp] } });
        }
      }

      // ---- Instances collection: GET/POST /v1/instances ----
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
        createPayloads.push({ ...jsonBody });
        const name = String(jsonBody.name ?? `ukc-${ctx.nextSeq()}`);
        if ([...instances.values()].some((i) => i.name === name)) {
          return ctx.send(409, { status: "error", message: `instance ${name} already exists` });
        }

        const checkpointRef = jsonBody.checkpoint as { uuid?: string; name?: string } | undefined;
        let inheritedMeta:
          | {
              memory_mb: number;
              vcpus: number;
              image: string;
              plugins?: UnikraftInstanceRecord["plugins"];
              annotations?: Record<string, string>;
              env?: Record<string, string>;
            }
          | undefined;
        let checkpointUuid: string | undefined;
        if (checkpointRef) {
          // Real Unikraft Cloud rejects plugins, memory_mb, or image alongside checkpoint!
          if (jsonBody.plugins !== undefined) {
            return ctx.send(400, {
              status: "error",
              message: "cannot attach plugins when creating from a checkpoint",
            });
          }
          if (jsonBody.image !== undefined) {
            return ctx.send(400, {
              status: "error",
              message: "checkpoint is mutually exclusive with image",
            });
          }
          checkpointUuid =
            checkpointRef.uuid ??
            [...checkpoints.values()].find((c) => c.name === checkpointRef.name)?.uuid;
          if (!checkpointUuid || !checkpoints.has(checkpointUuid)) {
            return ctx.send(404, { status: "error", message: "checkpoint not found" });
          }
          inheritedMeta = checkpointMeta.get(checkpointUuid);
        }

        const uuid = `ukc-${ctx.nextSeq()}-${Math.random().toString(16).slice(2, 8)}`;
        const reqEnvObj =
          jsonBody.env && typeof jsonBody.env === "object" && !Array.isArray(jsonBody.env)
            ? { ...(jsonBody.env as Record<string, string>) }
            : {};
        const reqAnnotationsObj =
          jsonBody.annotations && typeof jsonBody.annotations === "object" && !Array.isArray(jsonBody.annotations)
            ? { ...(jsonBody.annotations as Record<string, string>) }
            : undefined;
        // Real Unikraft Cloud merges checkpoint annotations & env with request overrides.
        const envObj = checkpointRef ? { ...(inheritedMeta?.env ?? {}), ...reqEnvObj } : reqEnvObj;
        const annotationsObj = checkpointRef
          ? { ...(inheritedMeta?.annotations ?? {}), ...(reqAnnotationsObj ?? {}) }
          : reqAnnotationsObj;
        const plugins = checkpointRef
          ? inheritedMeta?.plugins
          : Array.isArray(jsonBody.plugins)
            ? (jsonBody.plugins as UnikraftInstanceRecord["plugins"])
            : undefined;
        const hasServiceGroup = Boolean(jsonBody.service_group);

        const rec: UnikraftInstanceRecord = {
          status: "success",
          uuid,
          name,
          state: jsonBody.autostart === false ? "stopped" : "running",
          image: checkpointRef
            ? (inheritedMeta?.image ?? "debian-slim:latest")
            : typeof jsonBody.image === "string"
              ? jsonBody.image
              : "debian-slim:latest",
          memory_mb: checkpointRef
            ? (inheritedMeta?.memory_mb ?? 2048)
            : typeof jsonBody.memory_mb === "number"
              ? jsonBody.memory_mb
              : 2048,
          vcpus: checkpointRef
            ? (inheritedMeta?.vcpus ?? 1)
            : typeof jsonBody.vcpus === "number"
              ? jsonBody.vcpus
              : 1,
          env: envObj,
          ...(annotationsObj ? { annotations: annotationsObj } : {}),
          ...(plugins ? { plugins } : {}),
          ...(jsonBody.scale_to_zero ? { scale_to_zero: jsonBody.scale_to_zero } : {}),
          ...(hasServiceGroup
            ? {
                service_group: {
                  uuid: `sg-${uuid}`,
                  name: `${name}-sg`,
                  domains: [{ fqdn: `${name}.${metro}.kraft.host` }],
                },
              }
            : {}),
          created_at: new Date().toISOString(),
        };
        instances.set(uuid, rec);
        const dstHome = homeFor(uuid);
        if (checkpointUuid) {
          const cpDir = checkpointDirs.get(checkpointUuid);
          if (cpDir && existsSync(cpDir)) {
            rmSync(dstHome, { recursive: true, force: true });
            mkdirSync(dstHome, { recursive: true });
            cpSync(cpDir, dstHome, { recursive: true });
          }
        }
        ctx.bumpRevision();
        ctx.recordOp({ method: "POST", path: apiPath, status: 201, response: rec });
        return ctx.send(201, { status: "success", data: { instances: [rec] } });
      }

      // ---- Sandbox Plugin API: /v1/instances/{uuid}/plugins/{pluginName}/commands... ----
      const pluginMatch = apiPath.match(/^\/instances\/([^/]+)\/plugins\/([^/]+)\/commands(?:\/([^/]+)(?:\/(.+))?)?$/);
      if (pluginMatch) {
        const instUuid = decodeURIComponent(pluginMatch[1]!);
        const pluginName = decodeURIComponent(pluginMatch[2]!);
        const cmdUuid = pluginMatch[3] ? decodeURIComponent(pluginMatch[3]) : undefined;
        const cmdSub = pluginMatch[4] ?? "";
        const inst = instances.get(instUuid);
        if (!inst) {
          return ctx.send(404, { status: "error", message: "instance not found" });
        }
        if ((inst.state ?? "").toLowerCase() !== "running") {
          return ctx.send(502, { status: "error", message: `instance ${instUuid} is ${inst.state}` });
        }
        const hasPlugin = inst.plugins?.some((p) => p.name === pluginName) ?? false;
        if (!hasPlugin) {
          return ctx.send(404, { status: "error", message: `plugin ${pluginName} not attached` });
        }

        // GET .../commands (readiness probe & list)
        if (!cmdUuid && method === "GET") {
          const ids = [...commands.values()]
            .filter((c) => c.instanceUuid === instUuid)
            .map((c) => c.uuid);
          return ctx.send(200, { status: "success", data: { commands: ids }, op_time_us: 100 });
        }

        // POST .../commands (start or blocking run)
        if (!cmdUuid && method === "POST") {
          const cmdStr =
            typeof jsonBody.cmd === "string"
              ? jsonBody.cmd
              : Array.isArray(jsonBody.cmd)
                ? (jsonBody.cmd as string[]).join(" ")
                : "";
          const reqEnv: Record<string, string> = {};
          if (jsonBody.env && typeof jsonBody.env === "object" && !Array.isArray(jsonBody.env)) {
            for (const [k, v] of Object.entries(jsonBody.env as Record<string, unknown>)) {
              if (typeof v === "string") reqEnv[k] = v;
            }
          }
          execLog.push({ uuid: instUuid, plugin: pluginName, cmd: cmdStr, env: reqEnv });

          const home = homeFor(instUuid);
          const env = { HOME: home, ...reqEnv };
          const id = `cmd-${ctx.nextSeq()}-${Math.random().toString(16).slice(2, 8)}`;
          const stdinEof = jsonBody.stdin_eof === true || jsonBody.req_timeout_s !== undefined;
          const reqTimeoutS =
            typeof jsonBody.req_timeout_s === "number" && jsonBody.req_timeout_s > 0
              ? jsonBody.req_timeout_s
              : undefined;
          const forget = jsonBody.forget === true;

          if (stdinEof) {
            const timeoutMs = reqTimeoutS ? Math.ceil(reqTimeoutS * 1000) : 30_000;
            const ran = await portableShellExec(cmdStr, { cwd: home, env, timeoutMs });
            const inlineCap = options?.inlineLogCapBytes;
            const inlineOut =
              inlineCap !== undefined && ran.stdoutBytes.byteLength > inlineCap
                ? ran.stdoutBytes.subarray(0, inlineCap)
                : ran.stdoutBytes;
            const inlineErr =
              inlineCap !== undefined && ran.stderrBytes.byteLength > inlineCap
                ? ran.stderrBytes.subarray(0, inlineCap)
                : ran.stderrBytes;
            const stdoutB64 = Buffer.from(inlineOut).toString("base64");
            const stderrB64 = Buffer.from(inlineErr).toString("base64");
            if (!forget) {
              const sess: MockCommandSession = {
                uuid: id,
                instanceUuid: instUuid,
                cmdline: cmdStr,
                env: reqEnv,
                stdinChunks: [],
                stdinClosed: true,
                exitcode: ran.exitCode,
                stdout: Buffer.from(ran.stdoutBytes),
                stderr: Buffer.from(ran.stderrBytes),
                finished: Promise.resolve(),
              };
              commands.set(id, sess);
            }
            return ctx.send(200, {
              status: "success",
              data: {
                uuid: id,
                cmdline: cmdStr,
                cwd: null,
                env: reqEnv,
                pty: false,
                duration_ms: 1,
                exitcode: ran.exitCode,
                capped: false,
                ...(reqTimeoutS !== undefined
                  ? {
                      logs: {
                        stdout: stdoutB64,
                        stderr: stderrB64,
                        stdout_avail: ran.stdoutBytes.byteLength,
                        stderr_avail: ran.stderrBytes.byteLength,
                        stdout_available: ran.stdoutBytes.byteLength,
                        stderr_available: ran.stderrBytes.byteLength,
                        stdout_first: 0,
                        stderr_first: 0,
                      },
                    }
                  : {}),
              },
              op_time_us: 500,
            });
          }

          // Async command awaiting stdin chunks via POST .../stdin
          let triggerRun!: () => void;
          const stdinReady = new Promise<void>((resolve) => {
            triggerRun = resolve;
          });
          const sess: MockCommandSession = {
            uuid: id,
            instanceUuid: instUuid,
            cmdline: cmdStr,
            env: reqEnv,
            stdinChunks: [],
            stdinClosed: false,
            exitcode: null,
            stdout: Buffer.alloc(0),
            stderr: Buffer.alloc(0),
            finished: Promise.resolve(),
            triggerRun,
          };
          sess.finished = stdinReady.then(async () => {
            const stdinBytes = new Uint8Array(Buffer.concat(sess.stdinChunks));
            const ran = await portableShellExec(cmdStr, { cwd: home, env, stdin: stdinBytes, timeoutMs: 30_000 });
            sess.exitcode = ran.exitCode;
            sess.stdout = Buffer.from(ran.stdoutBytes);
            sess.stderr = Buffer.from(ran.stderrBytes);
          });
          commands.set(id, sess);
          return ctx.send(200, {
            status: "success",
            data: {
              uuid: id,
              cmdline: cmdStr,
              cwd: null,
              env: reqEnv,
              pty: false,
              duration_ms: 0,
              exitcode: null,
              capped: false,
            },
            op_time_us: 200,
          });
        }

        const sess = cmdUuid ? commands.get(cmdUuid) : undefined;
        if (!sess || sess.instanceUuid !== instUuid) {
          return ctx.send(404, { status: "error", message: "command not found" });
        }

        if (cmdSub === "stdin" && method === "POST") {
          const chunk = typeof jsonBody.data === "string" ? Buffer.from(jsonBody.data, "base64") : Buffer.alloc(0);
          if (chunk.byteLength > 0) sess.stdinChunks.push(chunk);
          if (jsonBody.eof === true && !sess.stdinClosed) {
            sess.stdinClosed = true;
            sess.triggerRun?.();
          }
          return ctx.send(200, { status: "success", data: null, op_time_us: 50 });
        }

        if (cmdSub === "wait_timeout" && method === "POST") {
          const timeoutS = typeof jsonBody.timeout_s === "number" ? jsonBody.timeout_s : 55;
          let timer: ReturnType<typeof setTimeout> | undefined;
          const completed = await Promise.race([
            sess.finished.then(() => true),
            new Promise<boolean>((resolve) => {
              timer = setTimeout(() => resolve(false), Math.max(10, timeoutS * 1000));
            }),
          ]).finally(() => {
            if (timer) clearTimeout(timer);
          });
          if (!completed) {
            return ctx.send(408, { status: "error", message: "wait timeout elapsed" });
          }
          return ctx.send(200, { status: "success", data: null, op_time_us: 100 });
        }

        if (cmdSub === "" && method === "GET") {
          return ctx.send(200, {
            status: "success",
            data: {
              uuid: sess.uuid,
              cmdline: sess.cmdline,
              cwd: null,
              env: sess.env,
              pty: false,
              duration_ms: 1,
              exitcode: sess.exitcode,
              capped: false,
            },
            op_time_us: 50,
          });
        }

        if (cmdSub === "logs" && method === "GET") {
          return ctx.send(200, {
            status: "success",
            data: {
              stdout: sess.stdout.toString("base64"),
              stderr: sess.stderr.toString("base64"),
              stdout_available: sess.stdout.byteLength,
              stderr_available: sess.stderr.byteLength,
              stdout_first: 0,
              stderr_first: 0,
            },
            op_time_us: 50,
          });
        }

        if (cmdSub === "signal" && method === "POST") {
          signaledCommands.push({ instanceUuid: instUuid, cmdUuid: sess.uuid, signal: jsonBody.signal });
          return ctx.send(200, { status: "success", data: null, op_time_us: 50 });
        }

        if (cmdSub === "" && method === "DELETE") {
          deletedCommands.push({ instanceUuid: instUuid, cmdUuid: sess.uuid });
          commands.delete(sess.uuid);
          return ctx.send(200, { status: "success", data: null, op_time_us: 50 });
        }
      }

      // ---- Single-instance routes: /v1/instances/{uuid}[/start|/stop] ----
      const instMatch = apiPath.match(/^\/instances\/([^/]+)(?:\/(.+))?$/);
      if (!instMatch) return;
      const uuid = decodeURIComponent(instMatch[1]!);
      const sub = instMatch[2] ?? "";
      const inst = instances.get(uuid);

      if (method === "GET" && sub === "") {
        if (!inst) {
          return ctx.send(200, {
            status: "error",
            message: "Failed to perform all operations",
            data: { instances: [{ status: "error", error: 8, message: "instance not found" }] },
          });
        }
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

      if (method === "PUT" && (sub === "start" || sub === "stop")) {
        if (ctx.replayOp()) return;
        if (!inst) return ctx.send(404, { status: "error", message: "instance not found" });
        const wantState = sub === "start" ? "running" : "stopped";
        const previousState = inst.state ?? "stopped";
        const changed = previousState !== wantState;
        inst.state = wantState;
        ctx.bumpRevision();
        ctx.recordOp({
          method: "PUT",
          path: apiPath,
          status: 200,
          response: { instance: { ...inst }, changed },
        });
        return ctx.send(200, {
          status: "success",
          data: {
            instances: [
              {
                status: "success",
                uuid: inst.uuid,
                name: inst.name,
                state: inst.state,
                previous_state: previousState,
              },
            ],
          },
        });
      }
    },
  });

  return {
    baseUrl: srv.baseUrl,
    token: srv.token,
    caPath: srv.caPath!,
    server: srv,
    instances,
    checkpoints,
    createPayloads,
    execLog,
    signaledCommands,
    deletedCommands,
    seedInstance(inst: UnikraftInstanceRecord) {
      instances.set(inst.uuid, inst);
      homeFor(inst.uuid);
    },
    close: () => srv.close(),
  };
}
