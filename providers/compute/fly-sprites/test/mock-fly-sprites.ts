/**
 * Realistic local HTTPS stand-in for Fly.io Stateful Sprites (`api.sprites.dev` `/v1`)
 * built on `createMockCloudServer` + `portableShellExec`.
 *
 * Implements the exact Fly Sprites `/v1` OpenAPI wire protocol:
 * - `labels: string[]` (NOT `metadata` object) on `POST /v1/sprites` and `PUT /v1/sprites/{name}`
 * - Cursor-paginated `GET /v1/sprites?max_results=...&continuation_token=...`
 * - Binary-multiplexed `POST /v1/sprites/{name}/exec` (`application/octet-stream`, StreamID 1/2/3)
 * - Streaming `application/x-ndjson` on `POST /v1/sprites/{name}/checkpoint` (singular) and
 *   `POST /v1/sprites/{name}/checkpoints/{id}/restore`
 * - No `/start`, `/stop`, `/v1/account`, or `DELETE /checkpoints/{id}` endpoints
 */
import {
  createMockCloudServer,
  portableShellExec,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  SpriteStreamID,
  type SpriteCheckpoint,
  type SpriteRecord,
} from "../src/provider.ts";

export interface MockFlySpritesOptions {
  disableOperationsLedger?: boolean;
  orgSlug?: string | null;
  runningLimit?: number | null;
  warmLimit?: number | null;
  omitFromList?: boolean;
  initialState?: "cold" | "warm" | "running" | "suspended" | "error";
  defaultPageSize?: number;
  execReadyFailures?: number;
  execChunkBytes?: number;
  urlAuth?: "sprite" | "public";
  omitUrl?: boolean;
}

export interface RunningMockFlySprites {
  baseUrl: string;
  token: string;
  caPath: string;
  readonly requests: Array<{ method: string; path: string; status?: number }>;
  seedSprite(seed: {
    id?: string;
    name: string;
    status?: "cold" | "warm" | "running" | "suspended" | "error";
    error?: string | null;
    url?: string | null;
    url_settings?: { auth: "sprite" | "public" };
    labels?: string[];
    created_at?: string;
  }): SpriteRecord;
  setSpriteStatus(name: string, status: "cold" | "warm" | "running" | "suspended" | "error", error?: string | null): void;
  getSprite(name: string): SpriteRecord | undefined;
  listSprites(): SpriteRecord[];
  listCheckpoints(spriteName: string): SpriteCheckpoint[];
  setOmitFromList(omit: boolean): void;
  deleteSpriteExternally(name: string): void;
  close(): Promise<void>;
}

const ALLOWED_CREATE_KEYS = new Set(["name", "labels", "start", "url_settings", "wait_for_capacity", "runtime"]);
const ALLOWED_UPDATE_KEYS = new Set(["labels", "url_settings"]);

/**
 * Encodes stdout, stderr, and exitCode in Fly Sprites' binary HTTP `/exec` frame format.
 * Splits stdout/stderr into multiple `[0x01/0x02, ...chunk...]` segments when output
 * exceeds `maxChunkBytes` (default 4096), matching real chunked `api.sprites.dev` responses.
 */
export function encodeSpritesExecOutput(
  stdout: Uint8Array,
  stderr: Uint8Array,
  exitCode: number,
  maxChunkBytes = 4096,
): Uint8Array {
  const chunkSize = Math.max(1, maxChunkBytes);
  const parts: Uint8Array[] = [];
  for (let off = 0; off < stdout.byteLength; off += chunkSize) {
    const slice = stdout.subarray(off, Math.min(off + chunkSize, stdout.byteLength));
    const frame = new Uint8Array(1 + slice.byteLength);
    frame[0] = SpriteStreamID.Stdout;
    frame.set(slice, 1);
    parts.push(frame);
  }
  for (let off = 0; off < stderr.byteLength; off += chunkSize) {
    const slice = stderr.subarray(off, Math.min(off + chunkSize, stderr.byteLength));
    const frame = new Uint8Array(1 + slice.byteLength);
    frame[0] = SpriteStreamID.Stderr;
    frame.set(slice, 1);
    parts.push(frame);
  }
  parts.push(new Uint8Array([SpriteStreamID.Exit, exitCode & 0xff]));
  return new Uint8Array(Buffer.concat(parts));
}

export async function startMockFlySprites(
  certDir: string,
  port = 0,
  options?: MockFlySpritesOptions,
): Promise<RunningMockFlySprites> {
  const sprites = new Map<string, SpriteRecord>();
  const checkpointsBySprite = new Map<string, SpriteCheckpoint[]>();
  const checkpointCounter = new Map<string, number>();
  let execReadyFailuresLeft = options?.execReadyFailures ?? 0;
  const baseEpochMs = Date.parse("2026-12-06T00:00:00.000Z");
  const orgSlug = options?.orgSlug === undefined ? "fly-sprites-mock-org" : options.orgSlug;
  const runningLimit = options?.runningLimit === undefined ? 10 : options.runningLimit;
  const warmLimit = options?.warmLimit === undefined ? 10 : options.warmLimit;

  const srv = await createMockCloudServer({
    certDir,
    port,
    caCommonName: "Forge Mock Fly Sprites CA",
    auth: { kind: "bearer", tokenPrefix: "sprites_mock_" },
    operationsPrefix: "/v1/operations/",
    disableOperationsLedger: options?.disableOperationsLedger,
    omitFromList: options?.omitFromList,
    async handler(ctx) {
      const { method, path, query, jsonBody } = ctx;

      if (method === "GET" && path === "/v1/sprites") {
        const allList = ctx.omitFromList ? [] : [...sprites.values()];
        const prefix = query.get("prefix");
        const filtered = prefix ? allList.filter((s) => s.name.startsWith(prefix)) : allList;
        const maxResultsParam = query.get("max_results") ?? query.get("page_size");
        const requestedSize = maxResultsParam !== null ? Math.max(1, Math.min(500, Number(maxResultsParam))) : 50;
        const pageSize = options?.defaultPageSize ? Math.min(requestedSize, options.defaultPageSize) : requestedSize;
        const tokenParam = query.get("continuation_token");
        let startIdx = 0;
        if (tokenParam) {
          try {
            const parsed = JSON.parse(Buffer.from(tokenParam, "base64").toString("utf8")) as { offset?: number };
            if (typeof parsed.offset === "number" && parsed.offset >= 0) startIdx = parsed.offset;
          } catch {
            return ctx.send(400, { error: "invalid continuation_token" });
          }
        }
        const slice = filtered.slice(startIdx, startIdx + pageSize);
        const nextOffset = startIdx + slice.length;
        const hasMore = nextOffset < filtered.length;
        const nextToken = hasMore ? Buffer.from(JSON.stringify({ offset: nextOffset })).toString("base64") : null;
        const running = slice.filter((s) => s.status === "running").length;
        const warm = slice.filter((s) => s.status === "warm").length;
        const suspended = slice.filter((s) => s.status === "suspended").length;
        const cold = slice.length - running - warm - suspended;
        return ctx.send(200, {
          sprites: slice,
          data: slice,
          has_more: hasMore,
          next_continuation_token: nextToken,
          pagination: { has_more: hasMore, next_continuation_token: nextToken },
          running,
          warm,
          suspended,
          cold,
          org: {
            name: orgSlug ?? "",
            running,
            warm,
            cold,
            running_limit: runningLimit,
            warm_limit: warmLimit,
          },
          name: orgSlug,
          running_limit: runningLimit,
          warm_limit: warmLimit,
        });
      }

      if (method === "POST" && path === "/v1/sprites") {
        if (ctx.replayOp()) return;
        for (const k of Object.keys(jsonBody)) {
          if (!ALLOWED_CREATE_KEYS.has(k)) {
            return ctx.send(400, { error: `unknown CreateSpriteRequest field ${k}` });
          }
        }
        const name = typeof jsonBody.name === "string" ? jsonBody.name.trim() : "";
        if (!name) {
          return ctx.send(400, { error: "name is required" });
        }
        if (sprites.has(name)) {
          return ctx.send(409, { error: `sprite ${name} already exists` });
        }
        let labels: string[] | undefined;
        if (jsonBody.labels !== undefined) {
          if (!Array.isArray(jsonBody.labels) || !jsonBody.labels.every((x: unknown) => typeof x === "string")) {
            return ctx.send(400, { error: "labels must be string[]" });
          }
          labels = [...jsonBody.labels];
        }
        const start = jsonBody.start === undefined ? true : Boolean(jsonBody.start);
        const id = `sprite-${ctx.nextSeq()}`;
        const rev = ctx.bumpRevision();
        const ts = new Date(baseEpochMs + rev * 1000).toISOString();
        const auth = jsonBody.url_settings?.auth ?? options?.urlAuth ?? "sprite";
        const status = options?.initialState ?? (start ? "running" : "cold");
        const sprite: SpriteRecord = {
          id,
          name,
          organization: orgSlug ?? "default-org",
          url: options?.omitUrl ? null : `https://${name}-mock.sprites.app`,
          url_settings: { auth },
          status,
          ...(labels && labels.length > 0 ? { labels } : {}),
          created_at: ts,
          updated_at: ts,
          version: "v0.0.1-rc48",
          environment_version: "v0.0.1-rc48",
          last_running_at: status === "running" ? ts : null,
          last_warming_at: status === "warm" ? ts : null,
          backend: "sprites_1",
        };
        sprites.set(name, sprite);
        ctx.recordOp({ method: "POST", path: "/v1/sprites", status: 201, response: { ...sprite } });
        return ctx.send(201, sprite);
      }

      const spMatch = path.match(/^\/v1\/sprites\/([^/]+)(?:\/(.*))?$/);
      if (spMatch) {
        const name = decodeURIComponent(spMatch[1]!);
        const sub = spMatch[2] ?? "";
        const sprite = sprites.get(name);

        if (method === "GET" && sub === "") {
          return sprite ? ctx.send(200, sprite) : ctx.send(404, { error: "sprite not found" });
        }
        if (method === "PUT" && sub === "") {
          if (ctx.replayOp()) return;
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          for (const k of Object.keys(jsonBody)) {
            if (!ALLOWED_UPDATE_KEYS.has(k)) {
              return ctx.send(400, { error: `unknown UpdateSpriteRequest field ${k}` });
            }
          }
          if (jsonBody.labels !== undefined) {
            if (!Array.isArray(jsonBody.labels) || !jsonBody.labels.every((x: unknown) => typeof x === "string")) {
              return ctx.send(400, { error: "labels must be string[]" });
            }
            sprite.labels = [...jsonBody.labels];
          }
          if (jsonBody.url_settings && typeof jsonBody.url_settings === "object") {
            sprite.url_settings = { auth: jsonBody.url_settings.auth ?? "sprite" };
          }
          const rev = ctx.bumpRevision();
          sprite.updated_at = new Date(baseEpochMs + rev * 1000).toISOString();
          ctx.recordOp({ method: "PUT", path: `/v1/sprites/${name}`, status: 200, response: { ...sprite } });
          return ctx.send(200, sprite);
        }
        if (method === "DELETE" && sub === "") {
          if (ctx.replayOp()) return;
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          sprites.delete(name);
          checkpointsBySprite.delete(name);
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path: `/v1/sprites/${name}`, status: 204, response: { ...sprite } });
          return ctx.sendRaw(204, new Uint8Array(0), "application/octet-stream");
        }
        if (method === "POST" && sub === "exec") {
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          const cmdArgv = query.getAll("cmd");
          const execPath = query.get("path") ?? cmdArgv[0] ?? "bash";
          const argv = cmdArgv.length > 0 ? cmdArgv : [execPath];
          const dir = query.get("dir") ?? undefined;
          const envPairs = query.getAll("env");
          const env: Record<string, string> = {};
          for (const pair of envPairs) {
            const eq = pair.indexOf("=");
            if (eq > 0) env[pair.slice(0, eq)] = pair.slice(eq + 1);
          }
          const stdinEnabled = query.get("stdin") === "true";
          const stdinBytes = stdinEnabled ? new Uint8Array(ctx.rawBody) : undefined;
          const tailArg = (argv[argv.length - 1] ?? "").trim();
          const isReadyProbe =
            argv[0] === "/bin/true" ||
            argv[0] === "true" ||
            tailArg === "/bin/true" ||
            tailArg === "true";
          if (isReadyProbe && execReadyFailuresLeft > 0) {
            execReadyFailuresLeft--;
            return ctx.send(503, { error: "sprite is waking up, not ready yet" });
          }
          // Auto-wake cold sprite on exec (real Fly Sprites behavior).
          if (sprite.status === "cold" || sprite.status === "suspended") {
            sprite.status = "running";
            sprite.last_running_at = new Date(baseEpochMs + ctx.bumpRevision() * 1000).toISOString();
          }
          // Fast no-op for best-effort `sync` during stop so host disk I/O is not flushed in unit tests.
          if (argv.length === 1 && (argv[0] === "sync" || argv[0] === "/bin/sync")) {
            const framed = encodeSpritesExecOutput(new Uint8Array(0), new Uint8Array(0), 0, options?.execChunkBytes);
            return ctx.sendRaw(200, framed, "application/octet-stream");
          }
          const res = await portableShellExec(argv, {
            stdin: stdinBytes,
            cwd: dir,
            env: Object.keys(env).length > 0 ? env : undefined,
          });
          const framed = encodeSpritesExecOutput(res.stdoutBytes, res.stderrBytes, res.exitCode, options?.execChunkBytes);
          return ctx.sendRaw(200, framed, "application/octet-stream");
        }
        if (method === "POST" && sub === "checkpoint") {
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          const nextNum = (checkpointCounter.get(name) ?? 0) + 1;
          checkpointCounter.set(name, nextNum);
          const ckptId = `v${nextNum}`;
          const rev = ctx.bumpRevision();
          const ts = new Date(baseEpochMs + rev * 1000).toISOString();
          const ckpt: SpriteCheckpoint = {
            id: ckptId,
            create_time: ts,
            is_auto: false,
            ...(typeof jsonBody.comment === "string" && jsonBody.comment ? { comment: jsonBody.comment } : {}),
            health: "",
          };
          const list = checkpointsBySprite.get(name) ?? [];
          list.push(ckpt);
          checkpointsBySprite.set(name, list);
          const ndjson = [
            JSON.stringify({ type: "info", data: "Creating checkpoint...", time: ts }),
            JSON.stringify({ type: "keepalive", time: ts }),
            JSON.stringify({ type: "complete", data: `Checkpoint ${ckptId} created`, time: ts }),
          ].join("\n") + "\n";
          return ctx.sendText(200, ndjson, "application/x-ndjson");
        }
        if (method === "GET" && sub === "checkpoints") {
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          return ctx.send(200, checkpointsBySprite.get(name) ?? []);
        }
        const getCkptMatch = sub.match(/^checkpoints\/([^/]+)$/);
        if (method === "GET" && getCkptMatch) {
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          const ckptId = decodeURIComponent(getCkptMatch[1]!);
          const ckpt = (checkpointsBySprite.get(name) ?? []).find((c) => c.id === ckptId);
          return ckpt ? ctx.send(200, ckpt) : ctx.send(404, { error: `checkpoint ${ckptId} not found` });
        }
        const restoreMatch = sub.match(/^checkpoints\/([^/]+)\/restore$/);
        if (method === "POST" && restoreMatch) {
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          const ckptId = decodeURIComponent(restoreMatch[1]!);
          const ckpt = (checkpointsBySprite.get(name) ?? []).find((c) => c.id === ckptId);
          if (!ckpt) return ctx.send(404, { error: `checkpoint ${ckptId} not found` });
          const rev = ctx.bumpRevision();
          const ts = new Date(baseEpochMs + rev * 1000).toISOString();
          sprite.updated_at = ts;
          const ndjson = [
            JSON.stringify({ type: "info", data: `Restoring checkpoint ${ckptId}...`, time: ts }),
            JSON.stringify({ type: "complete", data: `Restored to ${ckptId}`, time: ts }),
          ].join("\n") + "\n";
          return ctx.sendText(200, ndjson, "application/x-ndjson");
        }
      }
    },
  });

  return {
    baseUrl: srv.baseUrl,
    token: srv.token,
    caPath: srv.caPath!,
    requests: srv.requests,
    seedSprite(seed) {
      const id = seed.id ?? `sprite-seed-${srv.nextSeq()}`;
      const rev = srv.bumpRevision();
      const ts = seed.created_at ?? new Date(baseEpochMs + rev * 1000).toISOString();
      const sprite: SpriteRecord = {
        id,
        name: seed.name,
        organization: orgSlug ?? "default-org",
        url: seed.url !== undefined ? seed.url : `https://${seed.name}-mock.sprites.app`,
        url_settings: seed.url_settings ?? { auth: options?.urlAuth ?? "sprite" },
        status: seed.status ?? "cold",
        ...(seed.error !== undefined ? { error: seed.error } : {}),
        ...(seed.labels && seed.labels.length > 0 ? { labels: [...seed.labels] } : {}),
        created_at: ts,
        updated_at: ts,
        version: "v0.0.1-rc48",
        environment_version: "v0.0.1-rc48",
        last_running_at: null,
        last_warming_at: null,
        backend: "sprites_1",
      };
      sprites.set(seed.name, sprite);
      return sprite;
    },
    setSpriteStatus(name, status, error) {
      const sp = sprites.get(name);
      if (!sp) return;
      sp.status = status;
      if (error !== undefined) sp.error = error;
    },
    getSprite: (name) => sprites.get(name),
    listSprites: () => [...sprites.values()],
    listCheckpoints: (spriteName) => [...(checkpointsBySprite.get(spriteName) ?? [])],
    setOmitFromList: (omit) => srv.setOmitFromList(omit),
    deleteSpriteExternally: (name) => {
      sprites.delete(name);
    },
    close: () => srv.close(),
  };
}
