/**
 * Realistic local HTTPS stand-in for Fly.io Stateful Sprites (`api.sprites.dev`)
 * built on `createMockCloudServer` + `portableShellExec`.
 */
import {
  createMockCloudServer,
  portableShellExec,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export interface MockSprite {
  id: string;
  name: string;
  status: "running" | "stopped" | "cold";
  url: string;
  config: { cpus: number; memory_mb: number; storage_gb?: number; region?: string };
  generation: number;
  metadata: Record<string, string>;
}

export interface MockSpriteCheckpoint {
  id: string;
  sprite: string;
  status: "ready";
  comment?: string;
}

export interface MockFlySpritesOptions {
  disableOperationsLedger?: boolean;
  disableAccountEndpoint?: boolean;
  accountId?: string;
  omitFromList?: boolean;
  initialState?: "running" | "stopped" | "cold";
  execReadyFailures?: number;
}

export interface RunningMockFlySprites {
  baseUrl: string;
  token: string;
  caPath: string;
  readonly requests: Array<{ method: string; path: string; status?: number }>;
  seedSprite(seed: {
    id?: string;
    name: string;
    status?: "running" | "stopped" | "cold";
    generation?: number;
    metadata?: Record<string, string>;
  }): MockSprite;
  getSprite(name: string): MockSprite | undefined;
  listSprites(): MockSprite[];
  setOmitFromList(omit: boolean): void;
  deleteSpriteExternally(name: string): void;
  close(): Promise<void>;
}

export async function startMockFlySprites(
  certDir: string,
  port = 0,
  options?: MockFlySpritesOptions,
): Promise<RunningMockFlySprites> {
  const sprites = new Map<string, MockSprite>();
  const checkpoints = new Map<string, MockSpriteCheckpoint>();
  let execReadyFailuresLeft = options?.execReadyFailures ?? 0;

  const srv = await createMockCloudServer({
    certDir,
    port,
    caCommonName: "Forge Mock Fly Sprites CA",
    auth: { kind: "bearer", tokenPrefix: "sprites_mock_" },
    operationsPrefix: "/v1/operations/",
    disableOperationsLedger: options?.disableOperationsLedger,
    omitFromList: options?.omitFromList,
    async handler(ctx) {
      const { method, path, jsonBody } = ctx;

      if (method === "GET" && path === "/v1/account") {
        if (options?.disableAccountEndpoint) {
          return ctx.send(404, { error: "not found" });
        }
        return ctx.send(200, { org_slug: options?.accountId ?? "fly-sprites-mock-org" });
      }

      if (method === "GET" && path === "/v1/sprites") {
        return ctx.send(200, { sprites: ctx.omitFromList ? [] : [...sprites.values()] });
      }

      if (method === "POST" && path === "/v1/sprites") {
        if (ctx.replayOp()) return;
        const rawMeta = (jsonBody.metadata ?? {}) as Record<string, string>;
        const name = String(jsonBody.name ?? `sprite-${ctx.nextSeq()}`);
        if (sprites.has(name)) {
          return ctx.send(409, { error: `sprite ${name} already exists` });
        }
        const ckptId = typeof jsonBody.checkpoint_id === "string" ? jsonBody.checkpoint_id : jsonBody.source?.checkpoint_id;
        if (ckptId && !checkpoints.has(ckptId)) {
          return ctx.send(404, { error: `checkpoint ${ckptId} not found` });
        }
        const id = `sp-${ctx.nextSeq()}`;
        const gen = ctx.bumpRevision();
        const cfg = (jsonBody.config ?? {}) as MockSprite["config"];
        const sprite: MockSprite = {
          id,
          name,
          status: options?.initialState ?? "stopped",
          url: `https://${name}.sprites.app`,
          config: {
            cpus: typeof cfg.cpus === "number" ? cfg.cpus : 2,
            memory_mb: typeof cfg.memory_mb === "number" ? cfg.memory_mb : 2048,
            ...(cfg.storage_gb !== undefined ? { storage_gb: cfg.storage_gb } : {}),
            ...(cfg.region !== undefined ? { region: cfg.region } : {}),
          },
          generation: gen,
          metadata: { ...rawMeta },
        };
        sprites.set(name, sprite);
        ctx.recordOp({ method: "POST", path: "/v1/sprites", status: 200, response: { ...sprite } });
        return ctx.send(201, { sprite });
      }

      const spMatch = path.match(/^\/v1\/sprites\/([^/]+)(?:\/(.*))?$/);
      if (spMatch) {
        const name = decodeURIComponent(spMatch[1]!);
        const sub = spMatch[2] ?? "";
        const sprite = sprites.get(name);

        if (method === "GET" && sub === "") {
          return sprite ? ctx.send(200, sprite) : ctx.send(404, { error: "sprite not found" });
        }
        if (method === "DELETE" && sub === "") {
          if (ctx.replayOp()) return;
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          sprites.delete(name);
          ctx.bumpRevision();
          ctx.recordOp({ method: "DELETE", path: `/v1/sprites/${name}`, status: 200, response: { ...sprite } });
          return ctx.send(200, sprite);
        }
        if (method === "POST" && (sub === "start" || sub === "stop")) {
          if (ctx.replayOp(undefined, (prev) => ({ body: (prev.response as { sprite: MockSprite }).sprite }))) return;
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          const want = sub === "start" ? "running" : "stopped";
          const changed = sprite.status !== want;
          sprite.status = want;
          if (changed) sprite.generation++;
          ctx.bumpRevision();
          ctx.recordOp({
            method: "POST",
            path: `/v1/sprites/${name}/${sub}`,
            status: 200,
            response: { sprite: { ...sprite }, changed },
          });
          return ctx.send(200, sprite);
        }
        if (method === "POST" && sub === "exec") {
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          if (sprite.status !== "running") {
            return ctx.send(409, { error: `sprite ${name} is not running (${sprite.status})` });
          }
          const cmdArgv: string[] = Array.isArray(jsonBody.cmd)
            ? jsonBody.cmd.map((v: unknown) => String(v))
            : ["sh", "-c", String(jsonBody.command ?? "")];
          const shellScript = cmdArgv[0] === "sh" && cmdArgv[1] === "-c" ? (cmdArgv[2] ?? "") : cmdArgv.join(" ");
          if ((shellScript.trim() === "/bin/true" || shellScript.trim() === "true") && execReadyFailuresLeft > 0) {
            execReadyFailuresLeft--;
            return ctx.send(503, { error: "sprite is waking up, not ready yet" });
          }
          const res = await portableShellExec(cmdArgv);
          return ctx.send(200, {
            exit_code: res.exitCode,
            stdout: res.stdout,
            stderr: res.stderr,
          });
        }
        if (method === "GET" && sub === "checkpoints") {
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          const list = [...checkpoints.values()].filter((c) => c.sprite === name);
          return ctx.send(200, { checkpoints: list });
        }
        if (method === "POST" && sub === "checkpoints") {
          if (ctx.replayOp()) return;
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          const ckptId = `chk-${ctx.nextSeq()}`;
          const ckpt: MockSpriteCheckpoint = {
            id: ckptId,
            sprite: name,
            status: "ready",
            ...(typeof jsonBody.comment === "string" ? { comment: jsonBody.comment } : {}),
          };
          checkpoints.set(ckptId, ckpt);
          ctx.bumpRevision();
          ctx.recordOp({
            method: "POST",
            path: `/v1/sprites/${name}/checkpoints`,
            status: 200,
            response: { capture: ckptId, checkpoint: ckpt, sprite: { ...sprite } },
          });
          return ctx.send(201, { checkpoint: ckpt });
        }

        const restoreMatch = sub.match(/^checkpoints\/([^/]+)\/restore$/);
        if (method === "POST" && restoreMatch) {
          if (ctx.replayOp()) return;
          if (!sprite) return ctx.send(404, { error: "sprite not found" });
          const ckptId = decodeURIComponent(restoreMatch[1]!);
          const ckpt = checkpoints.get(ckptId);
          if (!ckpt) return ctx.send(404, { error: `checkpoint ${ckptId} not found` });
          sprite.status = jsonBody.desired_state === "running" ? "running" : "stopped";
          const nextMetaGen = Number(jsonBody.metadata?.["sw.generation"] ?? 0) || sprite.generation + 1;
          sprite.generation = Math.max(sprite.generation + 1, nextMetaGen);
          if (jsonBody.metadata && typeof jsonBody.metadata === "object") {
            sprite.metadata = { ...sprite.metadata, ...jsonBody.metadata };
          }
          ctx.bumpRevision();
          ctx.recordOp({
            method: "POST",
            path: `/v1/sprites/${name}/checkpoints/${ckptId}/restore`,
            status: 200,
            response: { ...sprite },
          });
          return ctx.send(200, { sprite });
        }

        const delCkptMatch = sub.match(/^checkpoints\/([^/]+)$/);
        if (method === "DELETE" && delCkptMatch) {
          if (ctx.replayOp()) return;
          const ckptId = decodeURIComponent(delCkptMatch[1]!);
          const ckpt = checkpoints.get(ckptId);
          if (!ckpt) return ctx.send(404, { error: `checkpoint ${ckptId} not found` });
          checkpoints.delete(ckptId);
          ctx.bumpRevision();
          ctx.recordOp({
            method: "DELETE",
            path: `/v1/sprites/${name}/checkpoints/${ckptId}`,
            status: 200,
            response: ckpt,
          });
          return ctx.send(200, ckpt);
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
      const id = seed.id ?? `sp-seed-${srv.nextSeq()}`;
      const gen = seed.generation ?? srv.bumpRevision();
      const sprite: MockSprite = {
        id,
        name: seed.name,
        status: seed.status ?? "stopped",
        url: `https://${seed.name}.sprites.app`,
        config: { cpus: 2, memory_mb: 2048 },
        generation: gen,
        metadata: { ...(seed.metadata ?? {}) },
      };
      sprites.set(seed.name, sprite);
      return sprite;
    },
    getSprite: (name) => sprites.get(name),
    listSprites: () => [...sprites.values()],
    setOmitFromList: (omit) => srv.setOmitFromList(omit),
    deleteSpriteExternally: (name) => {
      sprites.delete(name);
    },
    close: () => srv.close(),
  };
}
