import { Database } from "bun:sqlite";
import { randomBytes } from "node:crypto";
import { chmodSync, lstatSync, realpathSync, unlinkSync } from "node:fs";
import { dirname, isAbsolute, normalize } from "node:path";
import { GUEST_HOME, INPUT_BYTES, MAX_RUN_MS, type Command, type Create, type Effect, type TargetChange } from "../src/protocol.ts";
import { Libpod } from "./libpod.ts";
import { Rejected, Runtime, UNSUPPORTED } from "./runtime.ts";

process.umask(0o077);
const [directory, instance, nativeSocket] = process.argv.slice(2);
const uid = process.getuid?.();
if (process.platform !== "linux" || process.arch !== "x64" || uid === 0 || !directory || !isAbsolute(directory) ||
    !nativeSocket || !isAbsolute(nativeSocket) || !instance || !/^[a-zA-Z0-9_-]{1,128}$/.test(instance)) {
  throw new Error("usage on unprivileged x86-64 Linux: bun bridge/main.ts /private/bridge-dir instance-id /private/podman.sock");
}

function privatePath(path: string) {
  const stat = lstatSync(path);
  if (realpathSync(path) !== path || stat.uid !== uid || (stat.mode & 0o077) !== 0) {
    throw new Error(`expected a private, canonical path owned by this user: ${path}`);
  }
  return stat;
}

if (!privatePath(directory).isDirectory() || !privatePath(dirname(nativeSocket)).isDirectory() ||
    !privatePath(nativeSocket).isSocket()) {
  throw new Error("Podman requires private bridge and runtime directories and a private native Unix socket");
}
const socket = `${directory}/podman-bridge.sock`;
if (socket === nativeSocket || Buffer.byteLength(socket) > 100 || Buffer.byteLength(nativeSocket) > 100) throw new Error("invalid bridge socket path");

// Keep the bridge and its generation checks single-writer across provider restarts.
const lock = new Database(`${directory}/bridge-lock.sqlite`);
lock.exec("PRAGMA busy_timeout = 0; BEGIN EXCLUSIVE");
lock.exec("CREATE TABLE IF NOT EXISTS instance (id TEXT NOT NULL, socket TEXT NOT NULL, owner TEXT NOT NULL)");
const registered = lock.query("SELECT * FROM instance").get() as {id: string; socket: string; owner: string} | null;
if (registered && (registered.id !== instance || registered.socket !== nativeSocket)) {
  throw new Error("this bridge directory belongs to another instance or native socket");
}
const owner = registered?.owner ?? randomBytes(16).toString("hex");
if (!registered) {
  lock.run("INSERT INTO instance (id, socket, owner) VALUES (?, ?, ?)", [instance, nativeSocket, owner]);
  lock.exec("COMMIT; PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE");
}

const existing = lstatSync(socket, {throwIfNoEntry: false});
if (existing) {
  if (!existing.isSocket() || existing.uid !== uid) throw new Error("refusing to replace a foreign path");
  unlinkSync(socket);
}
const podman = new Libpod(nativeSocket);
const runtime = new Runtime(new Database(`${directory}/effects.sqlite`), owner, podman);
let queue = Promise.resolve();
let queued = 0;
const KEY = /^[a-f0-9]{32}$/;
const FINGERPRINT = /^sha256:[a-f0-9]{64}$/;
const ENV = /^[A-Za-z_][A-Za-z_0-9]*$/;

function invalid(): never {
  throw new Rejected(400, UNSUPPORTED, "invalid Podman bridge request");
}

function target(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 128;
}

function strings(value: unknown): value is Record<string, string> {
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.values(value).every((part) => typeof part === "string" && !part.includes("\0"));
}

function validateEffect(body: Effect) {
  if (!body || typeof body.key !== "string" || !KEY.test(body.key) ||
      typeof body.fingerprint !== "string" || !FINGERPRINT.test(body.fingerprint) || !target(body.target) ||
      !["allocate", "delete", "start", "stop"].includes(body.verb)) invalid();
}

function validateChange(body: Create | TargetChange) {
  validateEffect(body);
  if (body.verb === "allocate") {
    if (!strings(body.metadata) || Buffer.byteLength(JSON.stringify(body.metadata)) > 2048) invalid();
  } else if ((body.verb === "delete" || body.generation !== undefined) &&
      (!Number.isSafeInteger(body.generation) || body.generation! < 1)) invalid();
}

function validateCommand(body: Command) {
  if (!body || typeof body.key !== "string" || !KEY.test(body.key) || !target(body.target) ||
      !Array.isArray(body.argv) || !body.argv[0] ||
      !body.argv.every((arg) => typeof arg === "string" && !arg.includes("\0")) ||
      typeof body.cwd !== "string" || body.cwd.includes("\0") || normalize(body.cwd) !== body.cwd ||
      (body.cwd !== GUEST_HOME && !body.cwd.startsWith(`${GUEST_HOME}/`)) ||
      !Number.isInteger(body.timeout_ms) || body.timeout_ms < 100 || body.timeout_ms > MAX_RUN_MS ||
      !strings(body.env) || !Object.keys(body.env).every((key) => ENV.test(key)) ||
      Buffer.byteLength(JSON.stringify([body.argv, body.env])) > 32 * 1024 ||
      (body.stdin !== undefined && (typeof body.stdin !== "string" ||
        Buffer.byteLength(body.stdin, "base64") > INPUT_BYTES))) invalid();
}

const server = Bun.serve({
  unix: socket,
  maxRequestBodySize: 768 * 1024,
  fetch(request) {
    this.timeout(request, 120);
    if (request.headers.get("X-Sw-Podman-Instance") !== instance) {
      return Response.json({reason: "SW_PROVIDER_CONFIGURATION", message: "wrong Podman bridge instance"}, {status: 403});
    }
    const pathname = new URL(request.url).pathname;
    if (request.method === "GET" && pathname === "/v1/ready") {
      return podman.readiness().then(
        () => Response.json({holds: true, detail: "private rootless Libpod and pinned image are available"}),
        (error: Error) => Response.json({holds: false, detail: error.message}),
      );
    }
    if (queued >= 8) {
      return Response.json({reason: "SW_PROVIDER_FAILED", message: "Podman bridge is busy"}, {status: 503});
    }
    queued++;
    const response = queue.then(async () => {
      if (request.method === "GET" && pathname === "/v1/containers") return Response.json(await runtime.list());
      if (request.method === "POST") {
        switch (pathname) {
          case "/v1/effects": {
            const change = await request.json() as Create | TargetChange;
            validateChange(change);
            return Response.json(await runtime.apply(change));
          }
          case "/v1/lookup": {
            const effect = await request.json() as Effect;
            validateEffect(effect);
            return Response.json(await runtime.lookup(effect));
          }
          case "/v1/run": {
            const command = await request.json() as Command;
            validateCommand(command);
            return Response.json(await runtime.run(command));
          }
        }
      }
      return Response.json({reason: UNSUPPORTED, message: "Podman bridge route unavailable"}, {status: 404});
    }).catch((error: unknown) => {
      if (error instanceof Rejected) {
        return Response.json({reason: error.reason, message: error.message, constraint: error.constraint},
          {status: error.status});
      }
      console.error("Podman bridge:", error);
      return Response.json({reason: "SW_PROVIDER_FAILED", message: "Libpod did not confirm the requested operation"},
        {status: 502});
    }).finally(() => queued--);
    queue = response.then(() => {});
    return response;
  },
});
chmodSync(socket, 0o600);
console.log(`Podman bridge for ${instance} listening on ${socket}`);
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, async () => {
    await server.stop(false);
    await queue;
    lock.close();
    process.exit(0);
  });
}
