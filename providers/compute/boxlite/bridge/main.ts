import { Database } from "bun:sqlite";
import { accessSync, chmodSync, constants, lstatSync, realpathSync, unlinkSync } from "node:fs";
import { isAbsolute } from "node:path";
import { INPUT_BYTES, MAX_RUN_MS, type Command, type Create, type Effect, type TargetChange } from "../src/protocol.ts";
import { Rejected, Runtime } from "./runtime.ts";

process.umask(0o077);
const [directory, instance] = process.argv.slice(2);
if (process.platform !== "linux" || process.arch !== "x64" || !directory || !isAbsolute(directory) ||
    !instance || !/^[a-zA-Z0-9_-]+$/.test(instance) || process.getuid?.() === 0) {
  throw new Error("usage on unprivileged x86-64 Linux: bun bridge/main.ts /absolute/private/directory instance-id");
}
const stat = lstatSync(directory);
if (realpathSync(directory) !== directory || !stat.isDirectory() ||
    stat.uid !== process.getuid?.() || (stat.mode & 0o077) !== 0) {
  throw new Error("BoxLite needs a real private directory owned by the bridge user");
}
accessSync("/dev/kvm", constants.R_OK | constants.W_OK);

const socket = `${directory}/boxlite.sock`;
if (Buffer.byteLength(socket) > 100) throw new Error("BoxLite socket path is too long");

// Keep one bridge in charge of the state directory, including across provider process restarts.
const lock = new Database(`${directory}/bridge-lock.sqlite`);
lock.exec("PRAGMA busy_timeout = 0; BEGIN EXCLUSIVE");
lock.exec("CREATE TABLE IF NOT EXISTS instance (id TEXT NOT NULL)");
const registered = lock.query("SELECT id FROM instance").get() as {id: string} | null;
if (registered?.id !== undefined && registered.id !== instance) {
  throw new Error("a different BoxLite provider instance owns this directory");
}
if (!registered) {
  lock.run("INSERT INTO instance (id) VALUES (?)", [instance]);
  lock.exec("COMMIT; PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE");
} else {
  lock.exec("PRAGMA locking_mode = EXCLUSIVE");
}

const existing = lstatSync(socket, {throwIfNoEntry: false});
if (existing) {
  if (!existing.isSocket() || existing.uid !== stat.uid) throw new Error("refusing to replace a foreign socket path");
  unlinkSync(socket);
}
const runtime = new Runtime(directory);
let queue = Promise.resolve();
let queued = 0;
const KEY = /^[a-f0-9]{32}$/;
const FINGERPRINT = /^sha256:[a-f0-9]{64}$/;
const BAD_REQUEST = "SW_PROVIDER_ACTION_UNSUPPORTED";

function invalid(): never {
  throw new Rejected(400, BAD_REQUEST, "invalid BoxLite bridge request");
}

function validateEffect(body: Effect) {
  if (!body || !KEY.test(body.key) || !FINGERPRINT.test(body.fingerprint) ||
    typeof body.target !== "string" || body.target.length > 128 ||
    !["allocate", "delete", "start", "stop"].includes(body.verb)) invalid();
}

function validateChange(body: Create | TargetChange) {
  validateEffect(body);
  if (body.verb === "allocate") {
    if (!body.metadata || typeof body.metadata !== "object" || Array.isArray(body.metadata) ||
        Object.values(body.metadata).some((value) => typeof value !== "string") ||
        Buffer.byteLength(JSON.stringify(body.metadata)) > 2048) invalid();
  } else if ((body.verb === "delete" || body.generation !== undefined) &&
      !Number.isSafeInteger(body.generation)) invalid();
}

function validateCommand(body: Command) {
  if (!body || !KEY.test(body.key) || typeof body.target !== "string" ||
      !Array.isArray(body.argv) || !body.argv.length || !body.argv.every((arg) => typeof arg === "string") ||
      typeof body.cwd !== "string" || !body.cwd.startsWith("/root") ||
      !Number.isInteger(body.timeout_ms) || body.timeout_ms < 100 || body.timeout_ms > MAX_RUN_MS ||
      !body.env || typeof body.env !== "object" || Array.isArray(body.env) ||
      Object.values(body.env).some((value) => typeof value !== "string") ||
      (body.stdin !== undefined && (typeof body.stdin !== "string" ||
        Buffer.byteLength(body.stdin, "base64") > INPUT_BYTES))) invalid();
}

const server = Bun.serve({
  unix: socket,
  maxRequestBodySize: 768 * 1024,
  fetch(request) {
    this.timeout(request, 120);
    if (request.headers.get("X-Sw-BoxLite-Instance") !== instance) {
      return Response.json({reason: "SW_PROVIDER_CONFIGURATION", message: "wrong BoxLite bridge instance"},
        {status: 403});
    }
    const pathname = new URL(request.url).pathname;
    if (request.method === "GET" && pathname === "/v1/ready") {
      return Response.json({holds: true, detail: "private BoxLite runtime and KVM device are available"});
    }
    if (queued >= 16) {
      return Response.json({reason: BAD_REQUEST, message: "BoxLite bridge is busy"}, {status: 429});
    }
    queued++;
    const response = queue.then(async () => {
      if (request.method === "GET" && pathname === "/v1/boxes") return Response.json(await runtime.list());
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
            return Response.json(await runtime.run(command, command.key));
          }
        }
      }
      return Response.json({reason: BAD_REQUEST, message: "BoxLite bridge route unavailable"}, {status: 404});
    }).catch((error: unknown) => {
      if (error instanceof Rejected) {
        return Response.json({reason: error.reason, message: error.message}, {status: error.status});
      }
      console.error("BoxLite bridge:", error);
      return Response.json({reason: "SW_PROVIDER_FAILED", message: "BoxLite did not confirm the requested operation"},
        {status: 502});
    }).finally(() => queued--);
    queue = response.then(() => {});
    return response;
  },
});
chmodSync(socket, 0o600);
console.log(`BoxLite bridge for ${instance} listening on ${socket}`);
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, async () => {
    await server.stop(false);
    await queue;
    lock.close();
    process.exit(0);
  });
}
