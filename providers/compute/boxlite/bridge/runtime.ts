import { Database } from "bun:sqlite";
import { JsBoxlite, type Boxlite, type JsBoxInfo } from "@boxlite-ai/boxlite";
import type { Resource } from "../../../../sdk/ts/provider-sdk/src/types.ts";
import {
  BOX_LIMIT,
  CPU_LIMIT,
  IMAGE,
  MEMORY_MIB,
  OUTPUT_BYTES,
  type Command,
  type CommandResult,
  type Create,
  type Effect,
  type Receipt,
  type Reconciliation,
  type TargetChange,
} from "../src/protocol.ts";

const NAME = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
const ID_PREFIX = "res_boxlite_";

export class Rejected extends Error {
  constructor(readonly status: number, readonly reason: string, message: string) {
    super(message);
  }
}

function reject(message: string): never {
  throw new Rejected(400, "SW_PROVIDER_ACTION_UNSUPPORTED", message);
}

function absent(target: string): never {
  throw new Rejected(404, "SW_PROVIDER_TARGET_ABSENT", `no owned BoxLite box named ${target}`);
}

function mapState(info: JsBoxInfo): Resource["state"] {
  const {status} = info.state;
  if (status === "running") return {kind: "running"};
  if (status === "configured" || status === "stopped") return {kind: "stopped"};
  if (status === "paused") return {kind: "paused", native: status};
  if (status === "stopping") return {kind: "moving", native: status};
  return {kind: "broken", native: status};
}

type RuntimeBox = NonNullable<Awaited<ReturnType<Boxlite["get"]>>>;
type JsExecution = Awaited<ReturnType<RuntimeBox["exec"]>>;

type Managed = {
  id: string;
  name: string;
  generation: number;
  observed_state: string;
  metadata: Record<string, string>;
};
type Apply = Create | TargetChange;
type AttemptRow = { request: string; previous: string | null; receipt: string | null };

async function collect(reader: {next(): Promise<string | null>}) {
  const chunks: Buffer[] = [];
  let size = 0;
  let truncated = false;
  for (let part = await reader.next(); part !== null; part = await reader.next()) {
    const accepted = Buffer.from(part.slice(0, OUTPUT_BYTES));
    const remaining = OUTPUT_BYTES - size;
    const chunk = accepted.subarray(0, remaining);
    if (chunk.length > 0) chunks.push(chunk);
    size += chunk.length;
    truncated ||= part.includes("\ufffd") || part.length > OUTPUT_BYTES || accepted.length > remaining;
  }
  return {text: Buffer.concat(chunks).toString("utf8"), truncated};
}

export class Runtime {
  private readonly runtime: Boxlite;
  private readonly db: Database;

  constructor(directory: string) {
    this.runtime = new JsBoxlite({homeDir: `${directory}/boxes`});
    this.db = new Database(`${directory}/effects.sqlite`);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS boxes (
        id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, generation INTEGER NOT NULL,
        observed_state TEXT NOT NULL, metadata TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS names (name TEXT PRIMARY KEY, generation INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS effects (
        key TEXT PRIMARY KEY, target TEXT NOT NULL, request TEXT NOT NULL, previous TEXT, receipt TEXT
      );
      CREATE TABLE IF NOT EXISTS runs (key TEXT PRIMARY KEY);
    `);
  }

  private resource(managed: Managed, info: JsBoxInfo): Resource {
    const state = mapState(info);
    return {
      id: ID_PREFIX + managed.id,
      external_id: managed.id,
      name: managed.name,
      generation: managed.generation,
      state,
      platform: {os: "linux", arch: "amd64"},
      ...(info.memoryMib === undefined ? {} : {memory_mib: info.memoryMib}),
      actions: state.kind === "running" || state.kind === "stopped" ? ["start", "stop"] : [],
      metadata: managed.metadata,
    };
  }

  private observe(managed: Managed, info: JsBoxInfo): Resource {
    const resource = this.resource(managed, info);
    const state = JSON.stringify(resource.state);
    if (state === managed.observed_state) return resource;

    const generation = managed.generation + 1;
    this.db.transaction(() => {
      this.db.run("UPDATE boxes SET generation = ?, observed_state = ? WHERE id = ?", [generation, state, managed.id]);
      this.db.run("UPDATE names SET generation = ? WHERE name = ?", [generation, managed.name]);
    })();
    managed.generation = generation;
    managed.observed_state = state;
    return {...resource, generation};
  }

  private managed(target: string, exact = false): Managed | null {
    const id = target.startsWith(ID_PREFIX) ? target.slice(ID_PREFIX.length) : null;
    const row = (exact
      ? this.db.query("SELECT * FROM boxes WHERE id = ?").get(id)
      : this.db.query("SELECT * FROM boxes WHERE id = ? OR name = ?").get(id, target)
    ) as (Omit<Managed, "metadata"> & {metadata: string}) | null;
    return row && {...row, metadata: JSON.parse(row.metadata)};
  }

  async list() {
    const infos = await this.runtime.listInfo();
    const resources: Resource[] = [];
    for (const info of infos) {
      const owned = this.managed(ID_PREFIX + info.id, true);
      if (owned) resources.push(this.observe(owned, info));
    }
    return resources;
  }

  private attempt(effect: Effect): AttemptRow | null {
    const row = this.db.query("SELECT request, previous, receipt FROM effects WHERE key = ?")
      .get(effect.key) as AttemptRow | null;
    if (row && (JSON.parse(row.request) as Apply).fingerprint !== effect.fingerprint) {
      throw new Rejected(409, "SW_PROVIDER_KEY_CONFLICT", "this attempt key was already used for a different request");
    }
    return row;
  }

  private save(change: Apply, target: string, before?: Resource) {
    const pending = this.db.query("SELECT key FROM effects WHERE target = ? AND receipt IS NULL").get(target);
    if (pending && change.verb !== "delete") {
      throw new Error("another effect for this box has an unresolved outcome");
    }
    this.db.run("INSERT INTO effects (key, target, request, previous) VALUES (?, ?, ?, ?)",
      [change.key, target, JSON.stringify(change), before ? JSON.stringify(before) : null]);
  }

  private finish(key: string, receipt: Receipt, managed?: Managed): Receipt {
    this.db.transaction(() => {
      if (managed) {
        this.db.run("INSERT INTO boxes (id, name, generation, observed_state, metadata) VALUES (?, ?, ?, ?, ?)",
          [managed.id, managed.name, managed.generation, managed.observed_state, JSON.stringify(managed.metadata)]);
        this.db.run(`INSERT INTO names (name, generation) VALUES (?, ?)
          ON CONFLICT(name) DO UPDATE SET generation = excluded.generation`, [managed.name, managed.generation]);
      }
      if (receipt.action === "delete") {
        this.db.run("DELETE FROM boxes WHERE id = ?", [receipt.resource.external_id!]);
        // Exact deletion supersedes uncertain lifecycle changes without erasing their history.
        this.db.run("UPDATE effects SET target = ? WHERE target = ? AND receipt IS NULL AND key != ?",
          [`deleted:${receipt.resource.id}`, receipt.resource.name, key]);
      }
      this.db.run("UPDATE effects SET receipt = ? WHERE key = ?", [JSON.stringify(receipt), key]);
    })();
    return receipt;
  }

  private adopted(change: Create, info: JsBoxInfo) {
    if (info.name !== `sw-${change.key}` || info.image !== IMAGE ||
        info.memoryMib !== change.memory_mib || info.cpus !== change.cpus ||
        info.privileged !== false || info.network?.outbound.mode !== "disabled" ||
        info.network?.inbound.mode !== "disabled") {
      throw new Error("BoxLite returned a box outside the recorded allocation specification");
    }
    const previous = this.db.query("SELECT generation FROM names WHERE name = ?")
      .get(change.target) as {generation: number} | null;
    const managed = {id: info.id, name: change.target, generation: (previous?.generation ?? 0) + 1,
      observed_state: JSON.stringify(mapState(info)), metadata: change.metadata};
    return this.finish(change.key, {
      action: "create", resource: this.resource(managed, info), native: null, repeated: false,
    }, managed);
  }

  private async recover(row: AttemptRow): Promise<Receipt | null> {
    if (row.receipt) return JSON.parse(row.receipt);
    const change = JSON.parse(row.request) as Apply;
    if (change.verb === "allocate") {
      const info = await this.runtime.getInfo(`sw-${change.key}`);
      return info ? this.adopted(change, info) : null;
    }
    const before = JSON.parse(row.previous!) as Resource;
    const info = await this.runtime.getInfo(before.external_id!);
    if (change.verb === "delete") {
      return info ? null : this.finish(change.key, {
        action: "delete", resource: before, native: null, repeated: false,
      });
    }
    if (!info) return null;
    const managed = this.managed(before.id, true);
    if (!managed) return null;
    const current = this.observe(managed, info);
    if (current.state.kind !== (change.verb === "start" ? "running" : "stopped")) return null;
    const changed = before.state.kind !== current.state.kind;
    return this.finish(change.key, {
      action: change.verb, resource: current, native: null, repeated: !changed, changed,
    });
  }

  async lookup(effect: Effect): Promise<Reconciliation> {
    const row = this.attempt(effect);
    if (!row) return {kind: "absent"};
    const receipt = await this.recover(row);
    return receipt ? {kind: "completed", receipt}
      : {kind: "unknown", why: "BoxLite has no confirmed result for the recorded effect"};
  }

  async apply(change: Apply): Promise<Receipt> {
    const existing = this.attempt(change);
    if (existing) {
      const receipt = await this.recover(existing);
      if (receipt) return {...receipt, repeated: true, ...("changed" in receipt ? {changed: false} : {})};
      // A retry can only create the same unique native name. The embedded runtime
      // has no previous bridge process still able to commit a conflicting create.
      if (change.verb === "allocate") return this.createNative(JSON.parse(existing.request) as Create);
      throw new Error("BoxLite has no confirmed result for the recorded effect");
    }
    if (change.verb === "allocate") return this.allocate(change);
    return this.changeBox(change);
  }

  private async allocate(change: Create) {
    if (!NAME.test(change.target) || change.target.startsWith(ID_PREFIX)) reject("invalid BoxLite machine name");
    if (!Number.isInteger(change.cpus) || change.cpus < 1 || change.cpus > CPU_LIMIT ||
        !Number.isInteger(change.memory_mib) || change.memory_mib < 128 || change.memory_mib > MEMORY_MIB) {
      reject(`BoxLite needs 1–${CPU_LIMIT} vCPUs and 128–${MEMORY_MIB} MiB in whole units`);
    }
    if (this.managed(change.target)) {
      throw new Rejected(409, "SW_PROVIDER_RESOURCE_EXISTS", `BoxLite machine ${change.target} already exists`);
    }
    const {count} = this.db.query(`
      SELECT (SELECT count(*) FROM boxes) +
        (SELECT count(*) FROM effects WHERE receipt IS NULL AND previous IS NULL) AS count
    `).get() as {count: number};
    if (count >= BOX_LIMIT) reject(`this BoxLite instance already has ${BOX_LIMIT} boxes or pending allocations`);

    this.save(change, change.target);
    return this.createNative(change);
  }

  private async createNative(change: Create) {
    const box = await this.runtime.create({
      image: IMAGE,
      cpus: change.cpus,
      memoryMib: change.memory_mib,
      diskSizeGb: 1,
      detach: true,
      security: {jailerEnabled: true, seccompEnabled: true},
      network: {outbound: {mode: "disabled"}, inbound: {mode: "disabled"}},
      entrypoint: ["/bin/sleep"], cmd: ["2147483647"],
    }, `sw-${change.key}`);
    return this.adopted(change, await box.info());
  }

  private async changeBox(change: TargetChange) {
    const managed = this.managed(change.target, change.verb === "delete");
    if (!managed) return absent(change.target);
    const info = await this.runtime.getInfo(managed.id);
    if (!info) return absent(change.target);
    const before = this.observe(managed, info);
    if (change.generation !== undefined && change.generation !== before.generation) {
      throw new Rejected(409, "SW_PROVIDER_TARGET_CHANGED", "the supplied BoxLite generation is stale");
    }
    if (change.verb === "delete" && (before.state.kind === "running" || before.state.kind === "paused" ||
        before.state.kind === "moving")) reject(`cannot delete a BoxLite box in the ${before.state.kind} state`);
    if (change.verb !== "delete" && before.state.kind !== "running" && before.state.kind !== "stopped") {
      reject(`cannot ${change.verb} a BoxLite box in the ${before.state.kind} state`);
    }
    this.save(change, managed.name, before);
    if (change.verb === "delete") {
      await this.runtime.remove(managed.id, false);
      return this.finish(change.key, {action: "delete", resource: before, native: null, repeated: false});
    }
    const wanted = change.verb === "start" ? "running" : "stopped";
    const changed = before.state.kind !== wanted;
    if (changed) {
      const box = await this.runtime.get(managed.id);
      if (!box) throw new Error("BoxLite lost its previously listed box");
      if (change.verb === "start") await box.start();
      else await box.stop();
    }
    const now = await this.runtime.getInfo(managed.id);
    if (!now || mapState(now).kind !== wanted) throw new Error(`BoxLite did not report ${wanted}`);
    return this.finish(change.key, {
      action: change.verb, resource: this.observe(managed, now), native: null, repeated: !changed, changed,
    });
  }

  async run(command: Command, key: string): Promise<CommandResult> {
    const managed = this.managed(command.target);
    if (!managed) return absent(command.target);
    const info = await this.runtime.getInfo(managed.id);
    if (!info) return absent(command.target);
    const state = mapState(info);
    if (state.kind !== "running") return {kind: "not_running", state};
    const box = await this.runtime.get(managed.id);
    if (!box) return absent(command.target);
    const observed = mapState(await box.info());
    if (observed.kind !== "running") return {kind: "not_running", state: observed};
    if (!this.db.run("INSERT OR IGNORE INTO runs (key) VALUES (?)", [key]).changes) {
      throw new Error("a command under this attempt may already have run");
    }

    const [program, ...args] = command.argv;
    const exec = await box.exec(program!, args, Object.entries(command.env),
      false, null, command.timeout_ms / 1000, command.cwd);
    return this.readCommand(exec, command.stdin);
  }

  private async readCommand(exec: JsExecution, stdin?: string): Promise<CommandResult> {
    const [output, error, input] = await Promise.all([exec.stdout(), exec.stderr(), exec.stdin()]);
    const write = async () => {
      try {
        if (stdin) await input.write(Buffer.from(stdin, "base64"));
      } finally {
        await input.close();
      }
    };
    const [stdout, stderr] = await Promise.all([collect(output), collect(error), write()]);
    const exit = await exec.wait();
    if (exit.errorMessage) throw new Error("BoxLite did not report a command exit");
    return {kind: "exited", status: exit.exitCode, stdout: stdout.text, stderr: stderr.text,
      truncated: stdout.truncated || stderr.truncated};
  }
}
