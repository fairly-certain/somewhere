import { Database } from "bun:sqlite";
import type { Resource } from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  CONTAINER_LIMIT, CPU_LIMIT, MEMORY_MIB,
  type Command, type CommandResult, type Create, type Effect, type Receipt, type Reconciliation, type TargetChange,
} from "../src/protocol.ts";
import { Libpod, NATIVE_ID, OWNER_LABEL, INTENT_LABEL, type Container } from "./libpod.ts";

const PREFIX = "res_podman_";
const NAME = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
export const UNSUPPORTED = "SW_PROVIDER_ACTION_UNSUPPORTED";

export class Rejected extends Error {
  constructor(readonly status: number, readonly reason: string, message: string, readonly constraint?: string) {
    super(message);
  }
}

function absent(): never {
  throw new Rejected(404, "SW_PROVIDER_TARGET_ABSENT", "the private Podman instance lists no such owned container");
}

function state(status: string): Resource["state"] {
  switch (status) {
    case "configured":
    case "created":
    case "stopped":
    case "exited":
      return {kind: "stopped"};
    case "running":
      return {kind: "running"};
    case "paused":
      return {kind: "paused", native: status};
    case "stopping":
    case "removing":
      return {kind: "moving", native: status};
    default:
      return {kind: "broken", native: status};
  }
}

type Change = Create | TargetChange;
type AttemptRow = {request: string; previous: string | null; receipt: string | null};
type Managed = {
  id: string; name: string; native_name: string; fingerprint: string; metadata: string;
  generation: number; observed: string;
};

function observation(info: Container) {
  // Podman's timestamps distinguish stop/wake cycles even between inventory reads.
  return JSON.stringify([info.State.Status, info.State.StartedAt, info.State.FinishedAt]);
}

export class Runtime {
  constructor(private readonly db: Database, private readonly owner: string, private readonly podman: Libpod) {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS containers (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, native_name TEXT NOT NULL, fingerprint TEXT NOT NULL,
        metadata TEXT NOT NULL, generation INTEGER NOT NULL, observed TEXT NOT NULL, deleted INTEGER NOT NULL DEFAULT 0
      );
      CREATE UNIQUE INDEX IF NOT EXISTS live_name ON containers (name) WHERE deleted = 0;
      CREATE TABLE IF NOT EXISTS effects (
        key TEXT PRIMARY KEY, name TEXT NOT NULL, request TEXT NOT NULL, previous TEXT, receipt TEXT
      );
      CREATE INDEX IF NOT EXISTS pending_effect ON effects (name) WHERE receipt IS NULL;
      CREATE TABLE IF NOT EXISTS runs (key TEXT PRIMARY KEY);
    `);
  }

  private resource(row: Managed, info: Container): Resource {
    const current = state(info.State.Status);
    return {
      id: PREFIX + row.id, external_id: row.id, name: row.name, generation: row.generation,
      state: current, platform: {os: "linux", arch: "amd64"},
      memory_mib: info.HostConfig.Memory / 1024 ** 2,
      actions: current.kind === "running" || current.kind === "stopped" ? ["start", "stop"] : [],
      metadata: JSON.parse(row.metadata),
    };
  }

  private owns(info: Container, nativeName: string, fingerprint: string) {
    return NATIVE_ID.test(info.Id) && info.Name === nativeName &&
      info.Config.Labels?.[OWNER_LABEL] === this.owner && info.Config.Labels?.[INTENT_LABEL] === fingerprint;
  }

  private async observe(row: Managed): Promise<Resource | null> {
    const info = await this.podman.inspect(row.id);
    if (!info) return null;
    if (info.Id !== row.id || !this.owns(info, row.native_name, row.fingerprint)) {
      throw new Error("Libpod returned a container outside the recorded ownership");
    }
    const current = observation(info);
    if (row.observed !== current) {
      row.generation++;
      this.db.run("UPDATE containers SET generation = ?, observed = ? WHERE id = ?",
        [row.generation, current, row.id]);
    }
    return this.resource(row, info);
  }

  private managed(target: string, exact = false) {
    const id = target.startsWith(PREFIX) ? target.slice(PREFIX.length) : "";
    if (exact && !NATIVE_ID.test(id)) return null;
    return (exact
      ? this.db.query("SELECT * FROM containers WHERE deleted = 0 AND id = ?").get(id)
      : this.db.query("SELECT * FROM containers WHERE deleted = 0 AND (id = ? OR name = ?)").get(id, target)
    ) as Managed | null;
  }

  async list() {
    await this.podman.ping();
    const unfinished = this.db.query("SELECT * FROM effects WHERE receipt IS NULL AND previous IS NULL")
      .all() as AttemptRow[];
    for (const row of unfinished) await this.recover(row);

    const rows = this.db.query("SELECT * FROM containers WHERE deleted = 0 ORDER BY name").all() as Managed[];
    const resources: Resource[] = [];
    for (const row of rows) {
      const current = await this.observe(row);
      if (current) resources.push(current);
    }
    return resources;
  }

  private attempt(effect: Effect) {
    const row = this.db.query("SELECT * FROM effects WHERE key = ?").get(effect.key) as AttemptRow | null;
    const original = row && JSON.parse(row.request) as Change;
    if ((original && (original.fingerprint !== effect.fingerprint || original.verb !== effect.verb ||
          original.target !== effect.target)) || this.db.query("SELECT 1 FROM runs WHERE key = ?").get(effect.key)) {
      throw new Rejected(409, "SW_PROVIDER_KEY_CONFLICT", "this attempt key was already used for a different request");
    }
    return row;
  }

  private save(change: Change, name: string, before?: Resource) {
    if (this.db.query("SELECT 1 FROM effects WHERE name = ? AND receipt IS NULL").get(name)) {
      throw new Error("another effect for this container has an unresolved outcome");
    }
    this.db.run("INSERT INTO effects (key, name, request, previous) VALUES (?, ?, ?, ?)",
      [change.key, name, JSON.stringify(change), before ? JSON.stringify(before) : null]);
  }

  private finish(key: string, receipt: Receipt, managed?: Managed): Receipt {
    this.db.transaction(() => {
      if (managed) {
        this.db.run(`INSERT INTO containers (id, name, native_name, fingerprint, metadata, generation, observed)
          VALUES (?, ?, ?, ?, ?, ?, ?)`, [
          managed.id, managed.name, managed.native_name, managed.fingerprint,
          managed.metadata, managed.generation, managed.observed,
        ]);
      }
      if (receipt.action === "delete") {
        this.db.run("UPDATE containers SET deleted = 1 WHERE id = ?", [receipt.resource.external_id!]);
      }
      this.db.run("UPDATE effects SET receipt = ? WHERE key = ?", [JSON.stringify(receipt), key]);
    })();
    return receipt;
  }

  private nativeName(key: string) {
    return `sw-${this.owner}-${key}`;
  }

  private adopt(change: Create, info: Container, expectedId?: string) {
    const name = this.nativeName(change.key);
    if (!this.owns(info, name, change.fingerprint) || (expectedId !== undefined && info.Id !== expectedId) ||
        !this.podman.matches(change, info)) {
      throw new Error("Libpod returned a container outside the recorded allocation specification");
    }
    const {generation} = this.db.query("SELECT COALESCE(MAX(generation), 0) + 1 AS generation FROM containers WHERE name = ?")
      .get(change.target) as {generation: number};
    const managed = {
      id: info.Id, name: change.target, native_name: name, fingerprint: change.fingerprint,
      metadata: JSON.stringify(change.metadata), generation, observed: observation(info),
    };
    return this.finish(change.key, {
      action: "create", resource: this.resource(managed, info), native: null, repeated: false,
    }, managed);
  }

  private async recover(row: AttemptRow): Promise<Receipt | null> {
    if (row.receipt) return JSON.parse(row.receipt);
    const change = JSON.parse(row.request) as Change;
    if (change.verb === "allocate") {
      const info = await this.podman.inspect(this.nativeName(change.key));
      return info ? this.adopt(change, info) : null;
    }

    const before = JSON.parse(row.previous!) as Resource;
    const managed = this.managed(before.id, true);
    if (!managed) throw new Error("the native target's ownership record disappeared");
    const current = await this.observe(managed);
    if (change.verb === "delete") {
      return current ? null : this.finish(change.key, {
        action: "delete", resource: before, native: null, repeated: false,
      });
    }
    const wanted = change.verb === "start" ? "running" : "stopped";
    if (current?.state.kind !== wanted) return null;
    const changed = before.state.kind !== wanted;
    return this.finish(change.key, {action: change.verb, resource: current, native: null, changed, repeated: !changed});
  }

  async lookup(effect: Effect): Promise<Reconciliation> {
    const row = this.attempt(effect);
    if (!row) return {kind: "absent"};
    const receipt = await this.recover(row);
    return receipt ? {kind: "completed", receipt}
      : {kind: "unknown", why: "Libpod has no confirmed result for the recorded effect"};
  }

  async apply(change: Change): Promise<Receipt> {
    const existing = this.attempt(change);
    if (existing) {
      const receipt = await this.recover(existing);
      if (receipt) return {...receipt, repeated: true, ...("changed" in receipt ? {changed: false} : {})};
      // Concurrent or late native creates can only use the same unique Libpod name.
      if (change.verb === "allocate") return this.createNative(JSON.parse(existing.request) as Create, true);
      throw new Error("Libpod has no confirmed result for the recorded effect");
    }
    if (change.verb === "allocate") return this.allocate(change);
    return this.changeContainer(change);
  }

  private async allocate(change: Create) {
    if (!NAME.test(change.target) || change.target.startsWith(PREFIX)) {
      throw new Rejected(400, UNSUPPORTED, "invalid Podman machine name", "name");
    }
    if (!Number.isInteger(change.cpus) || change.cpus < 1 || change.cpus > CPU_LIMIT ||
        !Number.isInteger(change.memory_mib) || change.memory_mib < 128 || change.memory_mib > MEMORY_MIB) {
      throw new Rejected(400, UNSUPPORTED, `Podman needs 1–${CPU_LIMIT} vCPUs and 128–${MEMORY_MIB} MiB in whole units`, "size");
    }
    if (this.managed(change.target)) {
      throw new Rejected(409, "SW_PROVIDER_RESOURCE_EXISTS", `Podman machine ${change.target} already exists`);
    }
    const {count} = this.db.query(`
      SELECT (SELECT count(*) FROM containers WHERE deleted = 0) +
        (SELECT count(*) FROM effects WHERE receipt IS NULL AND previous IS NULL) AS count
    `).get() as {count: number};
    if (count >= CONTAINER_LIMIT) {
      throw new Rejected(400, UNSUPPORTED, `this Podman instance has ${CONTAINER_LIMIT} containers or pending allocations`, "capacity");
    }
    await this.podman.readiness();
    this.save(change, change.target);
    return this.createNative(change, false);
  }

  private async createNative(change: Create, repeated: boolean) {
    const name = this.nativeName(change.key);
    let id: string;
    try {
      id = await this.podman.create(change, name, this.owner);
    } catch (error) {
      // A late first request can win Podman's unique name reservation.
      const native = await this.podman.inspect(name);
      if (!native) throw error;
      return {...this.adopt(change, native), repeated: true};
    }
    const info = await this.podman.inspect(id);
    if (!info) throw new Error("Libpod did not confirm the allocation");
    return {...this.adopt(change, info, id), repeated};
  }

  private async changeContainer(change: TargetChange) {
    const managed = this.managed(change.target, change.verb === "delete");
    const before = managed && await this.observe(managed);
    if (!managed || !before) return absent();
    if (change.generation !== undefined && change.generation !== before.generation) {
      throw new Rejected(409, "SW_PROVIDER_TARGET_CHANGED", "the supplied Podman generation is stale");
    }
    const current = before.state.kind;
    if (current !== "stopped" && (current !== "running" || change.verb === "delete")) {
      throw new Rejected(409, UNSUPPORTED, `cannot ${change.verb} a Podman container in the ${current} state`, "state");
    }
    this.save(change, managed.name, before);
    if (change.verb === "delete") {
      await this.podman.remove(managed.id);
    } else if (current !== (change.verb === "start" ? "running" : "stopped")) {
      await this.podman.transition(managed.id, change.verb);
    }

    const receipt = await this.recover(this.attempt(change)!);
    if (!receipt) throw new Error("Libpod did not confirm the requested lifecycle state");
    return receipt;
  }

  async run(command: Command): Promise<CommandResult> {
    const managed = this.managed(command.target);
    const resource = managed && await this.observe(managed);
    if (!managed || !resource) return absent();
    if (resource.state.kind !== "running") return {kind: "not_running", state: resource.state};
    if (this.db.query("SELECT 1 FROM effects WHERE key = ?").get(command.key)) {
      throw new Rejected(409, "SW_PROVIDER_KEY_CONFLICT", "this attempt key was already used for a lifecycle effect");
    }
    if (this.db.query("SELECT 1 FROM effects WHERE name = ? AND receipt IS NULL").get(managed.name) ||
        !this.db.run("INSERT OR IGNORE INTO runs (key) VALUES (?)", [command.key]).changes) {
      throw new Error("this command or an earlier lifecycle effect has an unresolved outcome");
    }
    return this.podman.execute(managed.id, command);
  }
}
