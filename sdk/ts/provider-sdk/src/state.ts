/**
 * Crash-safe atomic local file StateStore for AlchemyJS resources inside Forge
 * provider bundles (temp file + fsync + atomic rename, scoped per machine/namespace).
 *
 * Implements AlchemyJS's StateStore interface (`init`, `deinit`, `list`, `count`,
 * `get`, `getBatch`, `all`, `set`, `delete`) with zero external dependencies.
 */
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";

export interface AlchemyStateRecord {
  id: string;
  fqn?: string;
  status?: string;
  data?: Record<string, unknown>;
  props?: Record<string, unknown>;
  output?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface StateStoreOptions {
  /** Root directory under the provider's private/state folder. */
  rootDir: string;
  /** Scope key (for example `<instance>/<machine>`). */
  scope: string;
}

function encodeKey(key: string): string {
  return Buffer.from(key, "utf8").toString("base64url") + ".json";
}

function decodeKey(fileName: string): string | undefined {
  if (!fileName.endsWith(".json") || fileName.startsWith(".")) return undefined;
  return Buffer.from(fileName.slice(0, -5), "base64url").toString("utf8");
}

function sanitizeScope(scope: string): string {
  return scope
    .split("/")
    .filter((part) => part.length > 0 && part !== "." && part !== "..")
    .map((part) => part.replace(/[^a-zA-Z0-9._-]/g, "_"))
    .join("_") || "default";
}

function writeFileAtomic(targetPath: string, content: string): void {
  const tmpName = `.tmp-${process.pid}-${randomBytes(8).toString("hex")}`;
  const tmpPath = join(targetPath, "..", tmpName);
  const fd = openSync(tmpPath, "wx", 0o600);
  try {
    const buf = Buffer.from(content, "utf8");
    let offset = 0;
    while (offset < buf.byteLength) {
      offset += writeSync(fd, buf, offset, buf.byteLength - offset);
    }
    fsyncSync(fd);
  } catch (err) {
    closeSync(fd);
    try {
      unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of temp file.
    }
    throw err;
  }
  closeSync(fd);
  renameSync(tmpPath, targetPath);
}

export class ForgeAlchemyStateStore {
  readonly dir: string;

  constructor(options: StateStoreOptions) {
    this.dir = join(options.rootDir, sanitizeScope(options.scope));
  }

  async init(): Promise<void> {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
  }

  async deinit(): Promise<void> {
    // No persistent lock/handle to release; files stay durable on disk.
  }

  async list(): Promise<string[]> {
    if (!existsSync(this.dir)) return [];
    const keys: string[] = [];
    for (const entry of readdirSync(this.dir)) {
      const decoded = decodeKey(entry);
      if (decoded !== undefined) keys.push(decoded);
    }
    keys.sort();
    return keys;
  }

  async count(): Promise<number> {
    return (await this.list()).length;
  }

  async get(key: string): Promise<AlchemyStateRecord | undefined> {
    const filePath = join(this.dir, encodeKey(key));
    if (!existsSync(filePath)) return undefined;
    const raw = readFileSync(filePath, "utf8");
    return JSON.parse(raw) as AlchemyStateRecord;
  }

  async getBatch(ids: string[]): Promise<Record<string, AlchemyStateRecord>> {
    const out: Record<string, AlchemyStateRecord> = {};
    for (const id of ids) {
      const record = await this.get(id);
      if (record !== undefined) out[id] = record;
    }
    return out;
  }

  async all(): Promise<Record<string, AlchemyStateRecord>> {
    const keys = await this.list();
    return await this.getBatch(keys);
  }

  async set(key: string, value: AlchemyStateRecord): Promise<void> {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const filePath = join(this.dir, encodeKey(key));
    writeFileAtomic(filePath, JSON.stringify(value, null, 2) + "\n");
  }

  async delete(key: string): Promise<void> {
    const filePath = join(this.dir, encodeKey(key));
    if (!existsSync(filePath)) return;
    unlinkSync(filePath);
  }
}
