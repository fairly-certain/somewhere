/**
 * Shared Unix-socket directory hardening, per-socket durable state path resolution,
 * and atomic crash-safe state file writes for local compute provider bridges.
 */
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";

/** Safe Unix domain socket path ceiling across Linux (`108`) and macOS (`104`). */
export const MAX_UNIX_SOCKET_PATH_BYTES = 100;

/**
 * Ensures a bridge socket or state directory exists, is a real directory (not a symlink),
 * is owned by the current UID, and enforces private `0o700` permissions.
 *
 * When `socketPath` is supplied, also refuses relative paths and paths longer than
 * {@link MAX_UNIX_SOCKET_PATH_BYTES} bytes so `bind(2)` never fails or truncates silently.
 * Refuses to modify permissions on shared system root or temp directories (`/`, `/tmp`,
 * `/private/tmp`, `/var/tmp`, `os.tmpdir()`).
 */
export function ensurePrivateSocketDir(dir: string, socketPath?: string): void {
  if (socketPath !== undefined) {
    if (!isAbsolute(socketPath)) {
      throw new Error(`refusing to use relative Unix socket path: ${socketPath}`);
    }
    if (
      socketPath.length > MAX_UNIX_SOCKET_PATH_BYTES ||
      Buffer.byteLength(socketPath, "utf8") > MAX_UNIX_SOCKET_PATH_BYTES
    ) {
      throw new Error(
        `refusing to use Unix socket path longer than ${MAX_UNIX_SOCKET_PATH_BYTES} bytes: ${socketPath}`,
      );
    }
  }
  const resolved = resolve(dir);
  const sharedSystemDirs = new Set(["/", "/tmp", "/private/tmp", "/var/tmp", resolve(tmpdir())]);
  if (sharedSystemDirs.has(resolved)) {
    throw new Error(
      `refusing to enforce private socket permissions on shared system directory ${resolved}; use a dedicated subdirectory`,
    );
  }
  if (!lstatSync(resolved, { throwIfNoEntry: false })) {
    mkdirSync(resolved, { recursive: true, mode: 0o700 });
  }
  let st = lstatSync(resolved);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`refusing to use insecure directory ${resolved}: not a real directory`);
  }
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    throw new Error(
      `refusing to use directory ${resolved} owned by uid ${st.uid} (expected ${process.getuid()})`,
    );
  }
  if ((st.mode & 0o777) !== 0o700) {
    chmodSync(resolved, 0o700);
    st = lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isDirectory() || (st.mode & 0o777) !== 0o700) {
      throw new Error(`refusing to use directory ${resolved}: unable to enforce 0700 permissions`);
    }
  }
}

/**
 * Resolves the durable state JSON file path for a local provider bridge.
 *
 * Uses `explicitStatePath` when non-empty; otherwise stores `state.json` under
 * `${XDG_STATE_HOME:-~/.local/state}/somewhere/<kind>/` for the default socket, or a
 * deterministic `state-<sha256[:12]>.json` path scoped to `socketPath` for isolated sockets.
 */
export function resolveBridgeStatePath(
  kind: string,
  socketPath: string,
  defaultSocketPath: string,
  explicitStatePath?: string,
  env: Record<string, string | undefined> = process.env,
): string {
  const explicit = explicitStatePath?.trim();
  if (explicit) return explicit;
  const stateBase = env.XDG_STATE_HOME?.trim() || join(homedir(), ".local", "state");
  const stateDir = join(stateBase, "somewhere", kind);
  if (socketPath === defaultSocketPath) {
    return join(stateDir, "state.json");
  }
  const digest = createHash("sha256").update(socketPath).digest("hex").slice(0, 12);
  return join(stateDir, `state-${digest}.json`);
}

/**
 * Atomically writes JSON state to `statePath` with `0o600` permissions:
 * hardens parent directory to `0o700`, writes to a unique temp sibling, `fsync`s the file,
 * atomically `rename`s it into place, and best-effort `fsync`s the parent directory.
 */
export function writeAtomicStateFile(statePath: string, data: unknown): void {
  const dir = dirname(statePath);
  ensurePrivateSocketDir(dir);
  const tmpPath = `${statePath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  const payload = Buffer.from(JSON.stringify(data), "utf8");
  const fd = openSync(tmpPath, "w", 0o600);
  try {
    writeFileSync(fd, payload);
    fsyncSync(fd);
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore temp cleanup errors.
    }
    throw err;
  } finally {
    closeSync(fd);
  }
  renameSync(tmpPath, statePath);
  try {
    const dirFd = openSync(dir, "r");
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  } catch {
    // Best-effort directory fsync.
  }
}
