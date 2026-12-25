/**
 * Shared verified `FileTransfer` helpers for TypeScript compute providers:
 * - Path, stage ID, mode, and SHA-256 validators matching `core/compute/src/file_transfer.rs`.
 * - `createExecFallbackFileTransfer`: generation-bound Tier D bounded-exec adapter using
 *   kernel `O_NOFOLLOW` descriptor-relative staging via `python3` (falling back to POSIX shell).
 * - `createBrokerStreamFileTransfer`: native Tier B binary streaming adapter over `sw-broker`
 *   (`net.requestStream` / `net.uploadFrom`) with bounded private staging, generation binding,
 *   SHA-256 verification, and transparent fallback for range reads or POSIX mode commits.
 */
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, openSync, readSync, unlinkSync, writeSync, closeSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Net } from "./broker.ts";
import { parseCloudError, Reason, Refusal } from "./errors.ts";
import { rateLimitedRefusal } from "./exec-hardening.ts";
import {
  TransferReply,
  type AbortStagedRequest,
  type CommitStagedReply,
  type CommitStagedRequest,
  type ComputeInstance,
  type DownloadRangeReply,
  type DownloadRangeRequest,
  type EffectContext,
  type FileTransfer,
  type FileTransferReply,
  type MachineState,
  type NetworkScope,
  type RunOutputWriter,
  type StageWriteReply,
  type StageWriteRequest,
  type TransferCapabilities,
  type TransferEntryKind,
  type TransferStatReply,
  type TransferStatRequest,
} from "./types.ts";

/** Frame-safe raw transfer chunk limit inside one 4 MiB JSON-RPC frame (2 MiB -> ~2.67 MiB b64). */
export const MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES = 2 * 1024 * 1024;
/** Conservative raw chunk size for bounded-exec fallback (64 KiB -> ~85 KiB base64). */
export const DEFAULT_EXEC_TRANSFER_CHUNK_BYTES = 64 * 1024;
/** Maximum private local staged upload size for Tier B streaming adapters (64 MiB). */
export const MAX_BROKER_STAGED_UPLOAD_BYTES = 64 * 1024 * 1024;
/** Maximum stage identifier length. */
export const MAX_STAGE_ID_LEN = 64;

const STAGE_TTL_MS = 30 * 60 * 1000;

export function sha256HexBytes(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function normalizeSha256Hex(raw: string, machine: string): string {
  const trimmed = raw.trim();
  const hex = trimmed.startsWith("sha256:") ? trimmed.slice(7) : trimmed;
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Refusal(Reason.SW_TRANSFER_INTEGRITY, `invalid SHA-256 digest ${JSON.stringify(raw)}`)
      .withAction("exec")
      .withResource(machine);
  }
  return hex.toLowerCase();
}

export function validateTransferPath(raw: string, machine: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    /[\x00-\x1f\x7f]/.test(trimmed) ||
    trimmed.includes("\\") ||
    trimmed.startsWith("~") ||
    (trimmed.length >= 2 && trimmed[1] === ":")
  ) {
    throw new Refusal(Reason.SW_TRANSFER_PATH_UNSAFE, `unsafe transfer path ${JSON.stringify(raw)}`)
      .withAction("exec")
      .withResource(machine);
  }
  const isAbs = trimmed.startsWith("/");
  const parts: string[] = [];
  for (const seg of trimmed.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      throw new Refusal(Reason.SW_TRANSFER_PATH_UNSAFE, `transfer path ${JSON.stringify(raw)} must not contain '..'`)
        .withAction("exec")
        .withResource(machine);
    }
    parts.push(seg);
  }
  if (parts.length === 0) {
    throw new Refusal(Reason.SW_TRANSFER_PATH_UNSAFE, `transfer path ${JSON.stringify(raw)} must name a file`)
      .withAction("exec")
      .withResource(machine);
  }
  return isAbs ? `/${parts.join("/")}` : parts.join("/");
}

export function validateStageId(raw: string, machine: string): string {
  if (raw.length === 0 || raw.length > MAX_STAGE_ID_LEN || !/^[A-Za-z0-9_-]+$/.test(raw)) {
    throw new Refusal(Reason.SW_TRANSFER_PATH_UNSAFE, `invalid transfer stage identifier ${JSON.stringify(raw)}`)
      .withAction("exec")
      .withResource(machine);
  }
  return raw;
}

export function validateTransferMode(mode: number, machine: string): number {
  if (!Number.isInteger(mode) || mode < 0 || mode > 0o777) {
    throw new Refusal(Reason.SW_TRANSFER_PATH_UNSAFE, `transfer permission mode ${mode} must stay within 0000..=0777`)
      .withAction("exec")
      .withResource(machine);
  }
  return mode;
}

function stageTag(stageId: string, cleanPath: string, generation: string): string {
  return sha256HexBytes(Buffer.from(`${stageId}\0${cleanPath}\0${generation}`, "utf8")).slice(0, 24);
}

interface ExecResult {
  kind: "exited";
  status: number;
  stdout: Uint8Array;
  stderr: Uint8Array;
}

export interface ExecFallbackFileTransferOptions {
  instance: Pick<ComputeInstance, "list" | "run">;
  instanceId: string;
  clock: { now(): Date };
  /**
   * Optional override for resolving the target machine's running `<id>:<generation>` binding.
   * When omitted, calls `instance.list({ names: [machine] })` on every transfer operation.
   */
  resolveGeneration?: (signal: AbortSignal, machine: string) => Promise<FileTransferReply<string>>;
  maxRequestBytes?: number;
  maxResponseBytes?: number;
  maxParallel?: number;
  networkScope?: NetworkScope;
}

async function resolveRunningGeneration(
  instance: Pick<ComputeInstance, "list">,
  instanceId: string,
  clock: { now(): Date },
  signal: AbortSignal,
  machine: string,
): Promise<FileTransferReply<string>> {
  const page = await instance.list({ instance: instanceId, clock: { now: () => clock.now(), isManual: () => false }, signal }, { names: [machine] });
  const found = page.resources.find((r) => r.name === machine || r.id === machine);
  if (!found) {
    throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `machine ${machine} not found`)
      .withAction("exec")
      .withResource(machine);
  }
  if (found.state.kind !== "running") {
    return TransferReply.notRunning(found.state);
  }
  return TransferReply.ok(`${found.id}:${found.generation}`);
}

async function execBuffered(
  instance: Pick<ComputeInstance, "run">,
  cx: EffectContext,
  machine: string,
  argv: string[],
  stdin?: Uint8Array,
): Promise<ExecResult | { kind: "not_running"; state: MachineState }> {
  if (!instance.run) {
    throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "provider does not support exec")
      .withAction("exec")
      .withResource(machine);
  }
  const stdoutParts: Buffer[] = [];
  const stderrParts: Buffer[] = [];
  const writer: RunOutputWriter = {
    async stdout(chunk) {
      stdoutParts.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
    },
    async stderr(chunk) {
      stderrParts.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
    },
    truncated() {},
  };
  const ran = await instance.run(
    cx,
    {
      machine,
      argv,
      dir: "home",
      stdin,
      io: "batch",
      timeoutMs: 120_000,
      timeoutRaw: "PT120S",
    },
    writer,
  );
  if (ran.kind === "not_running") return ran;
  return {
    kind: "exited",
    status: ran.status,
    stdout: Buffer.concat(stdoutParts),
    stderr: Buffer.concat(stderrParts),
  };
}

const PY_STAT = `
import hashlib, json, os, stat, sys
p = sys.argv[1]
if not os.path.isabs(p):
    p = os.path.join(os.path.realpath(os.getcwd()), p)
parts = [s for s in p.split('/') if s and s != '.']
if any(s == '..' for s in parts): sys.exit(42)
fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
try:
    for seg in parts[:-1]:
        try:
            nfd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except FileNotFoundError:
            print(json.dumps({"exists": False, "size": 0}))
            sys.exit(0)
        except OSError:
            sys.exit(42)
        os.close(fd)
        fd = nfd
    leaf = parts[-1]
    try:
        st = os.lstat(leaf, dir_fd=fd)
    except FileNotFoundError:
        print(json.dumps({"exists": False, "size": 0}))
        sys.exit(0)
    if stat.S_ISDIR(st.st_mode):
        print(json.dumps({"exists": True, "kind": "directory", "size": st.st_size, "mode": st.st_mode & 0o777}))
        sys.exit(0)
    if not stat.S_ISREG(st.st_mode):
        print(json.dumps({"exists": True, "kind": "other", "size": st.st_size, "mode": st.st_mode & 0o777}))
        sys.exit(0)
    if st.st_mode & 0o6000:
        sys.exit(42)
    h = hashlib.sha256()
    rfd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        sz = 0
        while True:
            b = os.read(rfd, 65536)
            if not b: break
            h.update(b)
            sz += len(b)
    finally:
        os.close(rfd)
    print(json.dumps({"exists": True, "kind": "regular", "size": sz, "sha256": h.hexdigest(), "mode": st.st_mode & 0o777}))
finally:
    os.close(fd)
`;

const PY_READ = `
import base64, hashlib, json, os, stat, sys
p, off, length = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
if not os.path.isabs(p):
    p = os.path.join(os.path.realpath(os.getcwd()), p)
parts = [s for s in p.split('/') if s and s != '.']
fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
try:
    for seg in parts[:-1]:
        try:
            nfd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except FileNotFoundError:
            sys.exit(44)
        except OSError:
            sys.exit(42)
        os.close(fd)
        fd = nfd
    leaf = parts[-1]
    try:
        st = os.lstat(leaf, dir_fd=fd)
    except FileNotFoundError:
        sys.exit(44)
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o6000):
        sys.exit(42)
    rfd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        fst = os.fstat(rfd)
        if not stat.S_ISREG(fst.st_mode) or off > fst.st_size:
            sys.exit(43)
        os.lseek(rfd, off, os.SEEK_SET)
        want = min(length, fst.st_size - off)
        data = b""
        while len(data) < want:
            chunk = os.read(rfd, want - len(data))
            if not chunk: break
            data += chunk
        print(json.dumps({
            "data": base64.b64encode(data).decode("ascii"),
            "offset": off,
            "total_size": fst.st_size,
            "eof": (off + len(data)) >= fst.st_size,
            "chunk_sha256": hashlib.sha256(data).hexdigest(),
        }))
    finally:
        os.close(rfd)
finally:
    os.close(fd)
`;

const PY_CHMOD = `
import os, stat, sys
p, mode = sys.argv[1], int(sys.argv[2])
if not os.path.isabs(p):
    p = os.path.join(os.path.realpath(os.getcwd()), p)
parts = [s for s in p.split('/') if s and s != '.']
fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
try:
    for seg in parts[:-1]:
        try:
            nfd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except OSError:
            sys.exit(42)
        os.close(fd)
        fd = nfd
    rfd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        st = os.fstat(rfd)
        if not stat.S_ISREG(st.st_mode):
            sys.exit(42)
        os.fchmod(rfd, mode & 0o777)
    finally:
        os.close(rfd)
finally:
    os.close(fd)
`;

const PY_STAGE_WRITE = `
import base64, hashlib, json, os, stat, sys
p, tag, off = sys.argv[1], sys.argv[2], int(sys.argv[3])
raw = base64.b64decode(sys.stdin.buffer.read().strip(), validate=True)
if not os.path.isabs(p):
    p = os.path.join(os.path.realpath(os.getcwd()), p)
parts = [s for s in p.split('/') if s and s != '.']
fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
try:
    for seg in parts[:-1]:
        try:
            os.mkdir(seg, 0o755, dir_fd=fd)
        except FileExistsError:
            pass
        try:
            nfd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except OSError:
            sys.exit(42)
        os.close(fd)
        fd = nfd
    sname = f".sw-stage-{tag}.tmp"
    if off == 0:
        wfd = os.open(sname, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    else:
        wfd = os.open(sname, os.O_RDWR | os.O_NOFOLLOW, dir_fd=fd)
        fst = os.fstat(wfd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size != off:
            os.close(wfd)
            sys.exit(43)
        os.lseek(wfd, off, os.SEEK_SET)
    try:
        view = memoryview(raw)
        sent = 0
        while sent < len(view):
            sent += os.write(wfd, view[sent:])
        os.fsync(wfd)
    finally:
        os.close(wfd)
    print(json.dumps({"bytes_written": len(raw), "chunk_sha256": hashlib.sha256(raw).hexdigest()}))
finally:
    os.close(fd)
`;

const PY_COMMIT = `
import hashlib, json, os, stat, sys
p, tag, exp_sz, exp_sha, mode = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5])
if not os.path.isabs(p):
    p = os.path.join(os.path.realpath(os.getcwd()), p)
parts = [s for s in p.split('/') if s and s != '.']
fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
try:
    for seg in parts[:-1]:
        try:
            nfd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except FileNotFoundError:
            sys.exit(44)
        except OSError:
            sys.exit(42)
        os.close(fd)
        fd = nfd
    leaf = parts[-1]
    sname = f".sw-stage-{tag}.tmp"
    try:
        rfd = os.open(sname, os.O_RDWR | os.O_NOFOLLOW, dir_fd=fd)
    except FileNotFoundError:
        sys.exit(44)
    try:
        fst = os.fstat(rfd)
        if not stat.S_ISREG(fst.st_mode):
            sys.exit(42)
        h = hashlib.sha256()
        sz = 0
        while True:
            b = os.read(rfd, 65536)
            if not b: break
            h.update(b)
            sz += len(b)
        actual_sha = h.hexdigest()
        if sz != exp_sz or actual_sha != exp_sha:
            try: os.unlink(sname, dir_fd=fd)
            except OSError: pass
            sys.exit(43)
        try:
            dst = os.lstat(leaf, dir_fd=fd)
            if not stat.S_ISREG(dst.st_mode):
                try: os.unlink(sname, dir_fd=fd)
                except OSError: pass
                sys.exit(42)
        except FileNotFoundError:
            pass
        os.fchmod(rfd, mode & 0o777)
        os.fsync(rfd)
    finally:
        os.close(rfd)
    os.replace(sname, leaf, src_dir_fd=fd, dst_dir_fd=fd)
    os.fsync(fd)
    print(json.dumps({"size": exp_sz, "sha256": exp_sha, "mode": mode & 0o777}))
finally:
    os.close(fd)
`;

const PY_ABORT = `
import os, stat, sys
p, tag = sys.argv[1], sys.argv[2]
if not os.path.isabs(p):
    p = os.path.join(os.path.realpath(os.getcwd()), p)
parts = [s for s in p.split('/') if s and s != '.']
fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
try:
    for seg in parts[:-1]:
        try:
            nfd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except FileNotFoundError:
            sys.exit(0)
        except OSError:
            sys.exit(42)
        os.close(fd)
        fd = nfd
    sname = f".sw-stage-{tag}.tmp"
    try:
        st = os.lstat(sname, dir_fd=fd)
        if stat.S_ISREG(st.st_mode):
            os.unlink(sname, dir_fd=fd)
    except FileNotFoundError:
        pass
finally:
    os.close(fd)
`;

function mapPythonExit(status: number, machine: string, what: string): never {
  if (status === 42) {
    throw new Refusal(Reason.SW_TRANSFER_PATH_UNSAFE, `${what} refused: unsafe path or non-regular entry`)
      .withAction("exec")
      .withResource(machine);
  }
  if (status === 43) {
    throw new Refusal(Reason.SW_TRANSFER_INTEGRITY, `${what} refused: size, offset, or SHA-256 mismatch`)
      .withAction("exec")
      .withResource(machine);
  }
  if (status === 44) {
    throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `${what}: target or stage file does not exist`)
      .withAction("exec")
      .withResource(machine);
  }
  throw new Refusal(Reason.SW_PROVIDER_FAILED, `${what} failed in guest (exit ${status})`)
    .withAction("exec")
    .withResource(machine);
}

/**
 * Creates a generation-bound Tier D `FileTransfer` adapter backed by `instance.list` + `instance.run`.
 */
export function createExecFallbackFileTransfer(opts: ExecFallbackFileTransferOptions): FileTransfer {
  const maxReq = Math.min(opts.maxRequestBytes ?? DEFAULT_EXEC_TRANSFER_CHUNK_BYTES, MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES);
  const maxResp = Math.min(opts.maxResponseBytes ?? DEFAULT_EXEC_TRANSFER_CHUNK_BYTES, MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES);
  const maxParallel = opts.maxParallel ?? 2;
  const networkScope = opts.networkScope ?? "existing_control_only";
  const resolveGen = (signal: AbortSignal, machine: string): Promise<FileTransferReply<string>> =>
    opts.resolveGeneration
      ? opts.resolveGeneration(signal, machine)
      : resolveRunningGeneration(opts.instance, opts.instanceId, opts.clock, signal, machine);

  return {
    capabilities(): TransferCapabilities {
      return {
        read_range: true,
        write_range: true,
        immutable_read: false,
        source_digest: true,
        staging: true,
        atomic_file_replace: false,
        atomic_tree_swap: false,
        conditional_commit: false,
        durable_resume: false,
        guest_companion: false,
        binary_stream: false,
        sparse_extents: false,
        max_request_bytes: maxReq,
        max_response_bytes: maxResp,
        max_parallel: maxParallel,
        network_scope: networkScope,
      };
    },

    async statFile(cx, request): Promise<FileTransferReply<TransferStatReply>> {
      const clean = validateTransferPath(request.path, request.machine);
      const gen = await resolveGen(cx.signal, request.machine);
      if (gen.kind === "not_running") return gen;
      const res = await execBuffered(opts.instance, cx, request.machine, ["python3", "-c", PY_STAT, clean]);
      if (res.kind === "not_running") return TransferReply.notRunning(res.state);
      if (res.status !== 0) mapPythonExit(res.status, request.machine, "transfer.stat");
      const parsed = JSON.parse(Buffer.from(res.stdout).toString("utf8").trim()) as {
        exists: boolean;
        kind?: TransferEntryKind;
        size?: number;
        sha256?: string;
        mode?: number;
      };
      return TransferReply.ok({
        exists: Boolean(parsed.exists),
        ...(parsed.kind ? { kind: parsed.kind } : {}),
        size: parsed.size ?? 0,
        ...(parsed.sha256 ? { sha256: parsed.sha256 } : {}),
        ...(parsed.mode !== undefined ? { mode: parsed.mode } : {}),
      });
    },

    async downloadRange(cx, request): Promise<FileTransferReply<DownloadRangeReply>> {
      const clean = validateTransferPath(request.path, request.machine);
      const want = Math.min(request.length, maxResp);
      if (!Number.isInteger(want) || want < 1) {
        throw new Refusal(Reason.SW_TRANSFER_INTEGRITY, "download_range length must be positive")
          .withAction("exec")
          .withResource(request.machine);
      }
      const gen = await resolveGen(cx.signal, request.machine);
      if (gen.kind === "not_running") return gen;
      const res = await execBuffered(opts.instance, cx, request.machine, [
        "python3",
        "-c",
        PY_READ,
        clean,
        String(request.offset),
        String(want),
      ]);
      if (res.kind === "not_running") return TransferReply.notRunning(res.state);
      if (res.status !== 0) mapPythonExit(res.status, request.machine, "transfer.download_range");
      const parsed = JSON.parse(Buffer.from(res.stdout).toString("utf8").trim()) as {
        data: string;
        offset: number;
        total_size: number;
        eof: boolean;
        chunk_sha256: string;
      };
      const bytes = new Uint8Array(Buffer.from(parsed.data, "base64"));
      const actualSha = sha256HexBytes(bytes);
      if (actualSha !== parsed.chunk_sha256) {
        throw new Refusal(Reason.SW_TRANSFER_INTEGRITY, "guest download chunk SHA-256 mismatch")
          .withAction("exec")
          .withResource(request.machine);
      }
      return TransferReply.ok({
        data: bytes,
        offset: parsed.offset,
        total_size: parsed.total_size,
        eof: Boolean(parsed.eof),
        chunk_sha256: actualSha,
      });
    },

    async stageWriteRange(cx, request): Promise<FileTransferReply<StageWriteReply>> {
      const clean = validateTransferPath(request.path, request.machine);
      const stageId = validateStageId(request.stage_id, request.machine);
      if (request.data.byteLength > maxReq) {
        throw new Refusal(
          Reason.SW_TRANSFER_UNSUPPORTED,
          `chunk size ${request.data.byteLength} exceeds max_request_bytes ${maxReq}`,
        )
          .withAction("exec")
          .withResource(request.machine);
      }
      const gen = await resolveGen(cx.signal, request.machine);
      if (gen.kind === "not_running") return gen;
      const tag = stageTag(stageId, clean, gen.value);
      const b64 = Buffer.from(request.data).toString("base64");
      const res = await execBuffered(
        opts.instance,
        cx,
        request.machine,
        ["python3", "-c", PY_STAGE_WRITE, clean, tag, String(request.offset)],
        Buffer.from(b64, "ascii"),
      );
      if (res.kind === "not_running") return TransferReply.notRunning(res.state);
      if (res.status !== 0) mapPythonExit(res.status, request.machine, "transfer.stage_write_range");
      const parsed = JSON.parse(Buffer.from(res.stdout).toString("utf8").trim()) as {
        bytes_written: number;
        chunk_sha256: string;
      };
      return TransferReply.ok({
        bytes_written: parsed.bytes_written,
        chunk_sha256: parsed.chunk_sha256,
      });
    },

    async commitStagedFile(cx, request): Promise<FileTransferReply<CommitStagedReply>> {
      const clean = validateTransferPath(request.path, request.machine);
      const stageId = validateStageId(request.stage_id, request.machine);
      const expectedSha = normalizeSha256Hex(request.expected_sha256, request.machine);
      const mode = validateTransferMode(request.mode, request.machine);
      const gen = await resolveGen(cx.signal, request.machine);
      if (gen.kind === "not_running") return gen;
      const tag = stageTag(stageId, clean, gen.value);
      const res = await execBuffered(opts.instance, cx, request.machine, [
        "python3",
        "-c",
        PY_COMMIT,
        clean,
        tag,
        String(request.expected_size),
        expectedSha,
        String(mode),
      ]);
      if (res.kind === "not_running") return TransferReply.notRunning(res.state);
      if (res.status !== 0) mapPythonExit(res.status, request.machine, "transfer.commit_staged");
      const parsed = JSON.parse(Buffer.from(res.stdout).toString("utf8").trim()) as CommitStagedReply;
      return TransferReply.ok(parsed);
    },

    async abortStagedFile(cx, request): Promise<FileTransferReply<void>> {
      const clean = validateTransferPath(request.path, request.machine);
      const stageId = validateStageId(request.stage_id, request.machine);
      const gen = await resolveGen(cx.signal, request.machine);
      if (gen.kind === "not_running") return gen;
      const tag = stageTag(stageId, clean, gen.value);
      const res = await execBuffered(opts.instance, cx, request.machine, ["python3", "-c", PY_ABORT, clean, tag]);
      if (res.kind === "not_running") return TransferReply.notRunning(res.state);
      return TransferReply.ok(undefined);
    },

    async chmodFile(cx, machine, cleanPath, mode): Promise<FileTransferReply<void>> {
      const clean = validateTransferPath(cleanPath, machine);
      const validMode = validateTransferMode(mode, machine);
      const gen = await resolveGen(cx.signal, machine);
      if (gen.kind === "not_running") return gen;
      const res = await execBuffered(opts.instance, cx, machine, [
        "python3",
        "-c",
        PY_CHMOD,
        clean,
        String(validMode),
      ]);
      if (res.kind === "not_running") return TransferReply.notRunning(res.state);
      if (res.status !== 0) mapPythonExit(res.status, machine, "transfer.chmod");
      return TransferReply.ok(undefined);
    },
  };
}

export interface BrokerFileEndpoint {
  destination: string;
  generation: string;
  downloadPath: string;
  uploadPath: string;
  uploadMethod?: "POST" | "PUT";
  headers?: Record<string, string>;
  /** Optional multipart field name (e.g. `"file"` for Daytona/E2B multipart uploads). */
  multipartField?: string;
}

/** The bytes around a file sent as the one field of a multipart form, and the form's type. */
function multipartEnvelope(field: string, path: string): { contentType: string; head: Buffer; tail: Buffer } {
  const boundary = `----SwTransfer${randomBytes(12).toString("hex")}`;
  const filename = (path.split("/").pop() || "file").replace(/["\\\r\n]/g, "_");
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    head: Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="${field}"; filename="${filename}"\r\nContent-Type: application/octet-stream\r\n\r\n`,
      "utf8",
    ),
    tail: Buffer.from(`\r\n--${boundary}--\r\n`, "utf8"),
  };
}

/** Sends `bytes` to a provider's file endpoint in one request. Throws unless it answers 2xx. */
export async function uploadToEndpoint(
  net: Net,
  provider: string,
  endpoint: Omit<BrokerFileEndpoint, "generation" | "downloadPath">,
  guestPath: string,
  bytes: Uint8Array,
  signal?: AbortSignal,
): Promise<void> {
  const form = endpoint.multipartField ? multipartEnvelope(endpoint.multipartField, guestPath) : undefined;
  const res = await net.http(endpoint.destination, {
    method: endpoint.uploadMethod ?? "POST",
    path: endpoint.uploadPath,
    headers: { ...(endpoint.headers ?? {}), "Content-Type": form?.contentType ?? "application/octet-stream" },
    body: form ? Buffer.concat([form.head, bytes, form.tail]) : bytes,
    timeoutMs: 120_000,
    signal,
  });
  if (res.status < 200 || res.status >= 300) {
    const message = `${provider} native upload failed with HTTP ${res.status}`;
    if (res.status === 429) {
      const retryAfter = res.header("retry-after")?.trim() || parseCloudError(res).quotaHeaders["retry-after"];
      const refusal = rateLimitedRefusal(
        retryAfter ? `${message} (retry-after: ${retryAfter})` : message,
        { action: "exec" },
      );
      if (retryAfter) {
        refusal.withHint(`Upstream rate limit hit (retry-after: ${retryAfter}); wait and retry.`);
        refusal.withUpstream({ status: 429, quotaHeaders: { "retry-after": retryAfter } });
      }
      throw refusal;
    }
    if (res.status === 401) {
      throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, message).withAction("exec");
    }
    // Leave 404 as SW_PROVIDER_FAILED so stageStdinVerified can fall back to exec chunks when a
    // provider/proxy does not expose the native upload route (sandbox absence is caught by exec).
    throw new Refusal(Reason.SW_PROVIDER_FAILED, message).withAction("exec");
  }
}

export interface BrokerStreamFileTransferOptions {
  provider: string;
  net: Net;
  fallback: FileTransfer;
  clock: { now(): Date };
  resolveEndpoint: (
    cx: EffectContext,
    machine: string,
    cleanPath: string,
  ) => Promise<FileTransferReply<BrokerFileEndpoint>>;
  maxStagedBytes?: number;
  /** Optional custom staging directory (used in tests to verify zero orphan files). */
  stageDir?: string;
}

interface LocalStageEntry {
  filePath: string;
  machine: string;
  path: string;
  generation: string;
  size: number;
  createdAtMs: number;
}

/**
 * Native Tier B binary streaming `FileTransfer` adapter over `sw-broker` (`net.requestStream` /
 * `net.uploadFrom`) with bounded private local staging (`0600`), generation verification,
 * SHA-256 verification, and transparent fallback to `opts.fallback` when a provider endpoint
 * does not support an operation.
 */
export function createBrokerStreamFileTransfer(opts: BrokerStreamFileTransferOptions): FileTransfer {
  const maxStaged = opts.maxStagedBytes ?? MAX_BROKER_STAGED_UPLOAD_BYTES;
  const stageDir =
    opts.stageDir ?? join(tmpdir(), `sw-ts-stage-${opts.provider}-${process.pid}-${randomBytes(4).toString("hex")}`);
  let stageDirReady = false;
  const stages = new Map<string, LocalStageEntry>();
  let totalStagedBytes = 0;

  const ensureStageDir = () => {
    if (!stageDirReady) {
      mkdirSync(stageDir, { recursive: true, mode: 0o700 });
      stageDirReady = true;
    }
  };

  const removeStage = (key: string) => {
    const entry = stages.get(key);
    if (!entry) return;
    stages.delete(key);
    totalStagedBytes = Math.max(0, totalStagedBytes - entry.size);
    try {
      unlinkSync(entry.filePath);
    } catch {
      // Ignore ENOENT on cleanup.
    }
  };

  const pruneExpired = () => {
    const now = opts.clock.now().getTime();
    for (const [k, entry] of stages) {
      if (now - entry.createdAtMs > STAGE_TTL_MS) {
        removeStage(k);
      }
    }
  };

  return {
    capabilities(): TransferCapabilities {
      return {
        read_range: true,
        write_range: true,
        immutable_read: false,
        source_digest: true,
        staging: true,
        atomic_file_replace: false,
        atomic_tree_swap: false,
        conditional_commit: false,
        durable_resume: false,
        guest_companion: false,
        binary_stream: true,
        sparse_extents: false,
        max_request_bytes: MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES,
        max_response_bytes: MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES,
        max_parallel: 4,
        network_scope: "existing_control_only",
      };
    },

    statFile(cx, request) {
      return opts.fallback.statFile(cx, request);
    },

    async downloadRange(cx, request): Promise<FileTransferReply<DownloadRangeReply>> {
      const clean = validateTransferPath(request.path, request.machine);
      const want = Math.min(request.length, MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES);
      if (request.offset === 0 && want > 0) {
        const epReply = await opts.resolveEndpoint(cx, request.machine, clean);
        if (epReply.kind === "not_running") return epReply;
        const ep = epReply.value;
        try {
          const streamRes = await opts.net.requestStream(ep.destination, {
            method: "GET",
            path: ep.downloadPath,
            headers: { Accept: "application/octet-stream", ...(ep.headers ?? {}) },
            timeoutMs: 120_000,
            signal: cx.signal,
          });
          if (streamRes.status === 404) {
            streamRes.abort();
            throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `remote file ${clean} not found`)
              .withAction("exec")
              .withResource(request.machine);
          }
          if (streamRes.status >= 200 && streamRes.status < 300) {
            const chunks: Buffer[] = [];
            let total = 0;
            let overflowed = false;
            try {
              for await (const part of streamRes.body) {
                total += part.byteLength;
                if (total > want) {
                  overflowed = true;
                  break;
                }
                chunks.push(Buffer.from(part));
              }
            } finally {
              streamRes.abort();
            }
            if (!overflowed) {
              const data = new Uint8Array(Buffer.concat(chunks));
              return TransferReply.ok({
                data,
                offset: 0,
                total_size: data.byteLength,
                eof: true,
                chunk_sha256: sha256HexBytes(data),
              });
            }
          } else {
            streamRes.abort();
          }
        } catch (err) {
          if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_TARGET_ABSENT) {
            throw err;
          }
          // Fall back cleanly to exec range download if the native endpoint rejects or times out.
        }
      }
      return opts.fallback.downloadRange(cx, request);
    },

    async stageWriteRange(cx, request): Promise<FileTransferReply<StageWriteReply>> {
      pruneExpired();
      const clean = validateTransferPath(request.path, request.machine);
      const stageId = validateStageId(request.stage_id, request.machine);
      if (request.data.byteLength > MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES) {
        throw new Refusal(Reason.SW_TRANSFER_UNSUPPORTED, "chunk exceeds frame-safe 2 MiB limit")
          .withAction("exec")
          .withResource(request.machine);
      }
      const epReply = await opts.resolveEndpoint(cx, request.machine, clean);
      if (epReply.kind === "not_running") return epReply;
      const ep = epReply.value;
      const key = `${request.machine}\0${clean}\0${stageId}`;

      if (request.offset === 0) {
        removeStage(key);
        if (totalStagedBytes + request.data.byteLength > maxStaged) {
          throw new Refusal(Reason.SW_TRANSFER_NO_SPACE, "provider transfer staging budget exceeded")
            .withAction("exec")
            .withResource(request.machine);
        }
        ensureStageDir();
        const filePath = join(stageDir, `${stageTag(stageId, clean, ep.generation)}.stage`);
        const fd = openSync(filePath, "wx", 0o600);
        let registered = false;
        try {
          if (request.data.byteLength > 0) {
            writeSync(fd, request.data, 0, request.data.byteLength, 0);
          }
          closeSync(fd);
          stages.set(key, {
            filePath,
            machine: request.machine,
            path: clean,
            generation: ep.generation,
            size: request.data.byteLength,
            createdAtMs: opts.clock.now().getTime(),
          });
          totalStagedBytes += request.data.byteLength;
          registered = true;
        } catch (err) {
          try {
            closeSync(fd);
          } catch {
            // Already closed.
          }
          if (!registered) {
            try {
              unlinkSync(filePath);
            } catch {
              // Ignore ENOENT on cleanup.
            }
          }
          throw err;
        }
      } else {
        const entry = stages.get(key);
        if (!entry) {
          throw new Refusal(Reason.SW_TRANSFER_RESUME_EXPIRED, "staged upload no longer retained")
            .withAction("exec")
            .withResource(request.machine);
        }
        if (entry.generation !== ep.generation) {
          removeStage(key);
          throw new Refusal(Reason.SW_TRANSFER_GENERATION_CHANGED, "machine generation changed during upload")
            .withAction("exec")
            .withResource(request.machine);
        }
        if (entry.size !== request.offset) {
          throw new Refusal(
            Reason.SW_TRANSFER_INTEGRITY,
            `staged upload offset ${request.offset} does not match current size ${entry.size}`,
          )
            .withAction("exec")
            .withResource(request.machine);
        }
        if (totalStagedBytes + request.data.byteLength > maxStaged) {
          throw new Refusal(Reason.SW_TRANSFER_NO_SPACE, "provider transfer staging budget exceeded")
            .withAction("exec")
            .withResource(request.machine);
        }
        const fd = openSync(entry.filePath, "r+");
        try {
          if (request.data.byteLength > 0) {
            writeSync(fd, request.data, 0, request.data.byteLength, request.offset);
          }
        } finally {
          closeSync(fd);
        }
        entry.size += request.data.byteLength;
        totalStagedBytes += request.data.byteLength;
      }

      return TransferReply.ok({
        bytes_written: request.data.byteLength,
        chunk_sha256: sha256HexBytes(request.data),
      });
    },

    async commitStagedFile(cx, request): Promise<FileTransferReply<CommitStagedReply>> {
      pruneExpired();
      const clean = validateTransferPath(request.path, request.machine);
      const stageId = validateStageId(request.stage_id, request.machine);
      const key = `${request.machine}\0${clean}\0${stageId}`;
      const entry = stages.get(key);
      if (!entry) {
        throw new Refusal(Reason.SW_TRANSFER_RESUME_EXPIRED, "staged upload no longer retained")
          .withAction("exec")
          .withResource(request.machine);
      }

      try {
        const expectedSha = normalizeSha256Hex(request.expected_sha256, request.machine);
        const mode = validateTransferMode(request.mode, request.machine);
        const epReply = await opts.resolveEndpoint(cx, request.machine, clean);
        if (epReply.kind === "not_running") return epReply;
        const ep = epReply.value;
        if (entry.generation !== ep.generation) {
          throw new Refusal(Reason.SW_TRANSFER_GENERATION_CHANGED, "machine generation changed before commit")
            .withAction("exec")
            .withResource(request.machine);
        }

        // Stream-verify staged file size and SHA-256 before uploading.
        const st = statSync(entry.filePath);
        const hasher = createHash("sha256");
        const rfd = openSync(entry.filePath, "r");
        const buf = Buffer.alloc(65_536);
        let actualSize = 0;
        try {
          while (true) {
            const n = readSync(rfd, buf, 0, buf.length, null);
            if (n === 0) break;
            hasher.update(buf.subarray(0, n));
            actualSize += n;
          }
        } finally {
          closeSync(rfd);
        }
        const actualSha = hasher.digest("hex");
        if (actualSize !== st.size || actualSize !== request.expected_size || actualSha !== expectedSha) {
          throw new Refusal(Reason.SW_TRANSFER_INTEGRITY, "staged file size or SHA-256 mismatch")
            .withAction("exec")
            .withResource(request.machine);
        }

        const form = ep.multipartField ? multipartEnvelope(ep.multipartField, clean) : undefined;
        const headers: Record<string, string> = {
          ...(ep.headers ?? {}),
          "Content-Type": form?.contentType ?? "application/octet-stream",
        };

        async function* bodyStream(): AsyncGenerator<Uint8Array> {
          if (form) yield form.head;
          const fd = openSync(entry!.filePath, "r");
          const chunk = Buffer.alloc(65_536);
          try {
            while (true) {
              const n = readSync(fd, chunk, 0, chunk.length, null);
              if (n === 0) break;
              yield new Uint8Array(chunk.subarray(0, n));
            }
          } finally {
            closeSync(fd);
          }
          if (form) yield form.tail;
        }

        const uploadRes = await opts.net.uploadFrom(ep.destination, {
          method: ep.uploadMethod ?? "POST",
          path: ep.uploadPath,
          headers,
          source: bodyStream(),
          timeoutMs: 120_000,
          signal: cx.signal,
        });
        if (uploadRes.status < 200 || uploadRes.status >= 300) {
          throw new Refusal(
            Reason.SW_PROVIDER_FAILED,
            `${opts.provider} native upload failed with HTTP ${uploadRes.status}`,
          )
            .withAction("exec")
            .withResource(request.machine);
        }

        // H8: Apply requested mode remotely and independently verify remote size, SHA-256, and mode.
        if (opts.fallback.chmodFile) {
          const chmodRes = await opts.fallback.chmodFile(cx, request.machine, clean, mode);
          if (chmodRes.kind === "not_running") return chmodRes;
        }
        const verified = await opts.fallback.statFile(cx, { machine: request.machine, path: clean });
        if (verified.kind === "not_running") return verified;
        const rv = verified.value;
        if (!rv.exists || rv.kind !== "regular" || rv.size !== actualSize || rv.sha256 !== actualSha) {
          throw new Refusal(
            Reason.SW_TRANSFER_INTEGRITY,
            `${opts.provider} remote verification failed after HTTP ${uploadRes.status}: stored content or size does not match uploaded digest`,
          )
            .withAction("exec")
            .withResource(request.machine);
        }
        if (rv.mode !== mode) {
          throw new Refusal(
            Reason.SW_TRANSFER_INTEGRITY,
            `${opts.provider} remote file mode 0o${(rv.mode ?? 0).toString(8)} does not match requested mode 0o${mode.toString(8)}`,
          )
            .withAction("exec")
            .withResource(request.machine);
        }
        return TransferReply.ok({ size: rv.size, sha256: rv.sha256, mode: rv.mode });
      } finally {
        removeStage(key);
      }
    },

    async abortStagedFile(_cx, request): Promise<FileTransferReply<void>> {
      const clean = validateTransferPath(request.path, request.machine);
      const stageId = validateStageId(request.stage_id, request.machine);
      removeStage(`${request.machine}\0${clean}\0${stageId}`);
      return TransferReply.ok(undefined);
    },
  };
}
