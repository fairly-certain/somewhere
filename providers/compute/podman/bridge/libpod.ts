import { randomBytes } from "node:crypto";
import { dirname, isAbsolute, relative } from "node:path";
import { GUEST_HOME, IMAGE, OUTPUT_BYTES, type Command, type CommandOutput, type CommandResult, type Create } from "../src/protocol.ts";

const API = "/v5.7.0/libpod";
const GUEST_USER = "65534:65534";
export const NATIVE_ID = /^[a-f0-9]{64}$/;
export const OWNER_LABEL = "io.somewhere.podman.owner";
export const INTENT_LABEL = "io.somewhere.podman.intent";

export interface Container {
  Id: string;
  Name: string;
  ImageDigest: string;
  State: { Status: string; StartedAt: string; FinishedAt: string };
  Config: { User: string; WorkingDir: string; Labels: Record<string, string> };
  HostConfig: {
    Memory: number; CpuQuota: number; CpuPeriod: number; PidsLimit: number;
    NetworkMode: string; SecurityOpt: string[]; Privileged: boolean;
    Binds: unknown[]; Devices: unknown[];
  };
  EffectiveCaps: unknown[] | null;
  Mounts: unknown[];
}

interface Info {
  host: {
    security: { rootless: boolean; seccompEnabled: boolean };
    cgroupVersion: string;
    cgroupControllers: string[];
  };
  store: { graphRoot: string; runRoot: string };
  version: { APIVersion: string; OsArch: string };
}

export class Libpod {
  constructor(private readonly socket: string) {}

  private async request(method: string, route: string, body?: unknown, timeoutMs = 10_000) {
    return fetch(`http://localhost${API}${route}`, {
      unix: this.socket, method, redirect: "error", signal: AbortSignal.timeout(timeoutMs),
      ...(body === undefined ? {} : {headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)}),
    });
  }

  private async checked(response: Response, ...expected: number[]) {
    if (!expected.includes(response.status)) {
      throw new Error(`native Libpod returned HTTP ${response.status}: ${(await response.text()).slice(0, 400)}`);
    }
    return response;
  }

  async ping() {
    await this.checked(await this.request("GET", "/_ping", undefined, 2500), 200);
  }

  async readiness() {
    const response = await this.checked(await this.request("GET", "/info", undefined, 2500), 200);
    const info = await response.json() as Info;
    const directory = dirname(this.socket);
    const within = (path: string) => {
      const suffix = relative(directory, path);
      return isAbsolute(path) && suffix !== "" && !isAbsolute(suffix) && suffix !== ".." && !suffix.startsWith("../");
    };
    if (!/^5\.7\.\d+$/.test(info.version.APIVersion) || info.version.OsArch !== "linux/amd64" ||
        !info.host.security.rootless || !info.host.security.seccompEnabled ||
        info.host.cgroupVersion !== "v2" ||
        !["cpu", "memory", "pids"].every((c) => info.host.cgroupControllers.includes(c)) ||
        !within(info.store.graphRoot) || !within(info.store.runRoot) || info.store.graphRoot === info.store.runRoot) {
      throw new Error("Podman needs native Libpod 5.7, rootless seccomp, delegated cgroup v2 controllers and private storage");
    }
    const image = await this.request("GET", `/images/${encodeURIComponent(IMAGE)}/exists`, undefined, 2500);
    if (image.status !== 204) throw new Error("the pinned BusyBox image is missing from the private Podman store");
  }

  async inspect(target: string): Promise<Container | null> {
    const result = await this.request("GET", `/containers/${encodeURIComponent(target)}/json`);
    if (result.status === 404) return null;
    return (await this.checked(result, 200)).json() as Promise<Container>;
  }

  async create(change: Create, name: string, owner: string) {
    const result = await this.request("POST", "/containers/create", {
      name, image: IMAGE,
      entrypoint: ["/bin/sleep"], command: ["2147483647"],
      work_dir: GUEST_HOME, user: GUEST_USER, env: {HOME: GUEST_HOME},
      netns: {nsmode: "none"}, pidns: {nsmode: "private"}, ipcns: {nsmode: "private"},
      utsns: {nsmode: "private"}, privileged: false, no_new_privileges: true, cap_drop: ["all"],
      cgroups_mode: "enabled", seccomp_policy: "default", image_volume_mode: "ignore",
      restart_policy: "no", stop_signal: 9, log_configuration: {driver: "none"},
      resource_limits: {
        memory: {limit: change.memory_mib * 1024 ** 2, swap: change.memory_mib * 1024 ** 2},
        cpu: {quota: change.cpus * 100_000, period: 100_000}, pids: {limit: 256},
      },
      labels: {[OWNER_LABEL]: owner, [INTENT_LABEL]: change.fingerprint},
    });
    const data = await (await this.checked(result, 201)).json() as {Id: string};
    if (!NATIVE_ID.test(data.Id)) throw new Error("Libpod returned an invalid container ID");
    return data.Id;
  }

  matches(change: Create, container: Container) {
    const host = container.HostConfig;
    return container.ImageDigest === IMAGE.split("@")[1] && container.Config.User === GUEST_USER &&
      container.Config.WorkingDir === GUEST_HOME && host.Memory === change.memory_mib * 1024 ** 2 &&
      host.CpuQuota === change.cpus * 100_000 && host.CpuPeriod === 100_000 && host.PidsLimit === 256 &&
      host.NetworkMode === "none" && host.Privileged === false &&
      host.SecurityOpt.includes("no-new-privileges") && !container.EffectiveCaps?.length &&
      host.Binds.length === 0 && host.Devices.length === 0 && container.Mounts.length === 0;
  }

  async transition(id: string, verb: "start" | "stop") {
    const suffix = verb === "stop" ? "/stop?timeout=1" : "/start";
    await this.checked(await this.request("POST", `/containers/${id}${suffix}`), 204, 304);
  }

  async remove(id: string) {
    await this.checked(await this.request("DELETE", `/containers/${id}?force=false`), 200, 404);
  }

  async execute(id: string, command: Command): Promise<CommandResult> {
    // Set caller environment inside the timeout wrapper so it cannot change the wrapper's loader.
    const environment = Object.entries(command.env).map(([name, value]) => `${name}=${value}`);
    const input = command.stdin === undefined ? undefined : Buffer.from(command.stdin, "base64");
    const created = await this.request("POST", `/containers/${id}/exec`, {
      Cmd: ["/bin/timeout", "-s", "KILL", String(command.timeout_ms / 1000), "/bin/env", "--",
        ...environment, "/bin/sh", "-c", 'exec "$@"', "sh", ...command.argv],
      WorkingDir: command.cwd,
      AttachStdin: input !== undefined, AttachStdout: true, AttachStderr: true,
      ...(input === undefined ? {} : {DetachKeys: unusedDetachKeys(input)}),
      Tty: false, Privileged: false, User: GUEST_USER,
    }, 2500);
    const session = (await (await this.checked(created, 201)).json() as {Id: string}).Id;
    if (!NATIVE_ID.test(session)) throw new Error("Libpod returned an invalid exec session ID");

    try {
      const output = await this.attach(session, command.timeout_ms, input);
      const response = await this.checked(await this.request("GET", `/exec/${session}/json`, undefined, 2500), 200);
      const result = await response.json() as {Running: boolean; ExitCode: number; ContainerID: string};
      if (result.Running !== false || !Number.isInteger(result.ExitCode) || result.ExitCode < 0 ||
          result.ContainerID !== id) {
        throw new Error("Libpod did not confirm the command exit");
      }
      return {kind: "exited", status: result.ExitCode, ...output};
    } finally {
      await this.checked(await this.request("POST", `/exec/${session}/remove`, {Force: true}, 2500), 200, 404);
    }
  }

  private attach(id: string, timeoutMs: number, input?: Buffer) {
    // Libpod hijacks HTTP/1.1. Use a write-side shutdown to mark EOF without closing stdout.
    return new Promise<CommandOutput>((resolve, reject) => {
      const body = JSON.stringify({Detach: false, Tty: false});
      let pending: Buffer = Buffer.from([
        `POST ${API}/exec/${id}/start HTTP/1.1`, "Host: localhost", "Connection: Upgrade",
        "Upgrade: tcp", "Content-Type: application/json", `Content-Length: ${Buffer.byteLength(body)}`, "", body,
      ].join("\r\n"));
      let handshake: Buffer | undefined = Buffer.alloc(0);
      let sendingInput = false;
      const output = outputDecoder();
      const signal = AbortSignal.timeout(timeoutMs + 2000);
      void Bun.connect({
        unix: this.socket,
        socket: {
          open(socket) {
            if (signal.aborted) {
              reject(new Error("Libpod exec exceeded its attach deadline"));
              socket.terminate();
              return;
            }
            const abort = () => {
              reject(new Error("Libpod exec exceeded its attach deadline"));
              socket.terminate();
            };
            signal.addEventListener("abort", abort, {once: true});
            socket.data = abort;
            drain(socket);
          },
          drain,
          data(socket, chunk) {
            try {
              if (handshake === undefined) {
                output.push(chunk);
                return;
              }
              const received = Buffer.concat([handshake, chunk]);
              const end = received.indexOf("\r\n\r\n");
              if (end === -1 && received.length <= 8192) {
                handshake = received;
                return;
              }
              if (end < 0 || end > 8192 || !/^HTTP\/1\.1 101 /.test(received.subarray(0, end).toString("ascii"))) {
                throw new Error("native Libpod did not upgrade the exec session");
              }
              handshake = undefined;
              output.push(received.subarray(end + 4));
              if (input !== undefined) {
                pending = input;
                sendingInput = true;
                drain(socket);
              }
            } catch (error) {
              reject(error);
              socket.terminate();
            }
          },
          error(socket, error) {
            reject(error);
            socket.terminate();
          },
          close(socket) {
            if (socket.data) signal.removeEventListener("abort", socket.data);
            try {
              if (handshake !== undefined) throw new Error("Libpod closed before the exec upgrade");
              resolve(output.finish());
            } catch (error) {
              reject(error);
            }
          },
        },
        data: undefined as (() => void) | undefined,
      }).catch(reject);

      function drain(socket: import("bun").Socket<(() => void) | undefined>) {
        if (pending.length) {
          const written = socket.write(pending);
          if (written < 0) {
            reject(new Error("Libpod closed while sending exec input"));
            socket.terminate();
            return;
          }
          pending = pending.subarray(written);
        }
        if (pending.length === 0 && sendingInput) {
          sendingInput = false;
          socket.shutdown();
        }
      }
    });
  }
}

function unusedDetachKeys(input: Buffer) {
  // Libpod 5.7 interprets an empty key sequence as the default. Choose a sequence
  // absent from this payload so a binary input byte never detaches the session.
  for (;;) {
    const keys = randomBytes(16).toString("hex");
    if (!input.includes(keys)) return [...keys].join(",");
  }
}

function outputDecoder() {
  const streams = [Buffer.alloc(OUTPUT_BYTES), Buffer.alloc(OUTPUT_BYTES)];
  const offsets = [0, 0];
  const header = Buffer.alloc(8);
  let headerSize = 0;
  let remaining = 0;
  let stream = 0;
  let truncated = false;

  function consume(chunk: Buffer) {
    let offset = 0;
    while (offset < chunk.length) {
      if (remaining === 0) {
        const length = Math.min(header.length - headerSize, chunk.length - offset);
        chunk.copy(header, headerSize, offset, offset + length);
        offset += length;
        headerSize += length;
        if (headerSize !== header.length) return;
        stream = header[0]! - 1;
        if (stream !== 0 && stream !== 1) throw new Error("unexpected Libpod exec stream");
        remaining = header.readUInt32BE(4);
        headerSize = 0;
        continue;
      }
      const length = Math.min(remaining, chunk.length - offset);
      const copied = Math.min(length, OUTPUT_BYTES - offsets[stream]!);
      chunk.copy(streams[stream]!, offsets[stream], offset, offset + copied);
      offsets[stream]! += copied;
      truncated ||= copied < length;
      offset += length;
      remaining -= length;
    }
  }

  return {
    push: consume,
    finish() {
      if (remaining !== 0 || headerSize !== 0) throw new Error("Libpod ended an incomplete exec frame");
      return {stdout: streams[0]!.subarray(0, offsets[0]).toString("base64"),
        stderr: streams[1]!.subarray(0, offsets[1]).toString("base64"), truncated};
    },
  };
}
