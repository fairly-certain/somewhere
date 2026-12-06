/**
 * Deterministic fake `LimaRunner` for testing `bridge/server.ts` and `src/provider.ts`
 * over a real Unix socket on both Linux and macOS without `limactl` installed.
 *
 * Uses `portableShellExec` from `@somewhere/provider-sdk` for `limactl shell` execution
 * and real per-VM temporary home directories so `limactl clone` preserves/restores disk state.
 */
import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { portableShellExec } from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  DEFAULT_LIMA_GUEST_HOME,
  type LimaExecOptions,
  type LimaExecResult,
  type LimaListEntry,
  type LimaRunner,
} from "../bridge/server.ts";

export interface FakeLimaVm {
  name: string;
  status: "Running" | "Stopped";
  arch: string;
  cpus: number;
  memory: number;
  homeDir: string;
}

export interface FakeLimaController {
  runner: LimaRunner;
  vms: Map<string, FakeLimaVm>;
  history: string[][];
  setAvailable(available: boolean): void;
  failNext(cmd: string, message?: string): void;
  delayNext(cmd: string, ms: number): void;
  timeoutNextShell(): void;
}

const enc = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, "utf8"));

export function createFakeLimaRunner(
  workDir: string,
  guestHome = DEFAULT_LIMA_GUEST_HOME,
): FakeLimaController {
  const vms = new Map<string, FakeLimaVm>();
  const history: string[][] = [];
  let available = true;
  const pendingFailures = new Map<string, string>();
  const pendingDelays = new Map<string, number>();
  let forceNextShellTimeout = false;
  const normalizedHome = guestHome.replace(/\/+$/, "") || "/";

  const homePathFor = (vmName: string): string =>
    join(workDir, `lima-vm-${vmName.replace(/[^a-zA-Z0-9._-]/g, "_")}`);

  const mapGuestCwd = (vm: FakeLimaVm, guestCwd: string): string => {
    if (guestCwd === normalizedHome) return vm.homeDir;
    const prefix = normalizedHome === "/" ? "/" : `${normalizedHome}/`;
    if (guestCwd.startsWith(prefix)) {
      return join(vm.homeDir, guestCwd.slice(prefix.length));
    }
    return vm.homeDir;
  };

  const runner: LimaRunner = {
    async exec(args: string[], options?: LimaExecOptions): Promise<LimaExecResult> {
      history.push([...args]);
      if (!available) {
        return { exitCode: 127, stdout: new Uint8Array(), stderr: enc("limactl: command not found\n") };
      }

      const cmd = args[0] ?? "";
      if (pendingDelays.has(cmd)) {
        const ms = pendingDelays.get(cmd)!;
        pendingDelays.delete(cmd);
        await Bun.sleep(ms);
      }
      if (pendingFailures.has(cmd)) {
        const msg = pendingFailures.get(cmd)!;
        pendingFailures.delete(cmd);
        return { exitCode: 1, stdout: new Uint8Array(), stderr: enc(`${msg}\n`) };
      }

      if (cmd === "--version") {
        return { exitCode: 0, stdout: enc("limactl version 2.3.0-mock\n"), stderr: new Uint8Array() };
      }

      if (cmd === "list" && args.includes("--json")) {
        const lines: string[] = [];
        for (const vm of vms.values()) {
          const entry: LimaListEntry = {
            name: vm.name,
            status: vm.status,
            arch: vm.arch,
            cpus: vm.cpus,
            memory: vm.memory,
          };
          lines.push(JSON.stringify(entry));
        }
        return {
          exitCode: 0,
          stdout: enc(lines.join("\n") + (lines.length ? "\n" : "")),
          stderr: new Uint8Array(),
        };
      }

      if (cmd === "create") {
        let name = "";
        let cpus = 2;
        let memoryGib = 2;
        let arch = process.arch === "arm64" ? "aarch64" : "x86_64";
        for (const arg of args.slice(1)) {
          if (arg === "--mount=none") {
            return {
              exitCode: 1,
              stdout: new Uint8Array(),
              stderr: enc("unknown flag syntax --mount=none (use boolean --mount-none)\n"),
            };
          }
          if (arg.startsWith("--name=")) name = arg.slice("--name=".length);
          else if (arg.startsWith("--cpus=")) cpus = Number(arg.slice("--cpus=".length)) || 2;
          else if (arg.startsWith("--memory=")) memoryGib = Number(arg.slice("--memory=".length)) || 2;
          else if (arg.startsWith("--arch=")) arch = arg.slice("--arch=".length);
        }
        if (!name) {
          return { exitCode: 1, stdout: new Uint8Array(), stderr: enc("missing --name\n") };
        }
        if (vms.has(name)) {
          return { exitCode: 1, stdout: new Uint8Array(), stderr: enc(`instance ${name} already exists\n`) };
        }
        const homeDir = homePathFor(name);
        mkdirSync(homeDir, { recursive: true });
        vms.set(name, {
          name,
          status: "Stopped",
          arch,
          cpus,
          memory: memoryGib * 1024 * 1024 * 1024,
          homeDir,
        });
        return { exitCode: 0, stdout: new Uint8Array(), stderr: new Uint8Array() };
      }

      if (cmd === "start" || cmd === "stop") {
        const name = args[1] ?? "";
        const vm = vms.get(name);
        if (!vm) {
          return { exitCode: 1, stdout: new Uint8Array(), stderr: enc(`instance ${name} not found\n`) };
        }
        vm.status = cmd === "start" ? "Running" : "Stopped";
        return { exitCode: 0, stdout: new Uint8Array(), stderr: new Uint8Array() };
      }

      if (cmd === "delete") {
        const name = args[args.length - 1] ?? "";
        const vm = vms.get(name);
        if (!vm) {
          return { exitCode: 1, stdout: new Uint8Array(), stderr: enc(`instance ${name} not found\n`) };
        }
        vms.delete(name);
        rmSync(vm.homeDir, { recursive: true, force: true });
        return { exitCode: 0, stdout: new Uint8Array(), stderr: new Uint8Array() };
      }

      if (cmd === "clone") {
        const srcName = args[1] ?? "";
        const dstName = args[2] ?? "";
        const src = vms.get(srcName);
        if (!src) {
          return { exitCode: 1, stdout: new Uint8Array(), stderr: enc(`source ${srcName} not found\n`) };
        }
        if (src.status !== "Stopped") {
          return { exitCode: 1, stdout: new Uint8Array(), stderr: enc(`source ${srcName} must be stopped to clone\n`) };
        }
        if (vms.has(dstName)) {
          return { exitCode: 1, stdout: new Uint8Array(), stderr: enc(`destination ${dstName} already exists\n`) };
        }
        const dstHome = homePathFor(dstName);
        rmSync(dstHome, { recursive: true, force: true });
        mkdirSync(dstHome, { recursive: true });
        if (existsSync(src.homeDir)) {
          cpSync(src.homeDir, dstHome, { recursive: true });
        }
        vms.set(dstName, {
          name: dstName,
          status: "Stopped",
          arch: src.arch,
          cpus: src.cpus,
          memory: src.memory,
          homeDir: dstHome,
        });
        return { exitCode: 0, stdout: new Uint8Array(), stderr: new Uint8Array() };
      }

      if (cmd === "shell") {
        if (forceNextShellTimeout) {
          forceNextShellTimeout = false;
          return { exitCode: 137, stdout: new Uint8Array(), stderr: new Uint8Array(), timedOut: true };
        }
        // Expected shape: shell --workdir <cwd> <vmName> -- [env K=V ...] sh -c 'exec "$@"' sh <argv...>
        let workdir = normalizedHome;
        let idx = 1;
        while (idx < args.length && args[idx] !== "--") {
          if (args[idx] === "--workdir" && idx + 1 < args.length) {
            workdir = args[idx + 1]!;
            idx += 2;
          } else {
            break;
          }
        }
        const vmName = args[idx] ?? "";
        const sepIdx = args.indexOf("--", idx);
        const vm = vms.get(vmName);
        if (!vm) {
          return { exitCode: 1, stdout: new Uint8Array(), stderr: enc(`instance ${vmName} not found\n`) };
        }
        if (vm.status !== "Running") {
          return { exitCode: 1, stdout: new Uint8Array(), stderr: enc(`instance ${vmName} is not running\n`) };
        }
        const tail = sepIdx >= 0 ? args.slice(sepIdx + 1) : [];
        const extraEnv: Record<string, string> = { HOME: vm.homeDir };
        let cmdIdx = 0;
        if (tail[0] === "env") {
          cmdIdx = 1;
          while (cmdIdx < tail.length && tail[cmdIdx]!.includes("=")) {
            const pair = tail[cmdIdx]!;
            const eq = pair.indexOf("=");
            extraEnv[pair.slice(0, eq)] = pair.slice(eq + 1);
            cmdIdx++;
          }
        }
        // Unwrap `sh -c 'exec "$@"' sh <argv...>` wrapper cleanly
        if (
          tail[cmdIdx] === "sh" &&
          tail[cmdIdx + 1] === "-c" &&
          tail[cmdIdx + 2] === 'exec "$@"' &&
          tail[cmdIdx + 3] === "sh"
        ) {
          cmdIdx += 4;
        }
        const execArgv = tail.slice(cmdIdx);
        if (execArgv.length === 0) {
          return { exitCode: 1, stdout: new Uint8Array(), stderr: enc("empty command\n") };
        }
        const hostCwd = mapGuestCwd(vm, workdir);
        if (!existsSync(hostCwd)) {
          return {
            exitCode: 1,
            stdout: new Uint8Array(),
            stderr: enc(`workdir does not exist: ${workdir}\n`),
          };
        }
        const ran = await portableShellExec(execArgv, {
          cwd: hostCwd,
          env: extraEnv,
          stdin: options?.stdin,
          timeoutMs: options?.timeoutMs,
        });
        return {
          exitCode: ran.exitCode,
          stdout: ran.stdoutBytes,
          stderr: ran.stderrBytes,
        };
      }

      return { exitCode: 1, stdout: new Uint8Array(), stderr: enc(`unsupported limactl command: ${args.join(" ")}\n`) };
    },
  };

  return {
    runner,
    vms,
    history,
    setAvailable(flag: boolean) {
      available = flag;
    },
    failNext(cmd: string, message = `injected ${cmd} failure`) {
      pendingFailures.set(cmd, message);
    },
    delayNext(cmd: string, ms: number) {
      pendingDelays.set(cmd, ms);
    },
    timeoutNextShell() {
      forceNextShellTimeout = true;
    },
  };
}
