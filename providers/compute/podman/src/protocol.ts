import type { AllocationReceipt, Resource, TransitionReceipt } from "../../../../sdk/ts/provider-sdk/src/types.ts";

export const MEMORY_MIB = 1024;
export const CPU_LIMIT = 2;
export const CONTAINER_LIMIT = 8;
export const INPUT_BYTES = 512 * 1024;
export const OUTPUT_BYTES = 16 * 1024;
export const MAX_RUN_MS = 60_000;
export const GUEST_HOME = "/tmp";

export const IMAGE = "docker.io/library/busybox@sha256:f6a95d611e0a8780fabdb2aec43e31275b2720dfefa3e41b16835bfc42454478";

export type WriteVerb = "allocate" | "delete" | "start" | "stop";
export type Receipt = AllocationReceipt | TransitionReceipt;
export type Reconciliation =
  | { kind: "absent" }
  | { kind: "unknown"; why: string }
  | { kind: "completed"; receipt: Receipt };

export interface Effect {
  key: string;
  fingerprint: string;
  verb: WriteVerb;
  target: string;
}

export interface Create extends Effect {
  verb: "allocate";
  cpus: number;
  memory_mib: number;
  metadata: Record<string, string>;
}

export interface TargetChange extends Effect {
  verb: "delete" | "start" | "stop";
  generation?: number;
}

export interface Command {
  key: string;
  target: string;
  argv: string[];
  cwd: string;
  env: Record<string, string>;
  stdin?: string;
  timeout_ms: number;
}

export interface CommandOutput {
  stdout: string;
  stderr: string;
  truncated: boolean;
}

export type CommandResult =
  | { kind: "not_running"; state: Resource["state"] }
  | ({ kind: "exited"; status: number } & CommandOutput);
