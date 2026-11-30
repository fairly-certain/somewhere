import type { AllocationReceipt, Resource, TransitionReceipt } from "../../../../sdk/ts/provider-sdk/src/types.ts";

export const MEMORY_MIB = 1024;
export const CPU_LIMIT = 2;
export const BOX_LIMIT = 8;
export const INPUT_BYTES = 512 * 1024;
export const OUTPUT_BYTES = 16 * 1024;
export const MAX_RUN_MS = 60_000;

export const IMAGE = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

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

export type CommandResult =
  | { kind: "not_running"; state: Resource["state"] }
  | { kind: "exited"; status: number; stdout: string; stderr: string; truncated: boolean };
