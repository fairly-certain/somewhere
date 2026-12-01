import { posix } from "node:path";
import type { AllocationReceipt, Resource, TransitionReceipt } from "../../../../sdk/ts/provider-sdk/src/types.ts";

export const MEMORY_MIB = 1024;
export const CPU_LIMIT = 2;
export const BOX_LIMIT = 8;
export const INPUT_BYTES = 512 * 1024;
export const OUTPUT_BYTES = 16 * 1024;
export const MAX_RUN_MS = 60_000;

export const IMAGE = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

export function isAllowedGuestCwd(cwd: string): boolean {
  if (typeof cwd !== "string" || cwd.includes("\0")) return false;
  const normalized = posix.normalize(cwd);
  return normalized === cwd && (cwd === "/root" || cwd.startsWith("/root/"));
}

export async function collectBoundedOutput(
  reader: { next(): Promise<string | null> },
  limit = OUTPUT_BYTES,
): Promise<{ text: string; truncated: boolean }> {
  const chunks: string[] = [];
  let size = 0;
  let full = false;
  let truncated = false;
  for (let part = await reader.next(); part !== null; part = await reader.next()) {
    if (part.includes("\ufffd")) truncated = true;
    if (full || size >= limit) {
      if (part.length > 0) truncated = true;
      continue;
    }
    const remaining = limit - size;
    const partBytes = Buffer.byteLength(part, "utf8");
    if (partBytes <= remaining) {
      chunks.push(part);
      size += partBytes;
      continue;
    }
    // Truncate on a Unicode code-point boundary so multi-byte characters are never split.
    let end = 0;
    let bytes = 0;
    for (const ch of part) {
      const chBytes = Buffer.byteLength(ch, "utf8");
      if (bytes + chBytes > remaining) break;
      bytes += chBytes;
      end += ch.length;
    }
    if (end > 0) {
      chunks.push(part.slice(0, end));
      size += bytes;
    }
    full = true;
    truncated = true;
  }
  return { text: chunks.join(""), truncated };
}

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
