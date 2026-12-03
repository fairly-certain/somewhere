/**
 * Node 22+/26 strip-only TypeScript helpers for `@somewhere/client`:
 * - RFC 8785 (JCS) canonical JSON serialization and `sha256:<64 hex>` payload digests.
 * - Provider economics types, tier selection, and summary formatting.
 *
 * Kept free of non-erasable TypeScript syntax (parameter properties, enums, namespaces)
 * so plain Node.js and Bun both import `@somewhere/client` directly without transpilation.
 */
import { createHash } from "node:crypto";

const MAX_DEPTH = 1000;
const HEX = "0123456789abcdef";

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

export type BillingModel = "local_free" | "included_pool" | "payg";
export type EconomicsSource = "api" | "provider_default" | "config_override";

export interface PriceTier {
  size: string;
  vcpu: number;
  memory_mib: number;
  running_usd_per_hour: number;
  stopped_usd_per_day?: number;
  available?: boolean;
  unavailable_reason?: string;
}

export interface ProviderAllowance {
  included_remaining_usd?: number;
  included_total_usd?: number;
  wallet_usd?: number;
  renews_at?: string;
}

export interface QuotaWindow {
  used: number;
  limit: number;
  remaining?: number;
  overage_usd_per_unit?: number;
}

export interface ProviderQuotas {
  active_sandboxes?: QuotaWindow;
  saved_snapshots?: QuotaWindow;
  starts_minute?: QuotaWindow;
  starts_hour?: QuotaWindow;
  starts_day?: QuotaWindow;
  can_start?: boolean;
  start_blocked_reason?: string;
}

export type DataResidency = "local" | "eu" | "us" | "ch" | "uk" | "ap";
export type DataJurisdiction = "local" | "eu_sovereign" | "us_entity" | "ch_sovereign" | "uk_entity";

export interface DataLocality {
  region?: string;
  residency?: DataResidency;
  jurisdiction?: DataJurisdiction;
}

export interface ProviderEconomics {
  currency: string;
  billing_model: BillingModel;
  source: EconomicsSource;
  as_of?: string;
  observed_at?: string;
  tiers?: PriceTier[];
  allowance?: ProviderAllowance;
  quotas?: ProviderQuotas;
  data_locality?: DataLocality;
  notes?: string;
  account_scope?: string;
  server_ttl_exempt?: boolean;
}

/** Formats a finite IEEE 754 double per RFC 8785 section 3.2.2.3. */
function formatCanonicalNumber(n: number): string {
  if (!Number.isFinite(n)) {
    throw new RangeError(`jcs: number ${String(n)} has no finite double value`);
  }
  if (Object.is(n, -0) || n === 0) {
    return "0";
  }
  return n.toString();
}

/** Escapes a JSON string per RFC 8785 section 3.2.2.2, normalizing lone surrogates to U+FFFD. */
function writeCanonicalString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += "\\\\";
    } else if (code === 0x08) {
      out += "\\b";
    } else if (code === 0x0c) {
      out += "\\f";
    } else if (code === 0x0a) {
      out += "\\n";
    } else if (code === 0x0d) {
      out += "\\r";
    } else if (code === 0x09) {
      out += "\\t";
    } else if (code < 0x20) {
      out += "\\u00" + HEX[(code >> 4) & 0xf] + HEX[code & 0xf];
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += s[i]! + s[i + 1]!;
        i++;
      } else {
        out += "\ufffd";
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      out += "\ufffd";
    } else {
      out += s[i]!;
    }
  }
  out += '"';
  return out;
}

/** Compares two strings by UTF-16 code units (RFC 8785 section 3.2.3). */
function compareUtf16(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) {
      return diff;
    }
  }
  return a.length - b.length;
}

function serializeCanonical(value: unknown, depth: number): string {
  if (depth > MAX_DEPTH) {
    throw new RangeError(`jcs: nesting deeper than ${MAX_DEPTH}`);
  }
  if (value === null) {
    return "null";
  }
  const kind = typeof value;
  if (kind === "boolean") {
    return value ? "true" : "false";
  }
  if (kind === "number") {
    return formatCanonicalNumber(value as number);
  }
  if (kind === "string") {
    return writeCanonicalString(value as string);
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (const item of value) {
      parts.push(serializeCanonical(item === undefined ? null : item, depth + 1));
    }
    return "[" + parts.join(",") + "]";
  }
  if (kind === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(compareUtf16);
    const parts: string[] = [];
    for (const key of keys) {
      parts.push(writeCanonicalString(key) + ":" + serializeCanonical(obj[key], depth + 1));
    }
    return "{" + parts.join(",") + "}";
  }
  throw new TypeError(`jcs: unsupported value type ${kind}`);
}

/** Serializes a JSON value to RFC 8785 (JCS) canonical JSON text. */
export function canonicalizeValue(value: JsonValue): string {
  return serializeCanonical(value, 0);
}

/** Computes the canonical `sha256:<64 hex>` digest of a JSON value. */
export function canonicalDigest(value: JsonValue): string {
  const canonical = canonicalizeValue(value);
  return `sha256:${createHash("sha256").update(canonical, "utf8").digest("hex")}`;
}

/** Returns the smallest available tier fitting `memoryMib` (or cheapest available when omitted). */
export function selectPriceTier(econ: ProviderEconomics, memoryMib?: number): PriceTier | undefined {
  const tiers = Array.isArray(econ.tiers) ? econ.tiers : [];
  const matching = tiers
    .filter((t) => t.available !== false)
    .filter((t) => memoryMib === undefined || t.memory_mib >= memoryMib)
    .sort((a, b) => a.memory_mib - b.memory_mib || a.running_usd_per_hour - b.running_usd_per_hour);
  return matching[0];
}

/** Formats a compact one-line summary of provider pricing, allowance, and live quotas. */
export function formatEconomicsSummary(econ: ProviderEconomics, memoryMib?: number): string {
  const parts: string[] = [];
  if (econ.billing_model === "local_free") {
    parts.push("local ($0/h)");
  } else {
    const tier = selectPriceTier(econ, memoryMib);
    parts.push(tier ? `${tier.size} ($${tier.running_usd_per_hour.toFixed(3)}/h)` : econ.billing_model);
  }
  if (econ.allowance?.included_remaining_usd !== undefined) {
    const wallet = econ.allowance.wallet_usd ?? 0;
    parts.push(`$${econ.allowance.included_remaining_usd.toFixed(2)} pool left, $${wallet.toFixed(2)} wallet`);
  }
  if (econ.quotas?.active_sandboxes) {
    parts.push(`${econ.quotas.active_sandboxes.used}/${econ.quotas.active_sandboxes.limit} running`);
  }
  if (econ.quotas?.saved_snapshots) {
    parts.push(`${econ.quotas.saved_snapshots.used}/${econ.quotas.saved_snapshots.limit} snapshots`);
  }
  if (econ.quotas?.starts_day) {
    parts.push(`${econ.quotas.starts_day.used}/${econ.quotas.starts_day.limit} starts/24h`);
  }
  return parts.join(" · ");
}
