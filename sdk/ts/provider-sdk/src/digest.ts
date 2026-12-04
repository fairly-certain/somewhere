/**
 * RFC 8785 (JCS) canonical JSON and Forge SHA-256 digests (`sha256:<64 hex>`),
 * plus deterministic attempt-key derivation matching `forge-digest` and `forge-compute`.
 */
import { createHash } from "node:crypto";

const MAX_DEPTH = 1000;
const HEX = "0123456789abcdef";

export class CanonicalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CanonicalError";
  }
}

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

/** Formats a finite IEEE 754 double per RFC 8785 section 3.2.2.3 (ECMAScript Number.toString). */
export function formatCanonicalNumber(n: number): string {
  if (!Number.isFinite(n)) {
    throw new CanonicalError(`jcs: number ${String(n)} has no finite double value`);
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
    throw new CanonicalError(`jcs: nesting deeper than ${MAX_DEPTH}`);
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
  throw new CanonicalError(`jcs: unsupported value type ${kind}`);
}

/**
 * Strict RFC 8259 JSON parser for canonicalizing raw JSON text: rejects duplicate
 * object members, trailing data, non-finite numbers, and nesting deeper than 1000.
 * Lone surrogate escapes decode as U+FFFD to match `forge-digest`.
 */
class StrictJsonParser {
  private at = 0;

  constructor(private readonly text: string) {}

  parse(): JsonValue {
    this.skipSpace();
    const val = this.parseValue(0);
    this.skipSpace();
    if (this.at !== this.text.length) {
      throw new CanonicalError(`jcs: data after the JSON value at byte ${this.at}`);
    }
    return val;
  }

  private peek(): number {
    return this.at < this.text.length ? this.text.charCodeAt(this.at) : -1;
  }

  private skipSpace(): void {
    while (this.at < this.text.length) {
      const c = this.text.charCodeAt(this.at);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        this.at++;
      } else {
        break;
      }
    }
  }

  private parseValue(depth: number): JsonValue {
    if (depth > MAX_DEPTH) {
      throw new CanonicalError(`jcs: nesting deeper than ${MAX_DEPTH} at byte ${this.at}`);
    }
    const c = this.peek();
    if (c === 0x7b) return this.parseObject(depth);
    if (c === 0x5b) return this.parseArray(depth);
    if (c === 0x22) return this.parseString();
    if (c === 0x74) return this.parseLiteral("true", true);
    if (c === 0x66) return this.parseLiteral("false", false);
    if (c === 0x6e) return this.parseLiteral("null", null);
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return this.parseNumber();
    throw new CanonicalError(`jcs: unexpected character at byte ${this.at}`);
  }

  private parseLiteral<T extends JsonValue>(word: string, value: T): T {
    if (!this.text.startsWith(word, this.at)) {
      throw new CanonicalError(`jcs: invalid literal at byte ${this.at}`);
    }
    this.at += word.length;
    return value;
  }

  private parseObject(depth: number): { [key: string]: JsonValue } {
    this.at++; // '{'
    this.skipSpace();
    const out: { [key: string]: JsonValue } = Object.create(null) as { [key: string]: JsonValue };
    const seen = new Set<string>();
    if (this.peek() === 0x7d) {
      this.at++;
      return out;
    }
    while (true) {
      if (this.peek() !== 0x22) {
        throw new CanonicalError(`jcs: expected string member name at byte ${this.at}`);
      }
      const keyStart = this.at;
      const key = this.parseString();
      if (seen.has(key)) {
        throw new CanonicalError(`jcs: duplicate member ${JSON.stringify(key)} at byte ${keyStart}`);
      }
      seen.add(key);
      this.skipSpace();
      if (this.peek() !== 0x3a) {
        throw new CanonicalError(`jcs: expected ':' at byte ${this.at}`);
      }
      this.at++;
      this.skipSpace();
      out[key] = this.parseValue(depth + 1);
      this.skipSpace();
      const next = this.peek();
      if (next === 0x2c) {
        this.at++;
        this.skipSpace();
        continue;
      }
      if (next === 0x7d) {
        this.at++;
        return out;
      }
      throw new CanonicalError(`jcs: expected ',' or '}' at byte ${this.at}`);
    }
  }

  private parseArray(depth: number): JsonValue[] {
    this.at++; // '['
    this.skipSpace();
    const out: JsonValue[] = [];
    if (this.peek() === 0x5d) {
      this.at++;
      return out;
    }
    while (true) {
      out.push(this.parseValue(depth + 1));
      this.skipSpace();
      const next = this.peek();
      if (next === 0x2c) {
        this.at++;
        this.skipSpace();
        continue;
      }
      if (next === 0x5d) {
        this.at++;
        return out;
      }
      throw new CanonicalError(`jcs: expected ',' or ']' at byte ${this.at}`);
    }
  }

  private parseString(): string {
    this.at++; // '"'
    let out = "";
    while (this.at < this.text.length) {
      const c = this.text.charCodeAt(this.at);
      if (c === 0x22) {
        this.at++;
        return out;
      }
      if (c < 0x20) {
        throw new CanonicalError(`jcs: unescaped control character at byte ${this.at}`);
      }
      if (c === 0x5c) {
        this.at++;
        if (this.at >= this.text.length) {
          throw new CanonicalError(`jcs: unterminated escape at byte ${this.at}`);
        }
        const esc = this.text.charCodeAt(this.at++);
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            const unit = this.parseHex4();
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (
                this.at + 6 <= this.text.length &&
                this.text.charCodeAt(this.at) === 0x5c &&
                this.text.charCodeAt(this.at + 1) === 0x75
              ) {
                const saved = this.at;
                this.at += 2;
                const low = this.parseHex4();
                if (low >= 0xdc00 && low <= 0xdfff) {
                  out += String.fromCharCode(unit, low);
                } else {
                  this.at = saved;
                  out += "\ufffd";
                }
              } else {
                out += "\ufffd";
              }
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              out += "\ufffd";
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw new CanonicalError(`jcs: invalid escape at byte ${this.at - 1}`);
        }
      } else if (c >= 0xd800 && c <= 0xdbff) {
        const next = this.at + 1 < this.text.length ? this.text.charCodeAt(this.at + 1) : 0;
        if (next >= 0xdc00 && next <= 0xdfff) {
          out += this.text[this.at]! + this.text[this.at + 1]!;
          this.at += 2;
        } else {
          out += "\ufffd";
          this.at++;
        }
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        out += "\ufffd";
        this.at++;
      } else {
        out += this.text[this.at]!;
        this.at++;
      }
    }
    throw new CanonicalError(`jcs: unterminated string at byte ${this.at}`);
  }

  private parseHex4(): number {
    if (this.at + 4 > this.text.length) {
      throw new CanonicalError(`jcs: short \\u escape at byte ${this.at}`);
    }
    let val = 0;
    for (let i = 0; i < 4; i++) {
      const c = this.text.charCodeAt(this.at++);
      let digit = -1;
      if (c >= 0x30 && c <= 0x39) digit = c - 0x30;
      else if (c >= 0x61 && c <= 0x66) digit = c - 0x61 + 10;
      else if (c >= 0x41 && c <= 0x46) digit = c - 0x41 + 10;
      if (digit < 0) {
        throw new CanonicalError(`jcs: invalid hex digit at byte ${this.at - 1}`);
      }
      val = (val << 4) | digit;
    }
    return val;
  }

  private parseNumber(): number {
    const start = this.at;
    if (this.peek() === 0x2d) this.at++;
    const first = this.peek();
    if (first === 0x30) {
      this.at++;
    } else if (first >= 0x31 && first <= 0x39) {
      this.at++;
      while (this.peek() >= 0x30 && this.peek() <= 0x39) this.at++;
    } else {
      throw new CanonicalError(`jcs: invalid number at byte ${this.at}`);
    }
    if (this.peek() === 0x2e) {
      this.at++;
      if (!(this.peek() >= 0x30 && this.peek() <= 0x39)) {
        throw new CanonicalError(`jcs: expected fraction digit at byte ${this.at}`);
      }
      while (this.peek() >= 0x30 && this.peek() <= 0x39) this.at++;
    }
    const exp = this.peek();
    if (exp === 0x65 || exp === 0x45) {
      this.at++;
      if (this.peek() === 0x2b || this.peek() === 0x2d) this.at++;
      if (!(this.peek() >= 0x30 && this.peek() <= 0x39)) {
        throw new CanonicalError(`jcs: expected exponent digit at byte ${this.at}`);
      }
      while (this.peek() >= 0x30 && this.peek() <= 0x39) this.at++;
    }
    const raw = this.text.slice(start, this.at);
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new CanonicalError(`jcs: number ${raw} has no finite double value`);
    }
    return num;
  }
}

/** Canonicalizes a raw JSON text according to RFC 8785. */
export function canonicalizeText(text: string): string {
  const parsed = new StrictJsonParser(text).parse();
  return serializeCanonical(parsed, 0);
}

/** Canonicalizes a JSON-compatible JS value according to RFC 8785. */
export function canonicalizeValue(value: unknown): string {
  return serializeCanonical(value, 0);
}

/** Computes the Forge `sha256:<hex>` digest of a JSON-compatible JS value. */
export function canonicalDigest(value: unknown): string {
  const canonical = canonicalizeValue(value);
  return "sha256:" + createHash("sha256").update(canonical, "utf8").digest("hex");
}

/** Computes the Forge `sha256:<hex>` digest of a raw JSON text. */
export function canonicalDigestOfText(text: string): string {
  const canonical = canonicalizeText(text);
  return "sha256:" + createHash("sha256").update(canonical, "utf8").digest("hex");
}

/**
 * Derives Forge's 32-hex-character `AttemptKey` from an attempt's operation ID and restart count,
 * matching `forge_compute::AttemptKey::of`.
 */
export function deriveAttemptKey(operation: string, restart: number): string {
  return createHash("sha256")
    .update(`forge-attempt:${operation}:${restart}`, "utf8")
    .digest("hex")
    .slice(0, 32);
}

/** Resolves an RFC 6901 JSON Pointer against `doc`; `undefined` when any step is absent. */
export function resolveJsonPointer(doc: unknown, pointer: string): unknown {
  if (pointer === "") return doc;
  if (!pointer.startsWith("/")) return undefined;
  let cur: unknown = doc;
  for (const raw of pointer.slice(1).split("/")) {
    const part = raw.replace(/~1/g, "/").replace(/~0/g, "~");
    if (cur === null || typeof cur !== "object") return undefined;
    if (Array.isArray(cur)) {
      const idx = Number(part);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return undefined;
      cur = cur[idx];
    } else {
      cur = (cur as Record<string, unknown>)[part];
    }
  }
  return cur;
}
