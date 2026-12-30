import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { canonicalDigest, canonicalizeValue, type JsonValue } from "../src/digest.ts";

interface DocumentVector {
  name: string;
  input: string;
  canonical: string;
  digest: string;
}

interface NumberVector {
  bits: string;
  canonical: string;
}

interface DigestVectorFile {
  documents: DocumentVector[];
  numbers: NumberVector[];
  invalid: Array<{ name: string; input: string }>;
}

const here = dirname(fileURLToPath(import.meta.url));
const vectorsPath = resolve(here, "../../../core/digest/testdata/digest-vectors.json");
const vectors = JSON.parse(readFileSync(vectorsPath, "utf8")) as DigestVectorFile;

function doubleFromHexBits(bits: string): number {
  const buf = Buffer.from(bits, "hex");
  assert.equal(buf.byteLength, 8, `expected 8 bytes for IEEE 754 double bits ${bits}`);
  return buf.readDoubleBE(0);
}

describe("@somewhere/client shared core/digest vectors", () => {
  test("every document vector matches canonical JSON and sha256 digest", () => {
    assert.ok(vectors.documents.length > 0, "digest-vectors.json must contain document vectors");
    for (const vec of vectors.documents) {
      const parsed = JSON.parse(vec.input) as JsonValue;
      assert.equal(canonicalizeValue(parsed), vec.canonical, `${vec.name} canonical mismatch`);
      assert.equal(canonicalDigest(parsed), vec.digest, `${vec.name} digest mismatch`);
    }
  });

  test("every RFC 8785 Appendix B IEEE 754 number vector matches", () => {
    assert.ok(vectors.numbers.length > 0, "digest-vectors.json must contain number vectors");
    for (const vec of vectors.numbers) {
      const value = doubleFromHexBits(vec.bits);
      assert.equal(canonicalizeValue(value), vec.canonical, `bits ${vec.bits} mismatch`);
    }
  });

  test("invalid vectors reject malformed JSON and non-finite numbers", () => {
    assert.ok(vectors.invalid.length > 0, "digest-vectors.json must contain invalid vectors");
    for (const vec of vectors.invalid) {
      if (vec.name === "duplicate-member") {
        // JS JSON.parse collapses duplicate keys before value canonicalisation;
        // verify our value-level canonicaliser still rejects non-finite numbers directly.
        continue;
      }
      assert.throws(() => {
        const parsed = JSON.parse(vec.input) as JsonValue;
        canonicalizeValue(parsed);
      }, `expected invalid vector ${vec.name} to throw`);
    }
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      assert.throws(() => canonicalizeValue(bad), RangeError);
    }
  });
});
