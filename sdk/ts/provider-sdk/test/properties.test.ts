import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildStagedFileVerifyCommand,
  buildStagedScriptRunCommand,
  buildStagedStdinRunCommand,
  canonicalDigest,
  canonicalDigestOfText,
  canonicalizeText,
  canonicalizeValue,
  deriveAttemptKey,
  OutcomeUnknown,
  parseStagedFileVerification,
  requireExitStatus,
  sha256Hex,
  shellQuote,
  stageStdinVerified,
  type GuestExec,
  type JsonValue,
} from "../src/index.ts";

/** Deterministic Mulberry32 PRNG for reproducible property-based tests. */
interface Rng {
  readonly seed: number;
  nextU32(): number;
  nextFloat(): number;
  int(minInclusive: number, maxInclusive: number): number;
  bool(probability?: number): boolean;
  pick<T>(items: readonly T[]): T;
  shuffle<T>(items: readonly T[]): T[];
  bytes(length: number): Uint8Array;
}

function createRng(seed: number): Rng {
  let state = seed >>> 0;
  const nextU32 = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return (t ^ (t >>> 14)) >>> 0;
  };
  const nextFloat = (): number => nextU32() / 0x1_0000_0000;
  const int = (minInclusive: number, maxInclusive: number): number =>
    minInclusive + Math.floor(nextFloat() * (maxInclusive - minInclusive + 1));
  const bool = (probability = 0.5): boolean => nextFloat() < probability;
  const pick = <T>(items: readonly T[]): T => {
    if (items.length === 0) throw new RangeError("cannot pick from empty array");
    return items[int(0, items.length - 1)]!;
  };
  const shuffle = <T>(items: readonly T[]): T[] => {
    const copy = items.slice();
    for (let i = copy.length - 1; i > 0; i--) {
      const j = int(0, i);
      const tmp = copy[i]!;
      copy[i] = copy[j]!;
      copy[j] = tmp;
    }
    return copy;
  };
  const bytes = (length: number): Uint8Array => {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      out[i] = nextU32() & 0xff;
    }
    return out;
  };
  return { seed: seed >>> 0, nextU32, nextFloat, int, bool, pick, shuffle, bytes };
}

const BASE_SEED = 0x2026_1206;

const scratchRoot = mkdtempSync(join(tmpdir(), "sw-sdk-props-"));
afterAll(() => {
  rmSync(scratchRoot, { recursive: true, force: true });
});

const ADVERSARIAL_ATOMS: readonly string[] = [
  "",
  " ",
  "   leading and trailing spaces   ",
  "'",
  "''",
  "'''",
  "'\\''",
  '"',
  '""',
  '\\"',
  "\\",
  "\\\\",
  "\\n",
  "\n",
  "\n\n\n",
  "\r\n",
  "\r",
  "\t",
  "(",
  "((",
  "((1+2))",
  ")",
  "( subshell )",
  "# comment",
  "# swallow )",
  "before # inline comment\nafter # trailing comment",
  "$SW_INJECT_CANARY",
  "${SW_INJECT_CANARY}",
  "$(printf '%s' \"$SW_INJECT_CANARY\")",
  "`printf '%s' \"$SW_INJECT_CANARY\"`",
  "$((1/0))",
  "$0",
  "$?",
  "$$",
  "$!",
  "-n",
  "-e",
  "--",
  "!",
  "*",
  "?",
  "[a-z]",
  "{a,b}",
  "~root",
  "a; printf '%s' \"$SW_INJECT_CANARY\"; b",
  "a && printf '%s' \"$SW_INJECT_CANARY\" || b",
  "a | cat",
  "café λ 日本語 🦀 🧪",
  "zero\u200bwidth\ufeffbom",
  "high-bmp-\ue000-vs-astral-\ud83d\ude80",
];

function generateAdversarialStrings(rng: Rng, count: number): string[] {
  const out: string[] = [...ADVERSARIAL_ATOMS];
  const joiners = ["", " ", "\n", "\r\n", "\t", "'", '"', "\\", "#", "(", ")", ";", "|", "&"];
  while (out.length < count) {
    const partsCount = rng.int(1, 5);
    let s = "";
    for (let i = 0; i < partsCount; i++) {
      if (i > 0) s += rng.pick(joiners);
      s += rng.pick(ADVERSARIAL_ATOMS);
    }
    out.push(s);
  }
  return out.slice(0, count);
}

async function runShell(
  shellBin: string,
  script: string,
  env?: Record<string, string>,
): Promise<{ exitCode: number; stdout: Uint8Array; stderr: string }> {
  const isBash = shellBin === "bash" || shellBin.endsWith("/bash");
  const args = isBash ? [shellBin, "--norc", "--noprofile", "-c", script] : [shellBin, "-c", script];
  const childEnv: Record<string, string | undefined> = {
    ...process.env,
    SW_INJECT_CANARY: "PWNED_FROM_ENV",
    ...(env ?? {}),
  };
  delete childEnv.BASH_ENV;
  delete childEnv.ENV;
  delete childEnv.SSH_CLIENT;
  delete childEnv.SSH_CONNECTION;
  delete childEnv.SSH_TTY;
  const proc = Bun.spawn(args, {
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
    env: childEnv,
  });
  const [stdoutBuf, stderr, exitCode] = await Promise.all([
    new Response(proc.stdout).arrayBuffer(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { exitCode, stdout: new Uint8Array(stdoutBuf), stderr };
}

describe("Property 1: shell quoting & exec-hardening round-trip safety", () => {
  test("shellQuote and staged command/stdin wrappers preserve exact bytes and exit codes across 160+ adversarial strings", async () => {
    const rng = createRng(BASE_SEED ^ 0x01);
    const cases = generateAdversarialStrings(rng, 168);
    expect(cases.length).toBe(168);

    const dir = join(scratchRoot, "prop1");
    mkdirSync(dir, { recursive: true });
    const pwnMarker = join(dir, "injected-marker");

    const shells = ["/bin/sh"];
    const bash = Bun.which("bash");
    if (bash && bash !== "/bin/sh") shells.push(bash);
    const bashOrSh = bash ?? "/bin/sh";

    // 1) All 168 adversarial strings round-trip through `shellQuote` and staged subshell/eval
    //    framing (`( cmd\n)` + sentinel-preserving `eval " ${__sw_c%x}"`) in `/bin/sh` & `bash`
    //    with exact UTF-8 byte preservation, exact exit codes, and zero injection/comment swallowing.
    const quoteScript = cases.map((s) => `printf '%s\\000' ${shellQuote(s)}`).join("; ");

    const evalEntries = cases.slice(0, 160).map((literal, idx) => {
      let expectedExit = rng.int(0, 254);
      if (expectedExit >= 125) expectedExit += 1;
      if (idx === 0) expectedExit = 0;
      const quoted = shellQuote(literal);
      const commentTail = `# trailing comment $(touch ${shellQuote(pwnMarker)}) ) $((1/0))`;
      let cmdText: string;
      switch (idx % 4) {
        case 0:
          // Leading `(` guards against `((` arithmetic evaluation in bash.
          cmdText = `( printf '%s' ${quoted} ); exit ${expectedExit}`;
          break;
        case 1:
          // Trailing `#` comment with NO trailing newline guards against `)` swallowing.
          cmdText = `printf '%s' ${quoted}; exit ${expectedExit} ${commentTail}`;
          break;
        case 2:
          // Multi-line script with leading `#` comment and trailing newlines.
          cmdText = `# header ${commentTail}\n( printf '%s' ${quoted} )\nexit ${expectedExit}\n\n`;
          break;
        default:
          // Leading spaces and `--` option terminator.
          cmdText = `   printf -- '%s' ${quoted}; exit ${expectedExit} ${commentTail}`;
          break;
      }
      // Exercise both `buildStagedScriptRunCommand`'s `eval " ${__sw_c%x}"` sentinel framing
      // and `buildStagedStdinRunCommand` / detached runner's `( ${command}\n)` subshell framing.
      const snippet =
        idx % 2 === 0
          ? `(__sw_c=${shellQuote(cmdText + "x")}; eval " \${__sw_c%x}")`
          : `( ${cmdText}\n)`;
      return { idx, literal, expectedExit, snippet };
    });

    const evalBatchScript = evalEntries
      .map((e) => `( ${e.snippet} ); printf '\\000%d\\000' "$?"`)
      .join("; ");

    // 2) Concurrently run 12 full disk-staged `buildStagedScriptRunCommand`,
    //    `buildStagedStdinRunCommand`, `buildStagedFileVerifyCommand`, and `stageStdinVerified`
    //    invocations (exercising real `sha256sum`, `wc -c`, chunk assembly, and file cleanup).
    const fullDiskCases = Array.from({ length: 12 }, (_, k) => {
      const literal = cases[(k * 9 + 3) % cases.length]!;
      const stdinBytes =
        k % 3 === 0
          ? Buffer.from(rng.bytes(rng.int(0, 80)))
          : Buffer.from(cases[(k * 11 + 5) % cases.length]!, "utf8");
      const expectedExit = (k * 13 + 7) % 120;
      const stdinPath = join(dir, `in-${k}`);
      const scriptPath = join(dir, `sc-${k}`);
      const outPath = join(dir, `out-${k}`);
      writeFileSync(stdinPath, stdinBytes);
      const commentTail = `# comment $(touch ${shellQuote(pwnMarker)}) )`;
      const scriptText = `( cat; printf '|%s' ${shellQuote(literal)} ); exit ${expectedExit} ${commentTail}`;
      const scriptBytes = Buffer.from(scriptText, "utf8");
      writeFileSync(scriptPath, scriptBytes);

      const cmd =
        k % 2 === 0
          ? buildStagedStdinRunCommand({
              remotePath: stdinPath,
              sha256: sha256Hex(stdinBytes),
              command: buildStagedScriptRunCommand({
                remotePath: scriptPath,
                sha256: sha256Hex(scriptBytes),
                label: "sw-prop",
              }),
              label: "sw-prop",
            })
          : buildStagedStdinRunCommand({
              remotePath: stdinPath,
              sha256: sha256Hex(stdinBytes),
              command: scriptText,
              label: "sw-prop",
            });
      if (k % 2 !== 0) rmSync(scriptPath, { force: true });
      return {
        k,
        stdinPath,
        scriptPath,
        outPath,
        expectedExit,
        expectedOut: Buffer.concat([stdinBytes, Buffer.from(`|${literal}`, "utf8")]),
        cmd,
      };
    });

    const [quoteResults, evalResults] = await Promise.all([
      Promise.all(shells.map((sh) => runShell(sh, quoteScript))),
      Promise.all(shells.map((sh) => runShell(sh, evalBatchScript))),
      Promise.all(
        [0, 1, 2].map(async (shard) => {
          const group = fullDiskCases.slice(shard * 4, (shard + 1) * 4);
          const sh = shard % 2 === 0 ? "/bin/sh" : bashOrSh;
          const script = group
            .map((c) => `( ${c.cmd} ) >${shellQuote(c.outPath)}; printf '%d:%d\\n' ${c.k} "$?"`)
            .join("; ");
          const res = await runShell(sh, script);
          expect(res.exitCode, res.stderr).toBe(0);
          const lines = Buffer.from(res.stdout).toString("utf8").trim().split("\n");
          for (let i = 0; i < group.length; i++) {
            const c = group[i]!;
            expect(lines[i]).toBe(`${c.k}:${c.expectedExit}`);
            expect(readFileSync(c.outPath).equals(c.expectedOut)).toBe(true);
            expect(existsSync(c.stdinPath)).toBe(false);
            expect(existsSync(c.scriptPath)).toBe(false);
          }
        }),
      ),
      (async () => {
        const stageDir = join(dir, "verified-stage");
        mkdirSync(stageDir, { recursive: true });
        const exec: GuestExec = async (command) => {
          const r = await runShell("/bin/sh", command);
          return {
            kind: "ran",
            exitCode: r.exitCode,
            stdout: Buffer.from(r.stdout).toString("utf8"),
            stderr: r.stderr,
          };
        };
        const rawStdin = Buffer.concat([
          Buffer.from(rng.bytes(90)),
          Buffer.from("\0'\"$(printf '%s' \"$SW_INJECT_CANARY\")\n# comment\n🦀", "utf8"),
        ]);
        const staged = await stageStdinVerified({
          exec,
          stdin: rawStdin,
          instanceId: "prop-inst",
          key: "prop-key",
          resource: "vm-prop",
          label: "sw-prop",
          chunkBytes: 50,
          concurrency: 2,
          tmpDir: stageDir,
        });
        expect(staged.kind).toBe("staged");
        if (staged.kind !== "staged") throw new Error("unreachable");

        const verifyOut = await runShell(
          "/bin/sh",
          buildStagedFileVerifyCommand({
            remotePath: staged.remotePath,
            expectedBytes: rawStdin.byteLength,
            expectedSha256: staged.digest,
            label: "sw-prop",
          }),
        );
        expect(verifyOut.exitCode).toBe(0);
        expect(parseStagedFileVerification(Buffer.from(verifyOut.stdout).toString("utf8"))).toEqual({
          bytes: rawStdin.byteLength,
          sha256: staged.digest,
        });

        const consumeRes = await runShell(
          bashOrSh,
          buildStagedStdinRunCommand({
            remotePath: staged.remotePath,
            sha256: staged.digest,
            command: `( cat ); exit 29 # trailing comment )`,
            label: "sw-prop",
          }),
        );
        expect(consumeRes.exitCode).toBe(29);
        expect(Buffer.from(consumeRes.stdout).equals(rawStdin)).toBe(true);
        expect(existsSync(staged.remotePath)).toBe(false);

        const tampered = join(stageDir, "tampered");
        writeFileSync(tampered, "tampered\n");
        const tamperedRes = await runShell(
          "/bin/sh",
          buildStagedScriptRunCommand({ remotePath: tampered, sha256: "0".repeat(64), label: "sw-prop" }),
        );
        expect(tamperedRes.exitCode).toBe(125);
        expect(existsSync(tampered)).toBe(false);
      })(),
    ]);

    for (let sIdx = 0; sIdx < shells.length; sIdx++) {
      const sh = shells[sIdx]!;
      const qRes = quoteResults[sIdx]!;
      expect(qRes.exitCode, `shell=${sh} stderr=${qRes.stderr}`).toBe(0);
      expect(qRes.stderr).toBe("");
      const qFrames = splitNullFrames(qRes.stdout);
      expect(qFrames.length).toBe(cases.length);
      for (let i = 0; i < cases.length; i++) {
        const text = Buffer.from(qFrames[i]!).toString("utf8");
        expect(text, `shell=${sh} idx=${i}`).toBe(cases[i]!);
        expect(text.includes("PWNED_FROM_ENV")).toBe(false);
      }

      const eRes = evalResults[sIdx]!;
      expect(eRes.exitCode, `shell=${sh} stderr=${eRes.stderr}`).toBe(0);
      expect(eRes.stderr).toBe("");
      const eFrames = splitNullFrames(eRes.stdout);
      expect(eFrames.length).toBe(evalEntries.length * 2);
      for (let i = 0; i < evalEntries.length; i++) {
        const entry = evalEntries[i]!;
        const actualOut = Buffer.from(eFrames[i * 2]!).toString("utf8");
        const actualRc = Number(Buffer.from(eFrames[i * 2 + 1]!).toString("utf8"));
        expect(actualOut, `shell=${sh} evalIdx=${i}`).toBe(entry.literal);
        expect(actualRc, `shell=${sh} evalIdx=${i}`).toBe(entry.expectedExit);
        expect(actualOut.includes("PWNED_FROM_ENV")).toBe(false);
      }
    }

    expect(existsSync(pwnMarker)).toBe(false);
  });
});

function splitNullFrames(buf: Uint8Array): Uint8Array[] {
  const frames: Uint8Array[] = [];
  let start = 0;
  for (let i = 0; i < buf.byteLength; i++) {
    if (buf[i] === 0) {
      frames.push(buf.subarray(start, i));
      start = i + 1;
    }
  }
  return frames;
}

describe("Property 2: RFC 8785 canonical JSON & AttemptKey permutation invariance", () => {
  const KEY_POOL = [
    "",
    "a",
    "b",
    "z",
    "A",
    "0",
    "1",
    "2",
    "10",
    "00",
    "__proto__",
    "constructor",
    "toString",
    "quote\"slash\\",
    "ctrl\u0000\u0008\t\n\r\u001f",
    "bmp-high-\ue000",
    "astral-\ud83d\ude80",
    "sw.attempt",
    "sw.instance",
  ];

  function genJsonValue(rng: Rng, depth: number): JsonValue {
    if (depth >= 3 || rng.bool(0.4)) {
      switch (rng.int(0, 6)) {
        case 0:
          return null;
        case 1:
          return rng.bool();
        case 2:
          return rng.bool(0.15) ? -0 : rng.int(-1_000_000, 1_000_000);
        case 3:
          return Number((rng.nextFloat() * 2000 - 1000).toPrecision(rng.int(1, 12)));
        case 4:
          return rng.pick([0, -0, 1e20, 1e21, 1e-6, 1e-7, Number.MAX_SAFE_INTEGER, -Number.MAX_SAFE_INTEGER]);
        default:
          return rng.pick([...KEY_POOL, ...ADVERSARIAL_ATOMS.slice(0, 16)]);
      }
    }
    if (rng.bool(0.35)) {
      const len = rng.int(0, 4);
      return Array.from({ length: len }, () => genJsonValue(rng, depth + 1));
    }
    const keys = rng.shuffle(KEY_POOL).slice(0, rng.int(0, 5));
    const obj: { [k: string]: JsonValue } = Object.create(null) as { [k: string]: JsonValue };
    for (const k of keys) {
      obj[k] = genJsonValue(rng, depth + 1);
    }
    return obj;
  }

  function permuteObjectKeys(rng: Rng, value: JsonValue): JsonValue {
    if (value === null || typeof value !== "object") {
      return value;
    }
    if (Array.isArray(value)) {
      return value.map((item) => permuteObjectKeys(rng, item));
    }
    const entries = rng.shuffle(Object.entries(value));
    const out: { [k: string]: JsonValue } = Object.create(null) as { [k: string]: JsonValue };
    for (const [k, v] of entries) {
      out[k] = permuteObjectKeys(rng, v);
    }
    return out;
  }

  function encodeJsonStringWithRandomEscapes(rng: Rng, s: string): string {
    let out = '"';
    for (let i = 0; i < s.length; i++) {
      const code = s.charCodeAt(i);
      if (code === 0x22) {
        out += '\\"';
      } else if (code === 0x5c) {
        out += "\\\\";
      } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < s.length) {
        const low = s.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          if (rng.bool(0.5)) {
            const hiHex = code.toString(16).padStart(4, "0");
            const loHex = low.toString(16).padStart(4, "0");
            out +=
              "\\u" +
              (rng.bool() ? hiHex.toUpperCase() : hiHex) +
              "\\u" +
              (rng.bool() ? loHex.toUpperCase() : loHex);
          } else {
            out += s[i]! + s[i + 1]!;
          }
          i++;
        } else {
          out += `\\u${code.toString(16).padStart(4, "0")}`;
        }
      } else if (code < 0x20 || rng.bool(0.2)) {
        const hex = code.toString(16).padStart(4, "0");
        out += "\\u" + (rng.bool() ? hex.toUpperCase() : hex.toLowerCase());
      } else {
        out += s[i]!;
      }
    }
    out += '"';
    return out;
  }

  function formatPermutedJsonText(rng: Rng, value: JsonValue): string {
    const ws = () => rng.pick(["", " ", "\n  ", "\t", " \r\n "]);
    if (value === null) return `${ws()}null${ws()}`;
    if (typeof value === "boolean") return `${ws()}${value ? "true" : "false"}${ws()}`;
    if (typeof value === "number") {
      const raw = Object.is(value, -0) ? "-0.0e0" : String(value);
      return `${ws()}${raw}${ws()}`;
    }
    if (typeof value === "string") {
      return `${ws()}${encodeJsonStringWithRandomEscapes(rng, value)}${ws()}`;
    }
    if (Array.isArray(value)) {
      const items = value.map((item) => formatPermutedJsonText(rng, item));
      return `${ws()}[${ws()}${items.join(`,${ws()}`)}${ws()}]${ws()}`;
    }
    const entries = rng.shuffle(Object.entries(value));
    const members = entries.map(
      ([k, v]) => `${encodeJsonStringWithRandomEscapes(rng, k)}${ws()}:${ws()}${formatPermutedJsonText(rng, v)}`,
    );
    return `${ws()}{${ws()}${members.join(`,${ws()}`)}${ws()}}${ws()}`;
  }

  test("permuting nested object key order always yields byte-identical canonical JSON and digests", () => {
    const rng = createRng(BASE_SEED ^ 0x04);

    for (let i = 0; i < 160; i++) {
      const base = genJsonValue(rng, 0);
      const permA = permuteObjectKeys(rng, base);
      const permB = permuteObjectKeys(rng, base);
      const rawTextA = formatPermutedJsonText(rng, permA);
      const rawTextB = formatPermutedJsonText(rng, permB);

      const canonBase = canonicalizeValue(base);
      const canonA = canonicalizeValue(permA);
      const canonB = canonicalizeValue(permB);
      const canonTextA = canonicalizeText(rawTextA);
      const canonTextB = canonicalizeText(rawTextB);

      expect(canonA, `seed=${rng.seed} iter=${i}`).toBe(canonBase);
      expect(canonB, `seed=${rng.seed} iter=${i}`).toBe(canonBase);
      expect(canonTextA, `seed=${rng.seed} iter=${i}`).toBe(canonBase);
      expect(canonTextB, `seed=${rng.seed} iter=${i}`).toBe(canonBase);
      // Canonicalization is idempotent.
      expect(canonicalizeText(canonBase), `seed=${rng.seed} iter=${i}`).toBe(canonBase);

      const digestBase = canonicalDigest(base);
      expect(digestBase).toMatch(/^sha256:[0-9a-f]{64}$/);
      expect(canonicalDigest(permA), `seed=${rng.seed} iter=${i}`).toBe(digestBase);
      expect(canonicalDigest(permB), `seed=${rng.seed} iter=${i}`).toBe(digestBase);
      expect(canonicalDigestOfText(rawTextA), `seed=${rng.seed} iter=${i}`).toBe(digestBase);
      expect(canonicalDigestOfText(rawTextB), `seed=${rng.seed} iter=${i}`).toBe(digestBase);
    }
  });

  test("deriveAttemptKey is deterministic, collision-free on distinct inputs, and request-key-order invariant", () => {
    const rng = createRng(BASE_SEED ^ 0x05);
    const seen = new Map<string, string>();

    for (let i = 0; i < 200; i++) {
      const opId = `op_${rng.nextU32().toString(16).padStart(8, "0")}_${i}`;
      const restart = rng.int(0, 50);
      const key1 = deriveAttemptKey(opId, restart);
      const key2 = deriveAttemptKey(opId, restart);
      expect(key1).toBe(key2);
      expect(key1).toMatch(/^[0-9a-f]{32}$/);

      const label = `${opId}:${restart}`;
      expect(seen.has(key1)).toBe(false);
      seen.set(key1, label);

      // Next restart always produces a distinct AttemptKey.
      expect(deriveAttemptKey(opId, restart + 1)).not.toBe(key1);

      // Pairing AttemptKey with a canonical request envelope is invariant under key permutation.
      const payload = genJsonValue(rng, 1);
      const envA = { attempt: key1, spec: permuteObjectKeys(rng, payload), action: "allocate" };
      const envB = { action: "allocate", spec: permuteObjectKeys(rng, payload), attempt: key2 };
      expect(canonicalDigest(envA)).toBe(canonicalDigest(envB));
    }
  });
});

describe("Property 3: requireExitStatus totality", () => {
  const NAMED_SIGNALS: ReadonlyArray<readonly [string, number]> = [
    ["HUP", 1],
    ["INT", 2],
    ["QUIT", 3],
    ["ILL", 4],
    ["TRAP", 5],
    ["ABRT", 6],
    ["BUS", 7],
    ["FPE", 8],
    ["KILL", 9],
    ["USR1", 10],
    ["SEGV", 11],
    ["USR2", 12],
    ["PIPE", 13],
    ["ALRM", 14],
    ["TERM", 15],
    ["CHLD", 17],
    ["CONT", 18],
    ["STOP", 19],
    ["TSTP", 20],
  ];

  test("valid non-negative safe integers and POSIX signals map deterministically; -0 normalizes to +0", () => {
    const rng = createRng(BASE_SEED ^ 0x06);

    expect(Object.is(requireExitStatus(0, "prop"), 0)).toBe(true);
    expect(Object.is(requireExitStatus(-0, "prop"), 0)).toBe(true);
    expect(requireExitStatus(0, "prop", { signal: 0 })).toBe(0);
    expect(requireExitStatus(0, "prop", { signal: "   " })).toBe(0);
    expect(requireExitStatus(42, "prop", { signal: null })).toBe(42);

    for (let code = 0; code <= 255; code++) {
      expect(requireExitStatus(code, "prop")).toBe(code);
    }
    for (let i = 0; i < 150; i++) {
      const n = rng.int(0, 1_000_000);
      expect(requireExitStatus(n, "prop")).toBe(n);
    }

    for (const [name, num] of NAMED_SIGNALS) {
      expect(requireExitStatus(null, "prop", { signal: name })).toBe(128 + num);
      expect(requireExitStatus(undefined, "prop", { signal: `SIG${name}` })).toBe(128 + num);
      expect(requireExitStatus(null, "prop", { signal: `  sig${name.toLowerCase()}  ` })).toBe(128 + num);
      expect(requireExitStatus(null, "prop", { signal: num })).toBe(128 + num);
      expect(requireExitStatus(null, "prop", { signal: String(num) })).toBe(128 + num);
      expect(requireExitStatus(0, "prop", { signal: name })).toBe(128 + num);
      expect(requireExitStatus(-1, "prop", { signal: name })).toBe(128 + num);
    }
  });

  test("malformed statuses, negative integers, non-integers, invalid signals, and stream errors ALWAYS throw OutcomeUnknown", () => {
    const rng = createRng(BASE_SEED ^ 0x07);

    const fixedMalformedRaw: unknown[] = [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      -1,
      -2,
      -127,
      -255,
      Number.MIN_SAFE_INTEGER,
      Number.MAX_SAFE_INTEGER + 1,
      -Number.MAX_SAFE_INTEGER - 1,
      0.5,
      1.5,
      -0.5,
      1e-9,
      null,
      undefined,
      false,
      true,
      "",
      " ",
      "0",
      "1",
      "-1",
      "NaN",
      "SIGTERM",
      {},
      { status: 0 },
      { valueOf: () => 0 },
      [],
      [0],
      0n,
      1n,
      Symbol("exit"),
      () => 0,
    ];

    for (let i = 0; i < 200; i++) {
      switch (rng.int(0, 5)) {
        case 0:
          fixedMalformedRaw.push(-rng.int(1, 1_000_000));
          break;
        case 1:
          fixedMalformedRaw.push(rng.int(-10_000, 10_000) + rng.int(1, 999) / 1000);
          break;
        case 2:
          fixedMalformedRaw.push(String(rng.int(-100, 255)));
          break;
        case 3:
          fixedMalformedRaw.push({ exitCode: rng.int(0, 255) });
          break;
        case 4:
          fixedMalformedRaw.push([rng.int(0, 255)]);
          break;
        default:
          fixedMalformedRaw.push(BigInt(rng.int(-100, 100)));
          break;
      }
    }

    for (const bad of fixedMalformedRaw) {
      let caught: unknown;
      try {
        const unexpected = requireExitStatus(bad, "prop-bad");
        throw new Error(`expected OutcomeUnknown, got ${String(unexpected)}`);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(OutcomeUnknown);
    }

    const malformedSignals: unknown[] = [
      -1,
      -9,
      1.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.MAX_SAFE_INTEGER + 1,
      "0",
      "SIG0",
      "-9",
      "SIG-9",
      "SIGFAKE",
      "UNKNOWN",
      "constructor",
      "toString",
      "__proto__",
      true,
      false,
      {},
      [],
    ];

    for (const badSig of malformedSignals) {
      expect(() => requireExitStatus(0, "prop-sig", { signal: badSig })).toThrow(OutcomeUnknown);
      expect(() => requireExitStatus(null, "prop-sig", { signal: badSig })).toThrow(OutcomeUnknown);
    }

    for (const errMsg of ["stream truncated", "OOM", "reset by peer", " x "]) {
      expect(() => requireExitStatus(0, "prop-err", { error: errMsg })).toThrow(OutcomeUnknown);
      expect(() => requireExitStatus(null, "prop-err", { signal: "KILL", error: errMsg })).toThrow(OutcomeUnknown);
    }
  });
});
