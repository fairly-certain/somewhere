/// Pre-loaded Node.js `ws` SDK harness. Executes `process.env.SOMEWHERE_EVAL_CODE` inside an
/// `async` IIFE with `ws` in scope, captures `console.log` into `stdout`, and rolls back all
/// `ws.write`/`ws.replace` mutations automatically if the script throws.
pub(super) const JS_HARNESS: &str = r#"
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

const ROOT = process.cwd();
const ALLOW_WRITE = process.env.SOMEWHERE_EVAL_WRITE === '1';
const CODE = (() => {
  const count = Number(process.env.SOMEWHERE_EVAL_CODE_CHUNKS || '0');
  if (Number.isInteger(count) && count > 0) {
    let out = '';
    for (let i = 0; i < count; i++) out += process.env[`SOMEWHERE_EVAL_CODE_${i}`] || '';
    return out;
  }
  return process.env.SOMEWHERE_EVAL_CODE || '';
})();
const SENTINEL = '\n__SW_EVAL_ENVELOPE__';
const USER_STDOUT_CAP = 16 * 1024;
const MAX_RESULT_BYTES = 48 * 1024;
const MAX_ERROR_CHARS = 8192;

function safePath(rel) {
  if (typeof rel !== 'string' || !rel || rel.startsWith('/') || rel.startsWith('~')) {
    throw new Error(`invalid workspace path: ${rel}`);
  }
  const full = path.resolve(ROOT, rel);
  if (full !== ROOT && !full.startsWith(ROOT + path.sep)) {
    throw new Error(`path escapes workspace root: ${rel}`);
  }
  return full;
}

function sha256(buf) {
  return 'sha256:' + crypto.createHash('sha256').update(buf).digest('hex');
}

function stripAnsi(s) {
  return String(s).replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '').replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '');
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'target', '.next', '.turbo', 'coverage']);

function walkList(sub = '', opts = {}) {
  const base = sub && sub !== '.' ? safePath(sub) : ROOT;
  const maxDepth = opts.depth ?? 6;
  const hidden = Boolean(opts.hidden);
  const extFilter = Array.isArray(opts.ext) ? new Set(opts.ext.map((e) => e.replace(/^\./, '').toLowerCase())) : null;
  const maxEntries = opts.maxEntries ?? 1000;
  const out = [];
  function visit(dir, depth) {
    if (out.length >= maxEntries) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (out.length >= maxEntries) return;
      if (!hidden && e.name.startsWith('.')) continue;
      if (e.isDirectory() && SKIP_DIRS.has(e.name)) continue;
      const full = path.join(dir, e.name);
      const rel = path.relative(ROOT, full).split(path.sep).join('/');
      if (e.isDirectory()) {
        if (!extFilter) out.push({ path: rel, kind: 'directory' });
        if (depth < maxDepth) visit(full, depth + 1);
      } else if (e.isFile()) {
        if (extFilter) {
          const ext = path.extname(e.name).slice(1).toLowerCase();
          if (!extFilter.has(ext)) continue;
        }
        const st = fs.statSync(full);
        out.push({ path: rel, kind: 'file', size: st.size });
      }
    }
  }
  visit(base, 1);
  return out;
}

function searchCode(pattern, opts = {}) {
  const args = ['--json', '--no-messages', '--no-follow', '--no-config'];
  if (opts.literal) args.push('-F');
  if (opts.ignoreCase) args.push('-i');
  if (Array.isArray(opts.globs)) {
    for (const g of opts.globs) args.push('-g', String(g));
  } else if (opts.glob) {
    args.push('-g', String(opts.glob));
  }
  const target = opts.path && opts.path !== '.' ? opts.path : '.';
  safePath(target === '.' ? 'package.json' : target);
  args.push('-e', String(pattern), '--', target);
  let stdout = '';
  try {
    stdout = execFileSync('rg', args, { cwd: ROOT, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  } catch (err) {
    if (err && typeof err.stdout === 'string') stdout = err.stdout;
    else if (err && err.status !== 1) throw err;
  }
  const maxMatches = opts.maxMatches ?? 300;
  const matches = [];
  for (const line of stdout.split('\n')) {
    if (!line || matches.length >= maxMatches) continue;
    let obj;
    try { obj = JSON.parse(line); } catch { continue; }
    if (obj.type === 'match') {
      const p = (obj.data.path.text || '').replace(/^\.\//, '');
      const text = (obj.data.lines.text || '').replace(/\r?\n$/, '');
      const col = obj.data.submatches?.[0]?.start ?? 0;
      matches.push({ path: p, line: obj.data.line_number, column: col + 1, text });
    }
  }
  return matches;
}

function readText(rel, opts = {}) {
  const text = fs.readFileSync(safePath(rel), 'utf8');
  const numbered = Boolean(opts.includeLineNumbers ?? opts.lineNumbers);
  if (!opts.startLine && !opts.endLine && !numbered) return text;
  const lines = text.split('\n');
  const start = Math.max(1, opts.startLine || 1) - 1;
  const end = opts.endLine ? Math.min(lines.length, opts.endLine) : lines.length;
  const slice = lines.slice(start, end);
  if (!numbered) return slice.join('\n');
  return slice.map((line, i) => `${start + i + 1}: ${line}`).join('\n');
}

function filterTextLines(text, pattern, context = 2) {
  if (!text || !pattern) return text;
  const terms = String(pattern).split('|').map((t) => t.trim().toLowerCase()).filter(Boolean);
  if (terms.length === 0) return text;
  const lines = text.split('\n');
  const total = lines.length;
  const ctx = Math.max(0, Math.min(20, Number.isFinite(context) ? context : 2));
  const keep = new Uint8Array(total);
  let matches = 0;
  for (let i = 0; i < total; i++) {
    const lower = lines[i].toLowerCase();
    if (terms.some((t) => lower.includes(t))) {
      matches++;
      const lo = Math.max(0, i - ctx);
      const hi = Math.min(total - 1, i + ctx);
      for (let j = lo; j <= hi; j++) keep[j] = 1;
    }
  }
  if (matches === 0) return `... (0 of ${total} lines matched grep ${JSON.stringify(String(pattern))})\n`;
  let kept = 0;
  for (let i = 0; i < total; i++) kept += keep[i];
  const out = [];
  if (kept < total) out.push(`... (grep ${JSON.stringify(String(pattern))}: ${matches} matches, ${kept}/${total} lines kept)`);
  let prev = -2;
  for (let i = 0; i < total; i++) {
    if (!keep[i]) continue;
    if (prev >= 0 && i > prev + 1) out.push('--');
    out.push(`${i + 1}: ${lines[i]}`);
    prev = i;
  }
  return out.join('\n') + '\n';
}

function tailTextLines(text, maxLines) {
  if (!text || !maxLines || maxLines <= 0) return text;
  const lines = text.split('\n');
  if (lines.length <= maxLines) return text;
  const omitted = lines.length - maxLines;
  return `... (${omitted} earlier lines omitted)\n` + lines.slice(omitted).join('\n');
}

function outlineFile(rel) {
  const text = fs.readFileSync(safePath(rel), 'utf8');
  const lines = text.split('\n');
  const symbols = [];
  const rx = /^(?:export\s+(?:default\s+)?(?:declare\s+)?)?(?:async\s+)?(function|class|interface|type|enum|const)\s+([A-Za-z0-9_$]+)/;
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    const m = rx.exec(trimmed);
    if (!m) continue;
    if (m[1] === 'const' && !trimmed.startsWith('export') && !trimmed.includes('=>') && !m[2].startsWith('use')) continue;
    symbols.push({ kind: m[1], name: m[2], line: i + 1, exported: trimmed.startsWith('export'), signature: trimmed.slice(0, 140) });
  }
  return { path: rel, lines: lines.length, sha256: sha256(Buffer.from(text, 'utf8')), symbols };
}

const snapshots = new Map();
const touched = [];

function recordBefore(rel, full) {
  if (!snapshots.has(rel)) {
    if (fs.existsSync(full)) {
      snapshots.set(rel, { existed: true, buf: fs.readFileSync(full) });
    } else {
      snapshots.set(rel, { existed: false, buf: null });
    }
    touched.push(rel);
  }
}

function atomicWrite(full, content) {
  fs.mkdirSync(path.dirname(full), { recursive: true });
  const tmp = `${full}.sw-eval.${process.pid}.tmp`;
  fs.writeFileSync(tmp, content, 'utf8');
  fs.renameSync(tmp, full);
}

function rollbackAll() {
  for (const [rel, snap] of snapshots.entries()) {
    const full = safePath(rel);
    try {
      if (snap.existed) {
        atomicWrite(full, snap.buf);
      } else if (fs.existsSync(full)) {
        fs.unlinkSync(full);
      }
    } catch {}
  }
}

function requireWrite() {
  if (!ALLOW_WRITE) {
    throw new Error('ReadOnlyError: workspace.eval.v1 requires write: true to mutate files');
  }
}

const ws = {
  root: ROOT,
  fs,
  path,
  list: walkList,
  search: searchCode,
  read: readText,
  readMany(paths, opts = {}) {
    const out = {};
    for (const p of paths) out[p] = readText(p, opts);
    return out;
  },
  readMeta(rel) {
    const buf = fs.readFileSync(safePath(rel));
    const content = buf.toString('utf8');
    return { path: rel, content, sha256: sha256(buf), lines: content.split('\n').length, size: buf.length };
  },
  json(rel) {
    return JSON.parse(readText(rel));
  },
  outline(target) {
    if (Array.isArray(target)) return target.map(outlineFile);
    const full = safePath(target);
    if (fs.statSync(full).isFile()) return outlineFile(target);
    return walkList(target, { ext: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'] })
      .filter((e) => e.kind === 'file')
      .slice(0, 60)
      .map((e) => outlineFile(e.path));
  },
  run(argv, opts = {}) {
    if (!Array.isArray(argv) || argv.length === 0) throw new Error('ws.run requires non-empty argv array');
    const cwd = opts.cwd ? safePath(opts.cwd) : ROOT;
    const format = (raw) => {
      let s = stripAnsi(raw || '');
      if (opts.grep && s) s = filterTextLines(s, opts.grep, opts.contextLines ?? 2);
      if (opts.tailLines && s) s = tailTextLines(s, opts.tailLines);
      return s;
    };
    try {
      const stdout = execFileSync(argv[0], argv.slice(1), {
        cwd,
        encoding: 'utf8',
        timeout: opts.timeoutMs ?? 60000,
        maxBuffer: 8 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      return { exitCode: 0, stdout: format(stdout), stderr: '' };
    } catch (err) {
      return {
        exitCode: typeof err.status === 'number' ? err.status : 1,
        stdout: format(err.stdout || ''),
        stderr: format(err.stderr || err.message || ''),
      };
    }
  },
  write(rel, content) {
    requireWrite();
    const full = safePath(rel);
    recordBefore(rel, full);
    atomicWrite(full, String(content));
    return { path: rel, bytes: Buffer.byteLength(String(content), 'utf8') };
  },
  replace(rel, target, replacement, opts = {}) {
    requireWrite();
    if (!target) throw new Error('ws.replace requires non-empty target');
    const full = safePath(rel);
    const current = fs.readFileSync(full, 'utf8');
    const parts = current.split(target);
    const count = parts.length - 1;
    if (count === 0) throw new Error(`target_not_found in ${rel}`);
    if (count > 1 && !opts.all) throw new Error(`ambiguous_match (${count} matches) in ${rel}; pass { all: true }`);
    recordBefore(rel, full);
    const updated = opts.all ? parts.join(replacement) : current.replace(target, () => replacement);
    atomicWrite(full, updated);
    return { path: rel, replacements: opts.all ? count : 1 };
  },
};

function boundResult(val) {
  if (val === undefined) return null;
  let serialized;
  try { serialized = JSON.stringify(val); } catch { return String(val); }
  if (typeof serialized !== 'string') return null;
  const bytes = Buffer.byteLength(serialized, 'utf8');
  if (bytes <= MAX_RESULT_BYTES) return val;
  return {
    __truncated__: true,
    byte_length: bytes,
    inline_budget_bytes: MAX_RESULT_BYTES,
    hint: 'Filter or project fields inside your script so the returned JSON stays under 20 KB.',
    preview: serialized.slice(0, 6144),
  };
}

const origStdoutWrite = process.stdout.write.bind(process.stdout);
let userStdoutBytes = 0;
let userStdoutTruncated = false;
process.stdout.write = (chunk, encoding, cb) => {
  if (typeof encoding === 'function') {
    cb = encoding;
    encoding = undefined;
  }
  const buf = Buffer.isBuffer(chunk)
    ? chunk
    : Buffer.from(String(chunk), typeof encoding === 'string' ? encoding : 'utf8');
  if (userStdoutBytes < USER_STDOUT_CAP) {
    const rem = USER_STDOUT_CAP - userStdoutBytes;
    if (buf.length <= rem) {
      userStdoutBytes += buf.length;
      origStdoutWrite(buf);
    } else {
      userStdoutBytes = USER_STDOUT_CAP;
      userStdoutTruncated = true;
      origStdoutWrite(buf.subarray(0, rem));
      origStdoutWrite(`\n... (stdout capped at ${USER_STDOUT_CAP} bytes inside eval harness)\n`);
    }
  } else {
    userStdoutTruncated = true;
  }
  if (typeof cb === 'function') cb();
  return true;
};

(async () => {
  try {
    const AsyncFn = Object.getPrototypeOf(async function () {}).constructor;
    const fn = new AsyncFn('ws', CODE);
    const result = await fn(ws);
    const after_digests = touched.map((rel) => {
      const full = safePath(rel);
      const exists = fs.existsSync(full);
      return { path: rel, exists, sha256: exists ? sha256(fs.readFileSync(full)) : null };
    });
    process.stdout.write = origStdoutWrite;
    origStdoutWrite(SENTINEL + JSON.stringify({ ok: true, result: boundResult(result), touched, after_digests }));
  } catch (err) {
    const rolled_back = touched.length > 0;
    if (rolled_back) rollbackAll();
    const rawMsg = err && err.stack ? String(err.stack) : String(err);
    const msg = rawMsg.length > MAX_ERROR_CHARS ? rawMsg.slice(0, MAX_ERROR_CHARS) : rawMsg;
    process.stdout.write = origStdoutWrite;
    origStdoutWrite(SENTINEL + JSON.stringify({ ok: false, error: msg, rolled_back, touched: [] }));
    process.exitCode = 1;
  }
})();
"#;
