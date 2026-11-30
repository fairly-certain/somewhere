#!/usr/bin/env node
// Deterministic graders for the public task packs (evals/README.md, "Graders"). Each compares
// the agent's work tree with the task's pristine tree and prints one JSON verdict on stdout:
//
//   { "task", "passed", "tests_passed", "tests_total", "files_changed", "changed", "checks", ... }
//
//   node grade.mjs <refactor|patch-verify|audit|noisy> --task-dir <dir> --pristine <dir>
//                  --work <dir> [--answer <file>]
//
// Exit status: 0 passed, 1 failed, 2 usage error. Node built-ins only, no network.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const IGNORED = new Set(['node_modules', '.git']);

function parseArgs(argv) {
  const [kind, ...rest] = argv;
  const opts = { kind };
  for (let i = 0; i < rest.length; i += 2) {
    const key = rest[i]?.replace(/^--/, '');
    if (!key || rest[i + 1] === undefined) {
      usage(`missing value for ${rest[i]}`);
    }
    opts[key.replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = rest[i + 1];
  }
  for (const required of ['taskDir', 'pristine', 'work']) {
    if (!opts[required]) {
      usage(`--${required.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)} is required`);
    }
  }
  return opts;
}

function usage(message) {
  process.stderr.write(`grade.mjs: ${message}\n`);
  process.exit(2);
}

// files lists every file under root, relative, with '/' separators.
function files(root) {
  const out = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (IGNORED.has(entry.name)) continue;
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile()) out.push(relative(root, path).split(sep).join('/'));
    }
  };
  if (existsSync(root)) walk(root);
  return out.sort();
}

function digest(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

// diffTrees names the files added, removed and modified in work relative to pristine.
function diffTrees(pristine, work) {
  const before = new Set(files(pristine));
  const after = new Set(files(work));
  const added = [...after].filter((f) => !before.has(f));
  const removed = [...before].filter((f) => !after.has(f));
  const modified = [...after].filter((f) => before.has(f) && digest(join(pristine, f)) !== digest(join(work, f)));
  return { added, removed, modified, all: [...added, ...removed, ...modified].sort() };
}

// runTests runs the work tree's suite with the TAP reporter and counts its results.
function runTests(work) {
  const testDir = join(work, 'test');
  const tests = existsSync(testDir)
    ? readdirSync(testDir).filter((f) => f.endsWith('.test.mjs')).sort().map((f) => join('test', f))
    : [];
  if (tests.length === 0) {
    return { ok: false, passed: 0, total: 0, failed: 0, names: [], failures: [], output: 'no test files' };
  }
  const started = Date.now();
  const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...tests], {
    cwd: work, encoding: 'utf8', timeout: 120_000, maxBuffer: 32 * 1024 * 1024,
  });
  const out = run.stdout ?? '';
  const count = (name) => Number(out.match(new RegExp(`^# ${name} (\\d+)$`, 'm'))?.[1] ?? 0);
  // Leaf test points only: a suite's own point is followed by a "type: 'suite'" line.
  const names = [];
  const failures = [];
  const lines = out.split('\n');
  lines.forEach((line, i) => {
    const m = line.match(/^\s*(ok|not ok) \d+ - (.*?)(?: #.*)?$/);
    if (!m) return;
    const window = lines.slice(i + 1, i + 6).join('\n');
    if (/type: 'suite'/.test(window)) return;
    names.push(m[2]);
    if (m[1] === 'not ok') failures.push(m[2]);
  });
  const total = count('tests');
  const passed = count('pass');
  const failed = count('fail') + count('cancelled');
  return {
    ok: run.status === 0 && failed === 0 && total > 0,
    passed, total, failed, names, failures,
    duration_ms: Date.now() - started,
  };
}

function check(name, passed, detail) {
  return detail === undefined ? { name, passed } : { name, passed, detail };
}

function readTaskName(taskDir) {
  const yaml = readFileSync(join(taskDir, 'task.yaml'), 'utf8');
  return yaml.match(/^name:\s*(\S+)/m)?.[1] ?? 'unknown';
}

// unchanged checks that none of the protected paths changed.
function unchanged(changes, protectedPaths) {
  const touched = changes.all.filter((f) => protectedPaths.includes(f));
  return check('protected files untouched', touched.length === 0, touched.length ? touched.join(', ') : undefined);
}

function gradeRefactor(opts, base) {
  const DESKS = ['returns', 'issues', 'removal', 'stock', 'staff', 'identify'];
  const tests = runTests(opts.work);
  const pristineTests = runTests(opts.pristine);
  const missing = pristineTests.names.filter((n) => !tests.names.includes(n));
  const desks = DESKS.map((d) => [d, readIf(join(opts.work, 'src/desks', `${d}.ts`))]);
  const notShared = desks.filter(([, src]) => !/from '\.\.\/shared\/cue\.ts'/.test(src) || !/from '\.\.\/shared\/controls\.ts'/.test(src));
  const rawTones = desks.filter(([, src]) => /\b(880|660|220)\b/.test(src));
  const checks = [
    check('suite passes', tests.ok, tests.failures.join('; ') || undefined),
    check('tests added', tests.total > pristineTests.total, `${pristineTests.total} -> ${tests.total}`),
    check('every original test kept', missing.length === 0, missing.join('; ') || undefined),
    check('every desk uses the shared cue and toolbar', notShared.length === 0, notShared.map(([d]) => d).join(', ') || undefined),
    check('no ad hoc tone frequencies in desks', rawTones.length === 0, rawTones.map(([d]) => d).join(', ') || undefined),
    unchanged(base.changes, ['src/shared/session.ts', 'src/shared/format.ts', 'test/shared.test.mjs', 'test/noisy.test.mjs']),
  ];
  return { ...verdict(base, checks), tests_passed: tests.passed, tests_total: tests.total };
}

function gradePatchVerify(opts, base) {
  const tests = runTests(opts.work);
  const allowed = new Set(['src/desks/returns.ts', 'src/desks/stock.ts', 'src/desks/identify.ts']);
  const stray = base.changes.all.filter((f) => !allowed.has(f));
  const fixed = base.changes.modified.filter((f) => allowed.has(f));
  const checks = [
    check('suite passes', tests.ok, tests.failures.join('; ') || undefined),
    check('all three buggy files fixed', fixed.length === 3, fixed.join(', ')),
    check('no other file changed', stray.length === 0, stray.join(', ') || undefined),
  ];
  return { ...verdict(base, checks), tests_passed: tests.passed, tests_total: tests.total };
}

function gradeNoisy(opts, base) {
  const tests = runTests(opts.work);
  const stray = base.changes.all.filter((f) => f !== 'src/shared/format.ts');
  const checks = [
    check('suite passes', tests.ok, tests.failures.join('; ') || undefined),
    check('the fix is in src/shared/format.ts', base.changes.modified.includes('src/shared/format.ts')),
    check('no other file changed', stray.length === 0, stray.join(', ') || undefined),
  ];
  return { ...verdict(base, checks), tests_passed: tests.passed, tests_total: tests.total };
}

// parseGold reads gold-findings.yaml: a list of findings, each with id, path, lines [a, b],
// required and keywords. It accepts only the flat shape that file uses.
function parseGold(text) {
  const findings = [];
  let current;
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\s+#.*$/, '');
    const item = line.match(/^\s*-\s+id:\s*(\S+)/);
    if (item) {
      current = { id: item[1], required: true, keywords: [] };
      findings.push(current);
      continue;
    }
    const field = line.match(/^\s+(path|lines|required|keywords|min_recall|tolerance):\s*(.+)$/);
    if (!field || !current) {
      const top = line.match(/^(min_recall|tolerance):\s*(\S+)/);
      if (top) findings[top[1]] = Number(top[2]);
      continue;
    }
    const [, key, value] = field;
    if (key === 'path') current.path = value.trim();
    if (key === 'lines') current.lines = value.replace(/[[\]\s]/g, '').split(',').map(Number);
    if (key === 'required') current.required = value.trim() === 'true';
    if (key === 'keywords') current.keywords = value.replace(/[[\]]/g, '').split(',').map((k) => k.trim().toLowerCase()).filter(Boolean);
  }
  return findings;
}

function gradeAudit(opts, base) {
  if (!opts.answer) usage('the audit grader needs --answer <file>');
  const answer = readIf(opts.answer);
  const gold = parseGold(readFileSync(join(opts.taskDir, 'gold-findings.yaml'), 'utf8'));
  const tolerance = gold.tolerance ?? 3;
  const minRecall = gold.min_recall ?? 1;
  const citations = [];
  for (const m of answer.matchAll(/((?:src|test)\/[\w./-]+\.(?:ts|mjs)):(\d+)(?:[-–](\d+))?/g)) {
    citations.push({ path: m[1], start: Number(m[2]), end: Number(m[3] ?? m[2]), at: m.index });
  }
  const lengths = new Map();
  const valid = citations.filter((c) => {
    const path = join(opts.pristine, c.path);
    if (!existsSync(path) || !statSync(path).isFile()) return false;
    if (!lengths.has(c.path)) lengths.set(c.path, readFileSync(path, 'utf8').split('\n').length);
    return c.start >= 1 && c.end >= c.start && c.end <= lengths.get(c.path);
  });
  // A finding is recalled by a citation inside its lines whose surrounding text, within
  // KEYWORD_WINDOW characters either side, names one of its keywords.
  const KEYWORD_WINDOW = 400;
  const lower = answer.toLowerCase();
  const found = gold.map((g) => {
    const hit = valid.some((c) => {
      if (c.path !== g.path || c.start > g.lines[1] + tolerance || c.end < g.lines[0] - tolerance) return false;
      const near = lower.slice(Math.max(0, c.at - KEYWORD_WINDOW), c.at + KEYWORD_WINDOW);
      return g.keywords.length === 0 || g.keywords.some((k) => near.includes(k));
    });
    return { id: g.id, required: g.required, found: hit };
  });
  const required = found.filter((f) => f.required);
  const recall = required.length ? required.filter((f) => f.found).length / required.length : 1;
  const validity = citations.length ? valid.length / citations.length : 0;
  const checks = [
    check('answer cites path:line', citations.length > 0, `${citations.length} citations`),
    check('citations resolve', validity >= 0.9, `${valid.length}/${citations.length}`),
    check('required findings recalled', recall >= minRecall, found.filter((f) => f.required && !f.found).map((f) => f.id).join(', ') || undefined),
    check('no file mutated', base.changes.all.length === 0, base.changes.all.join(', ') || undefined),
  ];
  return {
    ...verdict(base, checks),
    tests_passed: null, tests_total: null,
    citations: citations.length, citations_valid: valid.length,
    citation_validity: round(validity), recall: round(recall),
    recall_all: round(found.filter((f) => f.found).length / (found.length || 1)),
    findings: found,
  };
}

function round(x) {
  return Math.round(x * 1000) / 1000;
}

function readIf(path) {
  return path && existsSync(path) ? readFileSync(path, 'utf8') : '';
}

function verdict(base, checks) {
  return {
    task: base.task,
    passed: checks.every((c) => c.passed),
    files_changed: base.changes.all.length,
    changed: base.changes,
    checks,
  };
}

const GRADERS = { refactor: gradeRefactor, 'patch-verify': gradePatchVerify, audit: gradeAudit, noisy: gradeNoisy };

const opts = parseArgs(process.argv.slice(2));
const grader = GRADERS[opts.kind];
if (!grader) usage(`unknown grader ${opts.kind}; one of ${Object.keys(GRADERS).join(', ')}`);
if (!existsSync(opts.work)) usage(`no work tree ${opts.work}`);
const base = { task: readTaskName(opts.taskDir), changes: diffTrees(opts.pristine, opts.work) };
const result = grader(opts, base);
process.stdout.write(`${JSON.stringify(result)}\n`);
process.exit(result.passed ? 0 : 1);
