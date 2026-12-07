#!/usr/bin/env node
// Deterministic grader for Wave 5 VPN/gateway fault-diagnosis task packs
// (evals/tasks/vpn-diagnosis/*). Compares the agent's diagnosis answer against
// gold-findings.yaml and, when --work is provided, verifies no fixture files
// were modified. Prints one JSON verdict on stdout:
//
//   { "task", "passed", "recall", "recall_all", "hint_clarity_score",
//     "matched_codes", "missing_codes", "files_changed",
//     "tests_passed", "tests_total", "checks", "findings", "remediation_signals" }
//
// Exit status: 0 passed, 1 failed, 2 usage error. Node built-ins only, no network.
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const IGNORED = new Set(['node_modules', '.git']);

function usage(message) {
  process.stderr.write(`grade-vpn-diagnosis.mjs: ${message}\n`);
  process.exit(2);
}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i];
    if (!flag || !flag.startsWith('--')) {
      usage(`unexpected argument: ${flag ?? ''}`);
    }
    if (argv[i + 1] === undefined) {
      usage(`missing value for ${flag}`);
    }
    const key = flag.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    opts[key] = argv[i + 1];
  }
  if (!opts.taskDir) usage('--task-dir is required');
  if (!opts.answer) usage('--answer is required');
  return opts;
}

function files(root) {
  const out = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (IGNORED.has(entry.name)) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) out.push(relative(root, full).split(sep).join('/'));
    }
  };
  if (existsSync(root)) walk(root);
  return out.sort();
}

function digest(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

function diffTrees(pristine, work) {
  const before = new Set(files(pristine));
  const after = new Set(files(work));
  const added = [...after].filter((f) => !before.has(f));
  const removed = [...before].filter((f) => !after.has(f));
  const modified = [...after].filter(
    (f) => before.has(f) && digest(join(pristine, f)) !== digest(join(work, f)),
  );
  return { added, removed, modified, all: [...added, ...removed, ...modified].sort() };
}

function readTaskName(taskDir) {
  const yaml = readFileSync(join(taskDir, 'task.yaml'), 'utf8');
  return yaml.match(/^name:\s*(\S+)/m)?.[1] ?? 'unknown';
}

function parseInlineList(raw) {
  const trimmed = raw.trim();
  if (trimmed.startsWith('[')) {
    try {
      return JSON.parse(trimmed);
    } catch {
      // Fall back to unquoted YAML inline list, e.g. [CODE_A, CODE_B].
      return trimmed
        .slice(1, -1)
        .split(',')
        .map((s) => s.trim().replace(/^["']|["']$/g, ''))
        .filter(Boolean);
    }
  }
  return trimmed ? [trimmed.replace(/^["']|["']$/g, '')] : [];
}

// parseGold parses the flat YAML subset used by vpn-diagnosis gold-findings.yaml.
function parseGold(text) {
  const spec = {
    min_recall: 1.0,
    min_hint_clarity: 0.75,
    required_codes: [],
    optional_codes: [],
    remediation_signals: [],
    findings: [],
  };
  let section = null;
  let current = null;

  for (const rawLine of text.split('\n')) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (!rawLine.startsWith(' ') && !rawLine.startsWith('\t')) {
      const top = rawLine.match(/^([a-z_]+):\s*(.*)$/);
      if (!top) continue;
      const [, key, rest] = top;
      current = null;
      if (key === 'remediation_signals' || key === 'findings') {
        section = key;
        continue;
      }
      section = null;
      const value = rest.replace(/\s+#.*$/, '').trim();
      if (key === 'min_recall' || key === 'min_hint_clarity') {
        spec[key] = Number(value);
      } else if (key === 'required_codes' || key === 'optional_codes') {
        spec[key] = parseInlineList(value);
      }
      continue;
    }

    if (!section) continue;
    const item = rawLine.match(/^\s*-\s+id:\s*(\S+)/);
    if (item) {
      if (section === 'remediation_signals') {
        current = { id: item[1], weight: 0, any_of: [] };
        spec.remediation_signals.push(current);
      } else if (section === 'findings') {
        current = { id: item[1], required: true, groups: [] };
        spec.findings.push(current);
      }
      continue;
    }

    if (!current) continue;
    const field = rawLine.match(/^\s+([a-z_]+):\s*(.+)$/);
    if (!field) continue;
    const [, key, rawVal] = field;
    if (section === 'remediation_signals') {
      if (key === 'weight') current.weight = Number(rawVal.trim());
      else if (key === 'any_of') current.any_of = parseInlineList(rawVal);
    } else if (section === 'findings') {
      if (key === 'required') current.required = rawVal.trim() === 'true';
      else if (key === 'groups') current.groups = JSON.parse(rawVal.trim());
    }
  }
  return spec;
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function round(x) {
  return Math.round(x * 1000) / 1000;
}

function check(name, passed, detail) {
  return detail === undefined ? { name, passed } : { name, passed, detail };
}

function grade(opts) {
  const taskName = readTaskName(opts.taskDir);
  const goldPath = join(opts.taskDir, 'gold-findings.yaml');
  if (!existsSync(goldPath)) usage(`missing ${goldPath}`);

  const gold = parseGold(readFileSync(goldPath, 'utf8'));
  const answer = existsSync(opts.answer) ? readFileSync(opts.answer, 'utf8') : '';
  const lower = answer.toLowerCase();
  const nonEmpty = answer.trim().length > 0;

  const allCodes = [...new Set([...gold.required_codes, ...gold.optional_codes])];
  const matchedCodes = allCodes.filter((code) =>
    new RegExp(`\\b${escapeRegExp(code)}\\b`, 'i').test(answer),
  );
  const missingCodes = gold.required_codes.filter((code) => !matchedCodes.includes(code));

  const findings = gold.findings.map((f) => {
    const matched =
      nonEmpty &&
      f.groups.length > 0 &&
      f.groups.every((group) => group.some((term) => lower.includes(String(term).toLowerCase())));
    return { id: f.id, required: f.required, found: matched };
  });

  const requiredFindings = findings.filter((f) => f.required);
  const recall = requiredFindings.length
    ? requiredFindings.filter((f) => f.found).length / requiredFindings.length
    : 1;
  const recallAll = findings.length
    ? findings.filter((f) => f.found).length / findings.length
    : 1;

  const totalWeight = gold.remediation_signals.reduce((acc, s) => acc + s.weight, 0);
  let matchedWeight = 0;
  const remediationSignals = gold.remediation_signals.map((s) => {
    const matched =
      nonEmpty && s.any_of.some((term) => lower.includes(String(term).toLowerCase()));
    if (matched) matchedWeight += s.weight;
    return { id: s.id, weight: s.weight, matched };
  });
  const hintClarityScore = totalWeight > 0 ? Math.min(1, matchedWeight / totalWeight) : 1;

  const checks = [
    check('answer non-empty', nonEmpty, nonEmpty ? undefined : 'empty answer'),
    check(
      'required error codes identified',
      missingCodes.length === 0,
      missingCodes.length ? `missing: ${missingCodes.join(', ')}` : `${matchedCodes.length} matched`,
    ),
    check(
      'required findings recalled',
      recall >= gold.min_recall,
      requiredFindings
        .filter((f) => !f.found)
        .map((f) => f.id)
        .join(', ') || undefined,
    ),
    check(
      'remediation clarity',
      hintClarityScore >= gold.min_hint_clarity,
      `${round(hintClarityScore)} (min ${gold.min_hint_clarity})`,
    ),
  ];

  let changes = { added: [], removed: [], modified: [], all: [] };
  if (opts.work) {
    if (!existsSync(opts.work)) usage(`no work tree ${opts.work}`);
    const pristine = opts.pristine ?? join(opts.taskDir, 'fixture');
    changes = diffTrees(pristine, opts.work);
    checks.push(
      check(
        'no fixture mutated',
        changes.all.length === 0,
        changes.all.length ? changes.all.join(', ') : undefined,
      ),
    );
  }

  const testsPassed = checks.filter((c) => c.passed).length;
  const testsTotal = checks.length;
  const passed = checks.every((c) => c.passed);

  return {
    task: taskName,
    passed,
    recall: round(recall),
    recall_all: round(recallAll),
    hint_clarity_score: round(hintClarityScore),
    matched_codes: matchedCodes,
    missing_codes: missingCodes,
    files_changed: changes.all.length,
    tests_passed: testsPassed,
    tests_total: testsTotal,
    checks,
    findings,
    remediation_signals: remediationSignals,
  };
}

const opts = parseArgs(process.argv.slice(2));
const result = grade(opts);
process.stdout.write(`${JSON.stringify(result)}\n`);
process.exit(result.passed ? 0 : 1);
