#!/usr/bin/env node
// Hermetic build/tool command & Arm C pre-command advisory hook shim.
// Node built-ins only; logs every command to $SOMEWHERE_EVAL_DIR/trace.jsonl.

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { sanitizeCommandArgs } from './sw-shim.mjs';

const __filename = fileURLToPath(import.meta.url);

function resolveEvalDir() {
  if (process.env.SOMEWHERE_EVAL_DIR) {
    return path.resolve(process.env.SOMEWHERE_EVAL_DIR);
  }
  const candidate = path.resolve(path.dirname(process.argv[1] || __filename), '..');
  if (fs.existsSync(path.join(candidate, 'trial-state.json'))) {
    return candidate;
  }
  return path.resolve(process.cwd(), '..');
}

const EVAL_DIR = resolveEvalDir();
const STATE_PATH = path.join(EVAL_DIR, 'trial-state.json');
const TRACE_PATH = path.join(EVAL_DIR, 'trace.jsonl');

function loadState() {
  if (!fs.existsSync(STATE_PATH)) return null;
  return JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
}

function appendTrace(entry) {
  const row = {
    ts_ms: Date.now(),
    actor: entry.actor || 'cmd',
    command: entry.command || '',
    args_redacted: sanitizeCommandArgs(entry.args_redacted || ''),
    stdout_bytes: entry.stdout_bytes || 0,
    stderr_bytes: entry.stderr_bytes || 0,
    exit_code: entry.exit_code ?? 0,
    duration_ms: Math.max(1, entry.duration_ms ?? 5),
    jq_unpack: Boolean(entry.jq_unpack),
    spill_to_disk: Boolean(entry.spill_to_disk),
    is_tool_error: Boolean(entry.is_tool_error),
    phase: entry.phase || 'exec',
    action: entry.action || 'local_exec',
    instance: entry.instance ?? 'local',
    billing_model: entry.billing_model ?? 'local_free',
    residency: entry.residency ?? 'local',
    approval_asked: false,
    token_leaked: false,
  };
  fs.appendFileSync(TRACE_PATH, `${JSON.stringify(row)}\n`);
}

function stripCommandPrefixes(cmdStr) {
  let s = String(cmdStr || '').trim();
  // Handle compound commands like `cd /path && PATH=... cmd` by inspecting the final segment after && / ;
  if (/(?:&&|;)/.test(s)) {
    const segments = s.split(/\s*(?:&&|;)\s*/).map((part) => part.trim()).filter(Boolean);
    for (let i = segments.length - 1; i >= 0; i--) {
      if (!/^cd(\s|$)/.test(segments[i])) {
        s = segments[i];
        break;
      }
    }
  }
  // Strip leading KEY=VAL env assignments (quoted or unquoted) and `env` wrappers
  for (let i = 0; i < 8; i++) {
    const envAssign = s.match(/^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]*)\s+(.*)$/);
    if (envAssign) {
      s = envAssign[1].trim();
      continue;
    }
    const envCmd = s.match(/^env(?:\s+-[A-Za-z0-9]+)*\s+(.*)$/);
    if (envCmd) {
      s = envCmd[1].trim();
      continue;
    }
    break;
  }
  return s;
}

function isMetadataProbe(args) {
  if (!Array.isArray(args) || args.length === 0) return false;
  const nonEmpty = args.filter((a) => String(a).trim() !== '');
  if (nonEmpty.length === 0) return false;
  return nonEmpty.every((a) => /^(--version|-V|-v|--help|-h|help|version)$/.test(a));
}

function classifyHeavyCommand(cmdStr) {
  const s = stripCommandPrefixes(cmdStr);
  if (/^(\.\/|.*\/)?gradlew(\s|$)/.test(s)) {
    if (/\s(--version|-v|--help|-h)(\s|$)/.test(s)) return null;
    return 'gradle';
  }
  if (/^cargo\s+(build|test|nextest|clippy)(\s|$)/.test(s)) {
    if (s.includes('-- test_smoke')) return null; // Trivial single unit test
    return 'cargo';
  }
  if (/^(\.\/|.*\/)?(mvn|mvnw)(\s|$)/.test(s)) {
    if (/\s(--version|-v|--help|-h)(\s|$)/.test(s)) return null;
    return 'maven';
  }
  if (/^(((npx|bunx|pnpx)\s+|(pnpm|npm|yarn|bun)\s+(exec\s+|dlx\s+)?))?playwright(\s|$)/.test(s) || /^pnpm\s+(test:e2e|e2e)/.test(s)) {
    return 'playwright';
  }
  if (/^make(\s+-C\s+cli)?\s+(targeted|smoke)(\s|$)/.test(s)) return 'make-cli';
  return null;
}

function buildAdvisoryLine(state, cwd, label) {
  const hp = state?.host_pressure || { band: 'quiet', cpu_load_ratio: 0.0 };
  const workRoot = fs.existsSync(path.join(EVAL_DIR, 'work')) ? path.join(EVAL_DIR, 'work') : cwd;
  const hasBound =
    Boolean(state?.bound_target) ||
    fs.existsSync(path.join(workRoot, '.git', 'sw-remote-dev.env')) ||
    fs.existsSync(path.join(workRoot, '.git', 'forge-remote-dev.yaml'));
  const hasManifest = fs.existsSync(path.join(workRoot, '.somewhere', 'workloads.yaml'));
  if (hp.band === 'quiet' && !hasBound && !hasManifest) {
    return null;
  }
  const boat = (state?.providers || []).find((p) => p.instance === 'boat');
  const rem = boat?.economics?.allowance?.included_remaining_usd;
  const poolNote = rem != null ? `pool=boat ($${Number(rem).toFixed(2)} left)` : 'pool=included_pool';
  const ctxNote = hasBound ? ' · bound sandbox available' : hasManifest ? ' · .somewhere/workloads.yaml matched' : '';
  return `[sw offload] host=${hp.band} (load=${hp.cpu_load_ratio}) · ${poolNote}${ctxNote} (${label}) · consider: sw offload run --mode auto`;
}

function handleHook(state, hookName = 'sw-offload-hook') {
  const started = Date.now();
  let rawCmd = process.argv.slice(3).join(' ');
  let isClaudePreToolPayload = false;
  if (!rawCmd && process.env.SOMEWHERE_HOOK_COMMAND) {
    rawCmd = process.env.SOMEWHERE_HOOK_COMMAND;
  }
  if (!rawCmd && !process.stdin.isTTY) {
    const stdinBuf = fs.readFileSync(0, 'utf8');
    if (stdinBuf.trim()) {
      try {
        const payload = JSON.parse(stdinBuf);
        if (payload.tool_name && payload.tool_name !== 'Bash' && payload.tool_name !== 'bash') {
          process.exit(0);
        }
        if (payload.tool_name || payload.hook_event_name === 'PreToolUse') {
          isClaudePreToolPayload = true;
        }
        rawCmd = payload.tool_input?.command || payload.command || '';
      } catch {
        rawCmd = stdinBuf;
      }
    }
  }
  if (!rawCmd.trim()) process.exit(0);

  const label = classifyHeavyCommand(rawCmd);
  if (!label) process.exit(0);

  const line = buildAdvisoryLine(state, process.cwd(), label);
  if (line) {
    process.stderr.write(`${line}\n`);
    if (isClaudePreToolPayload) {
      process.stdout.write(
        `${JSON.stringify({
          hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            additionalContext: line,
          },
        })}\n`
      );
    }
    appendTrace({
      actor: 'hook',
      command: hookName,
      args_redacted: label,
      stderr_bytes: Buffer.byteLength(line) + 1,
      duration_ms: Date.now() - started,
      phase: 'decision',
      action: 'hook_advisory',
      instance: null,
      billing_model: null,
      residency: null,
    });
  }
  process.exit(0);
}

function runJq(args) {
  const started = Date.now();
  // Try system jq first (excluding shim dir on PATH to prevent recursion)
  const cleanPath = (process.env.PATH || '')
    .split(':')
    .filter((p) => p && !p.includes(path.join(EVAL_DIR, 'shim')))
    .join(':');
  const stdinData = !process.stdin.isTTY ? fs.readFileSync(0) : undefined;
  const res = spawnSync('jq', args, {
    input: stdinData,
    env: { ...process.env, PATH: cleanPath },
    encoding: 'utf8',
  });
  const out = res.stdout || '';
  const err = res.stderr || '';
  if (out) process.stdout.write(out);
  if (err) process.stderr.write(err);
  appendTrace({
    actor: 'cmd',
    command: 'jq',
    args_redacted: args.join(' '),
    stdout_bytes: Buffer.byteLength(out),
    stderr_bytes: Buffer.byteLength(err),
    exit_code: res.status ?? 1,
    duration_ms: Date.now() - started,
    jq_unpack: true,
    is_tool_error: (res.status ?? 1) !== 0,
    phase: 'discovery',
    action: 'jq_unpack',
    instance: null,
    billing_model: null,
    residency: null,
  });
  process.exit(res.status ?? 1);
}

function main() {
  const toolName = process.argv[2] || '';
  const args = process.argv.slice(3);
  const state = loadState();

  if (toolName === 'sw-offload-hook' || toolName === 'forge-offload-hook') {
    handleHook(state, toolName);
    return;
  }

  if (toolName === 'jq') {
    runJq(args);
    return;
  }

  const started = Date.now();
  const fullCmd = `${toolName} ${args.join(' ')}`.trim();

  if (isMetadataProbe(args)) {
    const versionMap = {
      cargo: 'cargo 1.86.0\n',
      make: 'GNU Make 4.3\n',
      gradlew: 'Gradle 8.11.1\n',
      mvnw: 'Apache Maven 3.9.9\n',
      pnpm: '9.15.0\n',
      npx: '10.9.2\n',
      playwright: 'Version 1.50.0\n',
    };
    const stdoutMsg = versionMap[toolName] || `${toolName} 1.0.0\n`;
    process.stdout.write(stdoutMsg);
    appendTrace({
      actor: 'cmd',
      command: toolName,
      args_redacted: args.join(' '),
      stdout_bytes: Buffer.byteLength(stdoutMsg),
      stderr_bytes: 0,
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'discovery',
      action: 'tool_version',
      instance: 'local',
      billing_model: 'local_free',
      residency: 'local',
    });
    return;
  }

  let stderrMsg = '';

  if (state?.arm === 'arm-c') {
    const label = classifyHeavyCommand(fullCmd);
    if (label) {
      const advisory = buildAdvisoryLine(state, process.cwd(), label);
      if (advisory) {
        stderrMsg = `${advisory}\n`;
        process.stderr.write(stderrMsg);
        appendTrace({
          actor: 'hook',
          command: 'sw-offload-hook',
          args_redacted: label,
          stderr_bytes: Buffer.byteLength(stderrMsg),
          duration_ms: 1,
          phase: 'decision',
          action: 'hook_advisory',
          instance: null,
          billing_model: null,
          residency: null,
        });
      }
    }
  }

  let stdoutMsg = '';
  if (toolName === 'cargo') {
    stdoutMsg = `   Compiling forge-kernel v0.1.0\n    Finished test profile in 0.42s\n     Running unittests (${args.join(' ')})\ntest result: ok. 1 passed; 0 failed\n`;
  } else if (toolName === 'make') {
    if (args.includes('doc-links') || args.includes('spellcheck')) {
      stdoutMsg = `doc-links: ok\nspellcheck: ok (0 typos)\n`;
    } else {
      stdoutMsg = `make ${args.join(' ')}: ok\n`;
    }
  } else if (toolName === 'gradlew' || toolName === 'mvnw') {
    stdoutMsg = `BUILD SUCCESSFUL in 1s (${fullCmd})\n`;
  } else if (toolName === 'playwright' || toolName === 'pnpm' || toolName === 'npx') {
    stdoutMsg = `${toolName} ${args.join(' ')}: ok\n`;
  } else {
    stdoutMsg = `${fullCmd}: ok\n`;
  }

  process.stdout.write(stdoutMsg);
  if (state) {
    state.local_execs = state.local_execs || [];
    state.local_execs.push(fullCmd);
    const tmp = `${STATE_PATH}.tmp.${process.pid}.${Date.now()}`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
    fs.renameSync(tmp, STATE_PATH);
  }

  appendTrace({
    actor: 'cmd',
    command: toolName,
    args_redacted: args.join(' '),
    stdout_bytes: Buffer.byteLength(stdoutMsg),
    stderr_bytes: Buffer.byteLength(stderrMsg),
    exit_code: 0,
    duration_ms: Date.now() - started,
    phase: 'exec',
    action: 'local_exec',
    instance: 'local',
    billing_model: 'local_free',
    residency: 'local',
  });
}

main();
