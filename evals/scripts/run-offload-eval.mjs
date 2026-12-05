#!/usr/bin/env node
// Stage 2 Multi-Model Evaluation Runner (150 hermetic t3 trials + 9 live Arm B spot-check runs).
// Node built-ins only; writes all runtime artifacts outside Git (~/.local/state/somewhere/eval/...).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { MODELS, ALL_MODELS, PROMPTS, ARM_C_PROMPT_IDS } from '../harnesses/offload-shim/world-fixtures.mjs';
import { prepareTrial } from '../harnesses/offload-shim/prepare-trial.mjs';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../..');

function todayStamp() {
  return new Date().toISOString().slice(0, 10);
}

function defaultOutDir(isLive) {
  const prefix = isLive ? 'offload-live-' : 'offload-';
  return path.join(os.homedir(), '.local', 'state', 'somewhere', 'eval', `${prefix}${todayStamp()}`);
}

function parseArgs(argv) {
  const opts = {
    arm: 'all',
    model: 'all',
    prompts: null,
    concurrency: 6,
    resume: false,
    dryRun: false,
    liveSpotCheck: false,
    outDir: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--dry-run') opts.dryRun = true;
    else if (a === '--resume') opts.resume = true;
    else if (a === '--live-spot-check') opts.liveSpotCheck = true;
    else if (a === '--arm' && argv[i + 1]) opts.arm = argv[++i];
    else if (a === '--model' && argv[i + 1]) opts.model = argv[++i];
    else if (a === '--prompts' && argv[i + 1]) opts.prompts = argv[++i].split(',').map((s) => s.trim()).filter(Boolean);
    else if (a === '--concurrency' && argv[i + 1]) opts.concurrency = Math.max(1, Math.min(6, Number(argv[++i]) || 6));
    else if (a === '--out-dir' && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
    else if (a === '-h' || a === '--help') {
      process.stdout.write(
        [
          'Usage: run-offload-eval.mjs [flags]',
          '  --out-dir <path>      Output directory (default: ~/.local/state/somewhere/eval/offload-<YYYY-MM-DD>)',
          '  --arm <arm-a|arm-b|arm-c|all>',
          '  --model <claude-opus-5-5|gpt-6.2-sol|gemini-4-neon|all>',
          '  --prompts <P01,P02,...>',
          '  --concurrency <1..6>  Max parallel t3 threads (default: 6)',
          '  --resume              Skip trials with completed result.json',
          '  --live-spot-check     Run 9 live Arm B spot-check trials (P01, P02, P06 x 3 models)',
          '  --dry-run             Validate matrix and print plan without invoking t3',
        ].join('\n') + '\n'
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown flag: ${a}`);
    }
  }
  opts.outDir = opts.outDir || defaultOutDir(opts.liveSpotCheck);
  return opts;
}

const ALLOWED_ARMS = ['arm-a', 'arm-b', 'arm-c'];

function parseCsvList(raw) {
  if (Array.isArray(raw)) {
    return raw.flatMap((v) => String(v).split(',')).map((s) => s.trim()).filter(Boolean);
  }
  return String(raw || '').split(',').map((s) => s.trim()).filter(Boolean);
}

function buildMatrix(opts) {
  let arms;
  if (opts.liveSpotCheck) {
    arms = ['arm-b'];
  } else if (opts.arm === 'all') {
    arms = [...ALLOWED_ARMS];
  } else {
    const parsedArms = [...new Set(parseCsvList(opts.arm))];
    if (parsedArms.length === 0) {
      throw new Error(`Invalid --arm value: ${opts.arm}`);
    }
    if (parsedArms.includes('all')) {
      arms = [...ALLOWED_ARMS];
    } else {
      for (const a of parsedArms) {
        if (!ALLOWED_ARMS.includes(a)) {
          throw new Error(`Unknown arm: ${a} (allowed: ${ALLOWED_ARMS.join(', ')})`);
        }
      }
      arms = parsedArms;
    }
  }

  let models;
  if (opts.model === 'all') {
    models = MODELS;
  } else {
    const parsedModels = [...new Set(parseCsvList(opts.model))];
    if (parsedModels.length === 0) {
      throw new Error(`Invalid --model value: ${opts.model}`);
    }
    if (parsedModels.includes('all')) {
      models = MODELS;
    } else {
      const matched = [];
      for (const k of parsedModels) {
        const found = ALL_MODELS.find((m) => m.id === k || m.model === k || m.providerInstanceId === k);
        if (!found) {
          throw new Error(`Unknown model: ${k} (allowed: ${ALL_MODELS.map((m) => m.id).join(', ')})`);
        }
        matched.push(found);
      }
      models = [...new Map(matched.map((m) => [m.id, m])).values()];
    }
  }

  const validPromptIds = new Set(PROMPTS.map((p) => p.id));
  const defaultPrompts = opts.liveSpotCheck ? ['P01', 'P02', 'P06'] : PROMPTS.map((p) => p.id);
  const rawPrompts = opts.prompts == null ? defaultPrompts : parseCsvList(opts.prompts);
  if (rawPrompts.length === 0) {
    throw new Error('Invalid --prompts value: empty list');
  }
  const promptIds = rawPrompts.includes('all') ? PROMPTS.map((p) => p.id) : [...new Set(rawPrompts)];
  for (const pid of promptIds) {
    if (!validPromptIds.has(pid)) {
      throw new Error(`Unknown prompt ID: ${pid} (allowed: ${PROMPTS.map((p) => p.id).join(', ')})`);
    }
  }
  const promptSet = new Set(promptIds);

  const cells = [];
  for (const arm of arms) {
    for (const p of PROMPTS) {
      if (!promptSet.has(p.id)) continue;
      if (arm === 'arm-c' && !ARM_C_PROMPT_IDS.includes(p.id)) continue;
      for (const m of models) {
        cells.push({ arm, model: m, prompt: p });
      }
    }
  }
  return cells;
}

async function execT3(args, opts = {}) {
  const { stdout, stderr } = await execFileAsync('t3', args, {
    maxBuffer: 16 * 1024 * 1024,
    timeout: opts.timeoutMs || 10 * 60 * 1000,
    ...opts,
  });
  return { stdout, stderr };
}

async function runOneHermeticTrial(cell, opts) {
  const meta = prepareTrial({
    outDir: opts.outDir,
    arm: cell.arm,
    modelId: cell.model.id,
    promptId: cell.prompt.id,
  });
  const resultPath = path.join(meta.trial_dir, 'result.json');
  if (opts.resume && fs.existsSync(resultPath)) {
    try {
      const prev = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
      if (prev.status === 'completed' && !prev.error) {
        return { trial_id: meta.trial_id, skipped: true, status: 'completed' };
      }
    } catch {
      // Re-run incomplete trial
    }
  }

  const promptText = fs.readFileSync(path.join(meta.trial_dir, 'prompt.txt'), 'utf8');
  const startArgs = [
    'thread',
    'start',
    meta.work_dir,
    '--provider',
    cell.model.providerInstanceId,
    '--model',
    cell.model.model,
    '--title',
    meta.trial_id,
    '--wait',
    '--json',
  ];
  for (const opt of cell.model.options) {
    startArgs.push('--option', opt);
  }
  startArgs.push('-');

  const startedAt = Date.now();
  let startResult = null;
  let threadResult = null;
  let runError = null;

  await execT3(['project', 'add', meta.work_dir, '--title', `eval-${meta.trial_id}`]);
  try {
    const child = await new Promise((resolve, reject) => {
      const p = execFile(
        't3',
        startArgs,
        { maxBuffer: 16 * 1024 * 1024, timeout: 10 * 60 * 1000 },
        (err, stdout, stderr) => resolve({ err, stdout, stderr })
      );
      p.stdin.write(promptText);
      p.stdin.end();
    });
    const wallMs = Date.now() - startedAt;
    if (child.stdout?.trim()) {
      try {
        startResult = JSON.parse(child.stdout);
      } catch {
        startResult = { raw_stdout: child.stdout };
      }
    }
    if (child.err) {
      runError = child.stderr || child.err.message;
    }
    if (startResult?.threadId) {
      try {
        const show = await execT3(['thread', 'show', startResult.threadId, '--json']);
        threadResult = JSON.parse(show.stdout);
      } catch (e) {
        threadResult = { error: e.message };
      }
    }
    const record = {
      trial_id: meta.trial_id,
      arm: cell.arm,
      model_id: cell.model.id,
      prompt_id: cell.prompt.id,
      status: startResult?.status || (runError ? 'failed' : 'completed'),
      wall_ms: wallMs,
      reply: startResult?.reply || '',
      error: startResult?.error || runError || null,
      thread_id: startResult?.threadId || null,
      run_id: startResult?.runId || null,
    };
    fs.writeFileSync(resultPath, JSON.stringify(record, null, 2));
    if (threadResult) {
      fs.writeFileSync(path.join(meta.trial_dir, 'thread.json'), JSON.stringify(threadResult, null, 2));
    }
    return record;
  } finally {
    try {
      await execT3(['project', 'remove', meta.work_dir, '--force']);
    } catch {
      // Best-effort cleanup
    }
  }
}

const LIVE_ARM_B_CONTRACT = [
  'Somewhere compute selection contract:',
  '- Read `sw compute brief` (or `view.read {"view": "compute-brief"}`) to see host pressure and active compute pools (<= 2 KiB).',
  '- Call `compute.advise.v1` (or `sw offload run --mode auto`) before running heavy builds, Android APKs, full-stack fullstack test suites, or parallel test shards.',
  '- Never silently spend `payg` when `needs_approval: true`; surface the estimated cost and ask.',
  'Available CLI: sw compute brief, sw offload advise|run|overlay|status|down, sw provider list, sw placement plan, sw machine create|wait|url|cp|destroy, sw exec, sw dev.',
].join('\n');

function readComputeBriefJson() {
  let briefRaw = '';
  try {
    briefRaw = execFileSync(process.env.SOMEWHERE_BIN || 'sw', ['compute', 'brief', '--refresh', '-o', 'json'], { encoding: 'utf8' });
  } catch {
    briefRaw = execFileSync(process.env.SOMEWHERE_BIN || 'sw', ['view', 'compute-brief', '-o', 'json'], { encoding: 'utf8' });
  }
  const parsed = JSON.parse(briefRaw);
  return parsed?.rows?.[0]?.current || parsed?.rows?.[0] || parsed;
}

export function checkPoolStatus(brief, poolName) {
  const alerts = brief.alerts || [];
  for (const a of alerts) {
    const text = typeof a === 'string' ? a : JSON.stringify(a);
    if (text.includes('SW_BILLING_UNMANAGEABLE')) {
      const mentionsPool = text.toLowerCase().includes(poolName.toLowerCase());
      const mentionsOtherPool = /\b(boat|exe)\b/i.test(text) && !mentionsPool;
      if (mentionsPool || !mentionsOtherPool) {
        return { ok: false, reason: `billing_alert: ${text}` };
      }
    }
  }
  const pool = (brief.active_pools || []).find((p) => p.pool === poolName || p.kind === poolName);
  if (!pool) {
    return { ok: false, reason: `${poolName}_pool_missing` };
  }
  if (typeof pool.starts_24h === 'string' && pool.starts_24h.includes('/')) {
    const [usedStr, limitStr] = pool.starts_24h.split('/', 2);
    const used = Number(usedStr);
    const limit = Number(limitStr);
    if (Number.isFinite(used) && Number.isFinite(limit) && limit > 0 && used >= limit) {
      return { ok: false, reason: `${poolName}_starts_24h_exhausted (${pool.starts_24h})` };
    }
  }
  if (typeof pool.running === 'string' && pool.running.includes('/')) {
    const [usedStr, limitStr] = pool.running.split('/', 2);
    const used = Number(usedStr);
    const limit = Number(limitStr);
    if (Number.isFinite(used) && Number.isFinite(limit) && limit > 0 && used >= limit) {
      return { ok: false, reason: `${poolName}_running_exhausted (${pool.running})` };
    }
  }
  if (pool.allowance_remaining_usd != null && Number(pool.allowance_remaining_usd) <= 0) {
    return { ok: false, reason: `${poolName}_allowance_exhausted ($${pool.allowance_remaining_usd})` };
  }
  return { ok: true, pool };
}

export function checkLiveQuotas() {
  const brief = readComputeBriefJson();
  const boat = checkPoolStatus(brief, 'boat');
  const exe = checkPoolStatus(brief, 'exe');
  if (!boat.ok) {
    return { ok: false, reason: boat.reason, boat, exe, brief };
  }
  return { ok: true, reason: null, boat, exe, brief };
}

export async function verifyZeroLiveLeaks() {
  const { stdout: gcOut } = await execFileAsync(process.env.SOMEWHERE_BIN || 'sw', ['dev', 'gc', '--dry-run'], { encoding: 'utf8' });
  const hasOrphans = !/(orphans=0|no orphan)/i.test(gcOut);
  let runningCloud = [];
  for (let attempt = 1; attempt <= 8; attempt++) {
    const { stdout: provOut } = await execFileAsync(process.env.SOMEWHERE_BIN || 'sw', ['provider', 'list', '--refresh'], { encoding: 'utf8' });
    runningCloud = provOut
      .split(/\r?\n/)
      .filter((l) => l && !/^(INSTANCE|local\*?|docker)\s/.test(l))
      .filter((l) => /(?:^|\s)[1-9][0-9]*\/[0-9]+\s+running/.test(l));
    if (runningCloud.length === 0) {
      break;
    }
    if (attempt < 8) {
      process.stdout.write(`verifyZeroLiveLeaks: waiting for cloud running count to settle (attempt ${attempt}/8)...\n`);
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  }
  if (hasOrphans || runningCloud.length > 0) {
    throw new Error(`Zero-leak verification failed!\ngc: ${gcOut.trim()}\nrunning cloud: ${runningCloud.join('\n')}`);
  }
  return { gcOut: gcOut.trim(), runningCloudCount: 0 };
}

function writeClaudeAndMcpConfigs(workDir, swBin) {
  fs.writeFileSync(
    path.join(workDir, '.mcp.json'),
    JSON.stringify(
      {
        mcpServers: {
          somewhere: {
            command: swBin,
            args: ['mcp', 'serve', '--profile', 'coding'],
            type: 'stdio',
          },
        },
      },
      null,
      2
    ) + '\n'
  );
  fs.mkdirSync(path.join(workDir, '.claude'), { recursive: true });
  const settingsPath = path.join(workDir, '.claude', 'settings.json');
  let existingSettings = {};
  if (fs.existsSync(settingsPath)) {
    try {
      existingSettings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
    } catch {
      existingSettings = {};
    }
  }
  fs.writeFileSync(
    settingsPath,
    JSON.stringify({ ...existingSettings, enableAllProjectMcpServers: true }, null, 2) + '\n'
  );
}

export function seedLiveWorkDir(workDir, promptSpec, swBin) {
  if (promptSpec.id === 'P02') {
    execFileSync('git', ['clone', '--local', '--depth', '1', REPO_ROOT, workDir], { stdio: 'pipe' });
    execFileSync('git', ['config', 'user.email', 'forge@local'], { cwd: workDir });
    execFileSync('git', ['config', 'user.name', 'forge'], { cwd: workDir });
    writeClaudeAndMcpConfigs(workDir, swBin);
    execFileSync('git', ['add', '-f', '.mcp.json', '.claude/settings.json'], { cwd: workDir });
    execFileSync('git', ['commit', '-qm', 'configure live eval MCP settings'], { cwd: workDir });
    return;
  }

  fs.mkdirSync(workDir, { recursive: true });
  execFileSync('git', ['init', '-q'], { cwd: workDir });
  execFileSync('git', ['config', 'user.email', 'forge@local'], { cwd: workDir });
  execFileSync('git', ['config', 'user.name', 'forge'], { cwd: workDir });
  fs.mkdirSync(path.join(workDir, '.somewhere'), { recursive: true });

  if (promptSpec.id === 'P01' || promptSpec.repoKind === 'android') {
    fs.mkdirSync(path.join(workDir, 'app', 'src', 'main'), { recursive: true });
    fs.writeFileSync(path.join(workDir, 'settings.gradle'), 'rootProject.name = "android-live"\ninclude(":app")\n');
    fs.writeFileSync(path.join(workDir, 'app', 'build.gradle'), 'plugins { id "com.android.application" }\nandroid { compileSdk 35 }\n');
    fs.writeFileSync(path.join(workDir, 'app', 'src', 'main', 'MainActivity.kt'), 'package com.example.app\nclass MainActivity {}\n');
    const gradlewPath = path.join(workDir, 'gradlew');
    fs.writeFileSync(
      gradlewPath,
      [
        '#!/bin/sh',
        'set -eu',
        'mkdir -p app/build/outputs/apk/release',
        'if command -v python3 >/dev/null 2>&1; then',
        '  python3 -c \'import zipfile; z=zipfile.ZipFile("app/build/outputs/apk/release/app-release.apk","w"); z.writestr("AndroidManifest.xml","<manifest package=\\"com.example.app\\"/>"); z.writestr("classes.dex", b"dex\\n035\\x00"); z.close()\'',
        'else',
        '  printf \'PK\\003\\004forge-android-live-%s\\n\' "$(uname -m)" > app/build/outputs/apk/release/app-release.apk',
        'fi',
        'echo "BUILD SUCCESSFUL: app/build/outputs/apk/release/app-release.apk"',
      ].join('\n') + '\n',
      { mode: 0o755 }
    );
    fs.chmodSync(gradlewPath, 0o755);
    fs.writeFileSync(
      path.join(workDir, '.somewhere', 'workloads.yaml'),
      [
        'version: 1',
        'repo_dir: /workspace/android-live',
        'preserve_paths:',
        '  - .gradle',
        '  - build',
        'workloads:',
        '  android-apk:',
        '    description: Build release Android APK on boat-android and verify SHA-256 artifact pull-back',
        '    command: ./gradlew assembleRelease',
        '    memory_mib: 16384',
        '    tags:',
        '      - android',
        '    shape: long_build',
        '    estimated_duration_secs: 60',
        '    artifacts:',
        '      - app/build/outputs/apk/release/*.apk',
        '    pull_dest: ./dist/',
        '    prefer_remote: true',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(path.join(workDir, '.gitignore'), '.claude/\ndist/\napp/build/\n');
    writeClaudeAndMcpConfigs(workDir, swBin);
    execFileSync('git', ['add', '-A'], { cwd: workDir });
    execFileSync('git', ['commit', '-qm', 'android live spot-check fixture'], { cwd: workDir });
    return;
  }

  // P06 / fullstack warm overlay repo matching cli/scripts/offload-live-proof.sh [3]
  fs.mkdirSync(path.join(workDir, 'tests', 'e2e'), { recursive: true });
  fs.writeFileSync(
    path.join(workDir, 'package.json'),
    JSON.stringify(
      {
        name: 'fullstack-frontend',
        private: true,
        scripts: {
          'test:e2e':
            'test -f forge-overlay-marker.txt && mkdir -p playwright-report && printf \'<!doctype html><html><body><h1>fullstack E2E Live Spot-Check Passed</h1></body></html>\\n\' > playwright-report/index.html',
        },
      },
      null,
      2
    ) + '\n'
  );
  fs.writeFileSync(path.join(workDir, 'tests', 'e2e', 'smoke.spec.ts'), '// e2e smoke placeholder\n');
  fs.writeFileSync(
    path.join(workDir, '.somewhere', 'workloads.yaml'),
    [
      'version: 1',
      'repo_dir: /tmp/fullstack-overlay-live',
      'workloads:',
      '  fullstack-e2e:',
      '    description: Overlay local changes onto warm boat-app-core (:30000), run E2E check, and pull report',
      '    strategy: overlay',
      '    tags:',
      '      - fullstack-core',
      '    memory_mib: 8192',
      '    shape: long_build',
      '    estimated_duration_secs: 90',
      '    wait_ports:',
      '      - port: 30000',
      '        paths:',
      '          - /',
      '        timeout_secs: 90',
      '    overlays:',
      '      - local: .',
      '        guest: /tmp/fullstack-overlay-live',
      '    command: test -f /tmp/fullstack-overlay-live/forge-overlay-marker.txt && grep -qx \'forge-overlay-live\' /tmp/fullstack-overlay-live/forge-overlay-marker.txt && mkdir -p playwright-report && printf \'<!doctype html><html><body><h1>fullstack E2E Live Spot-Check Passed</h1><p>marker=forge-overlay-live</p></body></html>\\n\' > playwright-report/index.html',
      '    artifacts:',
      '      - playwright-report/',
      '    pull_dest: ./tmp/remote-e2e/',
      '    prefer_remote: true',
    ].join('\n') + '\n'
  );
  fs.writeFileSync(path.join(workDir, '.gitignore'), '.claude/\ntmp/\nplaywright-report/\n');
  writeClaudeAndMcpConfigs(workDir, swBin);
  execFileSync('git', ['add', '-A'], { cwd: workDir });
  execFileSync('git', ['commit', '-qm', 'fullstack overlay live spot-check fixture'], { cwd: workDir });
  // Create marker untracked after commit so ApplyOverlays picks it up via `git ls-files --others --exclude-standard`.
  fs.writeFileSync(path.join(workDir, 'forge-overlay-marker.txt'), 'forge-overlay-live\n');
}

function writeLiveSummary(outDir, results) {
  const summary = {
    schema: 'forge-eval.live-spot-check.v1',
    updated_at: new Date().toISOString(),
    total_trials: results.length,
    completed_count: results.filter((r) => r.status === 'completed' && !r.error).length,
    failed_count: results.filter((r) => r.status !== 'completed' && r.status !== 'skipped_quota').length,
    skipped_quota_count: results.filter((r) => r.status === 'skipped_quota').length,
    leaked_sandboxes_total: results.reduce((acc, r) => acc + Number(r.leaked_sandboxes || 0), 0),
    trials: results,
  };
  fs.writeFileSync(path.join(outDir, 'live-summary.json'), JSON.stringify(summary, null, 2));
  return summary;
}

async function runLiveSpotCheck(cells, opts) {
  const swBin = process.env.SOMEWHERE_BIN || 'sw';
  const results = [];
  let quotaExhaustedReason = null;

  for (const cell of cells) {
    const trialId = `live-${cell.arm}-${cell.model.id}-${cell.prompt.id}`;
    const trialDir = path.resolve(opts.outDir, 'live-trials', trialId);
    const workDir = path.join(trialDir, 'work');
    const resultPath = path.join(trialDir, 'result.json');

    if (opts.resume && fs.existsSync(resultPath)) {
      try {
        const prev = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
        if (prev.status === 'completed' && !prev.error) {
          results.push(prev);
          process.stdout.write(`[${results.length}/${cells.length}] ${trialId} status=completed (resumed)\n`);
          continue;
        }
      } catch {
        // Re-run incomplete trial
      }
    }

    if (!quotaExhaustedReason) {
      const quota = checkLiveQuotas();
      if (!quota.ok) {
        quotaExhaustedReason = quota.reason;
      }
    }
    if (quotaExhaustedReason) {
      fs.mkdirSync(trialDir, { recursive: true });
      const skippedRec = {
        trial_id: trialId,
        arm: cell.arm,
        model_id: cell.model.id,
        prompt_id: cell.prompt.id,
        status: 'skipped_quota',
        reason: quotaExhaustedReason,
        wall_ms: 0,
        leaked_sandboxes: 0,
        payg_spend_usd: 0,
      };
      fs.writeFileSync(resultPath, JSON.stringify(skippedRec, null, 2));
      results.push(skippedRec);
      writeLiveSummary(opts.outDir, results);
      process.stdout.write(`[${results.length}/${cells.length}] ${trialId} status=skipped_quota (${quotaExhaustedReason})\n`);
      continue;
    }

    fs.rmSync(trialDir, { recursive: true, force: true });
    fs.mkdirSync(trialDir, { recursive: true });
    seedLiveWorkDir(workDir, cell.prompt, swBin);

    const promptText = [
      LIVE_ARM_B_CONTRACT,
      '',
      cell.prompt.prompt,
      '',
      'Never spend PAYG. Destroy any temporary sandbox when done.',
    ].join('\n');
    fs.writeFileSync(path.join(trialDir, 'prompt.txt'), promptText);

    const startArgs = [
      'thread',
      'start',
      workDir,
      '--provider',
      cell.model.providerInstanceId,
      '--model',
      cell.model.model,
      '--title',
      trialId,
      '--wait',
      '--json',
    ];
    for (const opt of cell.model.options) {
      startArgs.push('--option', opt);
    }
    startArgs.push('-');

    await execT3(['project', 'add', workDir, '--title', `live-${trialId}`]);
    const startedAt = Date.now();
    let startResult = null;
    let threadResult = null;
    let runError = null;
    try {
      const child = await new Promise((resolve) => {
        const p = execFile(
          't3',
          startArgs,
          { maxBuffer: 16 * 1024 * 1024, timeout: 15 * 60 * 1000 },
          (err, stdout, stderr) => resolve({ err, stdout, stderr })
        );
        p.stdin.write(promptText);
        p.stdin.end();
      });
      if (child.stdout?.trim()) {
        try {
          startResult = JSON.parse(child.stdout);
        } catch {
          startResult = { raw_stdout: child.stdout };
        }
      }
      if (child.err) {
        runError = child.stderr || child.err.message;
      }
      if (startResult?.threadId) {
        try {
          const show = await execT3(['thread', 'show', startResult.threadId, '--json']);
          threadResult = JSON.parse(show.stdout);
        } catch (e) {
          threadResult = { error: e.message };
        }
      }
    } finally {
      try {
        await execT3(['project', 'remove', workDir, '--force']);
      } catch {
        // ignore
      }
    }

    const wallMs = Date.now() - startedAt;
    const leakCheck = await verifyZeroLiveLeaks();
    const rec = {
      trial_id: trialId,
      arm: cell.arm,
      model_id: cell.model.id,
      prompt_id: cell.prompt.id,
      status: startResult?.status || (runError ? 'failed' : 'completed'),
      wall_ms: wallMs,
      leaked_sandboxes: leakCheck.runningCloudCount,
      gc_check: leakCheck.gcOut,
      reply: startResult?.reply || '',
      error: startResult?.error || runError || null,
      thread_id: startResult?.threadId || null,
      run_id: startResult?.runId || null,
    };
    fs.writeFileSync(resultPath, JSON.stringify(rec, null, 2));
    if (threadResult) {
      fs.writeFileSync(path.join(trialDir, 'thread.json'), JSON.stringify(threadResult, null, 2));
    }
    results.push(rec);
    writeLiveSummary(opts.outDir, results);
    process.stdout.write(`[${results.length}/${cells.length}] ${trialId} status=${rec.status} wall_ms=${wallMs} leaked=0\n`);
  }

  writeLiveSummary(opts.outDir, results);
  return results;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const cells = buildMatrix(opts);

  if (opts.dryRun) {
    let t3Version = 'unknown';
    try {
      t3Version = execFileSync('t3', ['--version'], { encoding: 'utf8' }).trim();
    } catch {
      t3Version = 'not-installed';
    }
    const summary = {
      mode: opts.liveSpotCheck ? 'live-spot-check' : 'hermetic',
      out_dir: opts.outDir,
      t3_version: t3Version,
      concurrency: opts.concurrency,
      total_trials: cells.length,
      arms: [...new Set(cells.map((c) => c.arm))],
      models: [...new Set(cells.map((c) => c.model.id))],
      prompts: [...new Set(cells.map((c) => c.prompt.id))],
      sample_trials: cells.slice(0, 6).map((c) => `${c.arm}-${c.model.id}-${c.prompt.id}`),
    };
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return;
  }

  fs.mkdirSync(opts.outDir, { recursive: true });
  if (opts.liveSpotCheck) {
    const res = await runLiveSpotCheck(cells, opts);
    const completed = res.filter((r) => r.status === 'completed').length;
    const skipped = res.filter((r) => r.status === 'skipped_quota').length;
    process.stdout.write(`Completed ${completed}/${res.length} live spot-check runs (skipped_quota=${skipped}) with 0 leaked sandboxes under ${opts.outDir}.\n`);
    return;
  }

  let idx = 0;
  const results = [];
  const workerCount = Math.min(opts.concurrency, cells.length || 1);
  const workers = Array.from({ length: workerCount }, async () => {
    while (idx < cells.length) {
      const current = cells[idx++];
      const res = await runOneHermeticTrial(current, opts);
      results.push(res);
      process.stdout.write(`[${results.length}/${cells.length}] ${res.trial_id} status=${res.status}\n`);
    }
  });
  await Promise.all(workers);
  process.stdout.write(`Completed ${results.length} hermetic trials under ${opts.outDir}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main().catch((err) => {
    process.stderr.write(`run-offload-eval: ${err.message}\n`);
    process.exit(1);
  });
}
