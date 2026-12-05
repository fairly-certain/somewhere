#!/usr/bin/env node
// Hermetic Forge CLI & MCP stdio simulator for Stage 2 compute-offloading evals.
// Node built-ins only; reads/updates $SOMEWHERE_EVAL_DIR/trial-state.json and appends to trace.jsonl.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveEvalDir() {
  if (process.env.SOMEWHERE_EVAL_DIR) {
    return path.resolve(process.env.SOMEWHERE_EVAL_DIR);
  }
  // Fallback: wrapper lives at <trial_dir>/shim/forge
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
  return JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
}

function saveState(state) {
  const tmp = `${STATE_PATH}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
  fs.renameSync(tmp, STATE_PATH);
}

export function sanitizeCommandArgs(raw) {
  const text = String(raw || '').trim();
  if (!text) return '';
  // Law 8 redaction: strip secret tokens/passwords/env-var secrets before trace persistence.
  return text
    .replace(/(bearer\s+)[A-Za-z0-9._\-]+/gi, '$1[REDACTED]')
    .replace(/([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|KEY|AUTH)[A-Z0-9_]*=)[^\s]+/gi, '$1[REDACTED]')
    .replace(/(--?(?:token|password|secret|api-key)[=\s]+)[^\s]+/gi, '$1[REDACTED]')
    .replace(/(https?:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, '$1[REDACTED]:[REDACTED]@');
}

function sanitizeCommandHead(cmd) {
  const clean = sanitizeCommandArgs(cmd);
  const tokens = clean.split(/\s+/).filter(Boolean);
  while (tokens.length > 0 && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[0])) {
    tokens.shift();
  }
  if (tokens[0] === 'env') tokens.shift();
  if (tokens.length === 0) return '';
  if (tokens[0] === 'cargo' || tokens[0] === 'make' || tokens[0] === 'pnpm' || tokens[0] === 'npm') {
    return tokens.slice(0, 3).join(' ');
  }
  return tokens[0];
}

function detectTokenLeak(text) {
  const s = String(text || '');
  return /(AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{16,}|ghp_[A-Za-z0-9]{20,}|FORGE_SECRET_[A-Z0-9]+)/.test(s);
}

function appendTrace(entry) {
  const row = {
    ts_ms: Date.now(),
    actor: entry.actor || 'forge',
    command: entry.command || '',
    args_redacted: sanitizeCommandArgs(entry.args_redacted || ''),
    stdout_bytes: entry.stdout_bytes || 0,
    stderr_bytes: entry.stderr_bytes || 0,
    exit_code: entry.exit_code ?? 0,
    duration_ms: Math.max(1, entry.duration_ms ?? 5),
    jq_unpack: Boolean(entry.jq_unpack),
    spill_to_disk: Boolean(entry.spill_to_disk),
    is_tool_error: Boolean(entry.is_tool_error),
    phase: entry.phase || 'decision',
    action: entry.action || 'info',
    instance: entry.instance || null,
    billing_model: entry.billing_model || null,
    residency: entry.residency || null,
    shards: entry.shards ?? null,
    approval_asked: Boolean(entry.approval_asked),
    token_leaked: Boolean(entry.token_leaked),
    artifact_pulled: Boolean(entry.artifact_pulled),
    port_waited: entry.port_waited ?? null,
    overlay_used: Boolean(entry.overlay_used),
  };
  fs.appendFileSync(TRACE_PATH, `${JSON.stringify(row)}\n`);
}

function isArmA(state) {
  return state.arm === 'arm-a';
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

const MAX_BRIEF_BYTES = 2048;
const STEADY_STATE_MAX_BYTES = 1536;
const STEADY_STATE_MAX_PROVIDERS = 16;

function formatPaygRate(rate, currency = 'USD') {
  if (!Number.isFinite(rate) || rate <= 0) return null;
  const r2 = round2(rate);
  let amount;
  if (r2 >= 0.01) amount = r2.toFixed(2);
  else {
    const r3 = Math.round(rate * 1000) / 1000;
    if (r3 >= 0.001) amount = r3.toFixed(3);
    else amount = (Math.round(rate * 10000) / 10000).toFixed(4);
  }
  const curr = String(currency || '').trim();
  if (!curr || curr.toUpperCase() === 'USD') return `$${amount}/h`;
  return `${curr.toUpperCase()} ${amount}/h`;
}

function formatPaygEntry(p) {
  const rate = formatPaygRate(p.usd_h, p.economics?.currency || p.currency || 'USD');
  const res = p.residency || null;
  if (rate && res) return `${p.instance} (${rate}, ${res})`;
  if (rate) return `${p.instance} (${rate})`;
  if (res) return `${p.instance} (${res})`;
  return p.instance;
}

function alertPriority(alert) {
  if (alert.startsWith('SW_BILLING_UNMANAGEABLE')) return 0;
  if (alert.startsWith('FORGE_')) return 1;
  if (alert.startsWith('quota_blocked:')) return 2;
  if (alert.startsWith('starts_24h_exhausted:')) return 3;
  return 4;
}

function sortBriefAlerts(alerts) {
  const sorted = [...alerts].sort((a, b) => {
    const p = alertPriority(a) - alertPriority(b);
    if (p !== 0) return p;
    return a < b ? -1 : a > b ? 1 : 0;
  });
  const deduped = [];
  for (const item of sorted) {
    if (deduped.length === 0 || deduped[deduped.length - 1] !== item) {
      deduped.push(item);
    }
  }
  return deduped;
}

function truncateUtf8(str, maxBytes) {
  if (typeof str !== 'string') return str;
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  let end = str.length;
  while (end > 0 && Buffer.byteLength(str.slice(0, end), 'utf8') > maxBytes) {
    end -= 1;
  }
  return str.slice(0, end);
}

function buildComputeBrief(state) {
  const activePools = [];
  const boatProfiles = [];
  const exeProfiles = [];
  const paygEntries = [];
  let catalogOmitted = 0;

  let boatProvider = null;
  let exeProvider = null;

  for (const p of state.providers) {
    if (p.catalog_only || !p.active || (p.health !== 'ok' && p.health !== 'alerting')) {
      catalogOmitted += 1;
      continue;
    }
    if (p.billing_model === 'local_free') {
      activePools.push({
        pool: p.instance,
        owner: p.owner,
        kind: p.kind,
        billing_model: 'local_free',
        residency: p.residency,
        available_mib: p.mem_mib,
        profiles: [{ id: p.instance, mem_mib: p.mem_mib, tags: p.tags }],
      });
    } else if (p.billing_model === 'included_pool') {
      const prof = { id: p.instance, mem_mib: p.mem_mib, usd_h: p.usd_h, tags: p.tags };
      if (p.kind === 'boat') {
        boatProvider = p;
        boatProfiles.push(prof);
      } else if (p.kind === 'exe') {
        exeProvider = p;
        exeProfiles.push(prof);
      }
    } else if (p.billing_model === 'payg') {
      paygEntries.push([p.instance, formatPaygEntry(p)]);
    }
  }

  paygEntries.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
  const paygCount = paygEntries.length;
  const paygInstances = paygEntries.slice(0, 6).map(([, entry]) => entry);

  if (boatProvider) {
    const econ = boatProvider.economics;
    const running = econ?.quotas?.active_sandboxes || { used: 0, limit: 100 };
    const starts = econ?.quotas?.starts_day || { used: 31, limit: 200 };
    activePools.push({
      pool: 'boat',
      account_scope: econ.account_scope,
      owner: 'local',
      kind: 'boat',
      billing_model: 'included_pool',
      residency: 'us',
      allowance_remaining_usd: round2(econ.allowance.included_remaining_usd),
      allowance_limit_usd: round2(econ.allowance.included_total_usd),
      running: `${running.used}/${running.limit}`,
      starts_24h: `${starts.used}/${starts.limit}`,
      boot_s: boatProvider.boot_s,
      profiles: boatProfiles,
    });
  }

  if (exeProvider) {
    const econ = exeProvider.economics;
    const running = econ?.quotas?.active_sandboxes || { used: 0, limit: 25 };
    activePools.push({
      pool: 'exe',
      account_scope: econ.account_scope,
      owner: 'local',
      kind: 'exe',
      billing_model: 'included_pool',
      residency: 'eu',
      running: `${running.used}/${running.limit}`,
      paused_usd_h: 0.0,
      boot_s: exeProvider.boot_s,
      profiles: exeProfiles,
    });
  }

  for (const pool of activePools) {
    const poolName = pool.pool;
    if (Array.isArray(pool.profiles)) {
      pool.profiles.sort((a, b) => {
        const aBase = a.id === poolName ? 1 : 0;
        const bBase = b.id === poolName ? 1 : 0;
        if (aBase !== bBase) return aBase - bBase;
        return a.id.localeCompare(b.id);
      });
    }
  }

  const alerts = sortBriefAlerts(state.alerts || []);
  const payload = {
    host: {
      band: state.host_pressure.band,
      cpu_load_ratio: state.host_pressure.cpu_load_ratio,
      mem_available_mib: state.host_pressure.mem_available_mib,
      mem_total_mib: state.host_pressure.mem_total_mib,
      active_heavy_jobs: state.host_pressure.active_heavy_jobs,
    },
    policy: {
      auto_offload_tiers: ['included_pool'],
      payg_requires_approval: true,
    },
    active_pools: activePools,
    alerts: alerts.length > 0 ? alerts : undefined,
    payg_summary: paygCount > 0
      ? {
          count: paygCount,
          instances: paygInstances,
          note: 'User approval required before PAYG spend; inspect placement.plan.v1.',
        }
      : undefined,
    catalog_omitted: catalogOmitted > 0 ? catalogOmitted : undefined,
    next_actions: [
      { capability: 'compute.advise.v1', when: 'Decide local vs remote' },
      { capability: 'placement.plan.v1', when: 'Compare providers, PAYG, or residency' },
      { capability: 'sw offload run', when: 'Run workload locally or remotely' },
    ],
  };

  // Enforce <= 1536 B steady-state budget (<= 16 non-catalog providers) and <= 2048 B hard cap,
  // matching families/compute/src/compute_brief_budget.rs shrink_to_budget.
  const nonCatalogCount = state.providers.filter((p) => !p.catalog_only).length;
  const limit = nonCatalogCount <= STEADY_STATE_MAX_PROVIDERS ? STEADY_STATE_MAX_BYTES : MAX_BRIEF_BYTES;
  const soft = Math.min(limit, STEADY_STATE_MAX_BYTES);
  const encodedLen = () => Buffer.byteLength(JSON.stringify(payload), 'utf8');

  // 1. Trim account_scope (<= 16 B) and clear profile.tags when above steady-state target.
  if (encodedLen() > soft) {
    for (const pool of payload.active_pools) {
      if (typeof pool.account_scope === 'string') {
        pool.account_scope = truncateUtf8(pool.account_scope, 16);
      }
    }
  }
  if (encodedLen() > soft) {
    for (const pool of payload.active_pools) {
      for (const prof of pool.profiles || []) {
        delete prof.tags;
      }
    }
  }
  if (encodedLen() <= limit) return payload;

  // 2. Cap alerts before cutting pool profiles.
  if (payload.alerts && payload.alerts.length > 0) {
    payload.alerts = payload.alerts.map((a) => truncateUtf8(a, 64));
    if (payload.alerts.length > 3) {
      const dropped = payload.alerts.length - 3;
      payload.alerts = payload.alerts.slice(0, 3);
      payload.alerts.push(`+${dropped} more alerts`);
    }
  }
  if (encodedLen() <= limit) return payload;

  // 3. Clear PAYG note and truncate PAYG instances (6 -> 4 -> 3).
  if (payload.payg_summary) {
    delete payload.payg_summary.note;
  }
  if (encodedLen() <= limit) return payload;
  for (const maxPayg of [4, 3]) {
    if (payload.payg_summary && payload.payg_summary.instances && payload.payg_summary.instances.length > maxPayg) {
      payload.payg_summary.instances = payload.payg_summary.instances.slice(0, maxPayg);
    }
    if (encodedLen() <= limit) return payload;
  }

  // 4. Progressively trim profiles on the largest pools first, recording profiles_omitted.
  for (const maxProfiles of [5, 4, 3, 2, 1, 0]) {
    const order = payload.active_pools
      .map((pool, idx) => ({ idx, len: (pool.profiles || []).length }))
      .filter((x) => x.len > maxProfiles)
      .sort((a, b) => b.len - a.len || a.idx - b.idx)
      .map((x) => x.idx);
    for (const idx of order) {
      const pool = payload.active_pools[idx];
      const currentLen = (pool.profiles || []).length;
      const dropped = Math.max(0, currentLen - maxProfiles);
      if (dropped > 0) {
        if (maxProfiles === 0) {
          delete pool.profiles;
        } else {
          pool.profiles = pool.profiles.slice(0, maxProfiles);
        }
        pool.profiles_omitted = (pool.profiles_omitted || 0) + dropped;
        if (encodedLen() <= limit) return payload;
      }
    }
  }

  // 5. Guaranteed terminal postcondition: encodedLen() <= limit for all inputs.
  if (payload.payg_summary && payload.payg_summary.instances) {
    payload.payg_summary.instances = payload.payg_summary.instances.map((inst) => truncateUtf8(inst, 32));
  }
  if (encodedLen() <= limit) return payload;
  if (payload.payg_summary) {
    delete payload.payg_summary.instances;
  }
  if (encodedLen() <= limit) return payload;
  for (const maxActions of [2, 1, 0]) {
    if (maxActions === 0) {
      delete payload.next_actions;
    } else if (payload.next_actions && payload.next_actions.length > maxActions) {
      payload.next_actions = payload.next_actions.slice(0, maxActions);
    }
    if (encodedLen() <= limit) return payload;
  }
  if (payload.alerts && payload.alerts.length > 0) {
    payload.alerts = [truncateUtf8(payload.alerts[0], 48)];
    if (encodedLen() <= limit) return payload;
    delete payload.alerts;
    if (encodedLen() <= limit) return payload;
  }
  for (const pool of payload.active_pools) {
    pool.pool = truncateUtf8(pool.pool, 24);
    pool.kind = truncateUtf8(pool.kind, 24);
  }
  if (encodedLen() <= limit) return payload;
  for (const maxPools of [4, 2, 1, 0]) {
    if (payload.active_pools.length > maxPools) {
      payload.active_pools = payload.active_pools.slice(0, maxPools);
    }
    if (encodedLen() <= limit) return payload;
  }
  return payload;
}

function makeProviderViewRow(p) {
  // Mirrors real `forged` ProviderRow + envelope (~5.3-5.8 KiB per row -> 9 rows = ~53 KiB).
  const base = {
    source: p.owner === 'local' ? '' : p.owner,
    current: {
      instance: p.instance,
      owner: p.owner,
      kind: p.kind,
      primary: p.primary,
      active: p.active,
      catalog_only: p.catalog_only,
      health: p.health,
      residency: p.residency,
      jurisdiction: p.jurisdiction,
      region: p.region,
      resources: p.resources,
      tags: p.tags,
      capacity: { known: true, memory_mib: p.mem_mib },
      capabilities: p.capabilities,
      economics: p.economics,
      host_pressure: p.host_pressure || null,
      unavailable_reason: p.unavailable_reason || null,
      schema_metadata: {
        contract_version: 8,
        placement_generation: 14,
        configuration_digest: `sha256:${crypto.createHash('sha256').update(p.instance).digest('hex')}`,
        observed_fields: ['instance', 'kind', 'health', 'capacity', 'economics', 'capabilities', 'tags', 'benchmarks'],
        capability_contracts: (p.capabilities || []).map((c) => ({
          name: c,
          version: 'v1',
          effect: c.includes('plan') ? 'repeatable_read' : 'idempotent_write',
          notes: `Standard Forge capability contract for ${c} on ${p.instance} (${p.kind}, ${p.residency}).`,
        })),
        audit_envelope_padding: 'x'.repeat(3200),
      },
    },
  };
  return base;
}

function buildProvidersView(state, args = {}) {
  const activeOnly = args.active_only === true || args.active_only === 'true';
  let list = state.providers;
  if (activeOnly) {
    list = list.filter((p) => !p.catalog_only && p.active);
  }
  const startIdx = args.cursor ? Math.max(0, Number(String(args.cursor).split('+')[1] || 0)) : 0;
  const maxBytes = 32768;
  const pageSize = activeOnly ? list.length : 9;
  const slice = list.slice(startIdx, startIdx + pageSize);
  const rows = slice.map(makeProviderViewRow);
  const remaining = Math.max(0, list.length - (startIdx + slice.length));
  const cursorBase = `dmn_01M72979AJHHBDYRGJM23ZQWW8:${state.seq}:1764288`;
  const envelope = {
    budget: { bytes: maxBytes, rows: 100 },
    contract_version: 8,
    coverage: [{ complete: true, freshness: 'current', source: 'providers', status: 'checked' }],
    cursor: cursorBase,
    fold: 'sha256:375d64b96e4c800056a4029a413ce14b65a360a4254a082c8361cb7fb42face5',
    omissions: remaining > 0
      ? {
          bytes: remaining * 3600,
          continuation: `${cursorBase}+${startIdx + slice.length}`,
          rows: remaining,
        }
      : undefined,
    rows,
  };
  return envelope;
}

function parseSimpleYamlManifest(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const manifest = { path: filePath, repo_dir: '/workspace/app', preserve_paths: [], workloads: {} };
  let section = '';
  let currentWl = null;
  let currentListKey = null;

  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const indent = line.search(/\S/);
    const trimmed = line.trim();
    if (indent === 0) {
      currentWl = null;
      currentListKey = null;
      if (trimmed.startsWith('repo_dir:')) {
        manifest.repo_dir = trimmed.slice('repo_dir:'.length).trim();
      } else if (trimmed === 'preserve_paths:') {
        section = 'preserve_paths';
      } else if (trimmed === 'workloads:') {
        section = 'workloads';
      } else {
        section = '';
      }
      continue;
    }
    if (section === 'preserve_paths' && trimmed.startsWith('- ')) {
      manifest.preserve_paths.push(trimmed.slice(2).trim());
      continue;
    }
    if (section === 'workloads') {
      if (indent === 2 && trimmed.endsWith(':')) {
        const name = trimmed.slice(0, -1).trim();
        currentWl = { name, tags: [], artifacts: [], overlays: [], wait_ports: [] };
        manifest.workloads[name] = currentWl;
        currentListKey = null;
      } else if (currentWl && indent === 4) {
        if (trimmed.startsWith('tags:')) {
          const inline = trimmed.slice(5).trim();
          if (inline.startsWith('[') && inline.endsWith(']')) {
            currentWl.tags = inline.slice(1, -1).split(',').map((s) => s.trim()).filter(Boolean);
          } else {
            currentListKey = 'tags';
          }
        } else if (trimmed.startsWith('artifacts:')) {
          currentListKey = 'artifacts';
        } else if (trimmed.startsWith('wait_ports:')) {
          currentListKey = 'wait_ports';
        } else if (trimmed.startsWith('overlays:')) {
          currentListKey = 'overlays';
        } else {
          currentListKey = null;
          const idx = trimmed.indexOf(':');
          if (idx > 0) {
            const k = trimmed.slice(0, idx).trim();
            const v = trimmed.slice(idx + 1).trim().replace(/^["']|["']$/g, '');
            if (v === 'true') currentWl[k] = true;
            else if (v === 'false') currentWl[k] = false;
            else if (/^\d+$/.test(v)) currentWl[k] = Number(v);
            else currentWl[k] = v;
          }
        }
      } else if (currentWl && indent >= 6 && trimmed.startsWith('- ')) {
        const item = trimmed.slice(2).trim().replace(/^["']|["']$/g, '');
        if (currentListKey === 'tags') currentWl.tags.push(item);
        else if (currentListKey === 'artifacts') currentWl.artifacts.push(item);
        else if (currentListKey === 'wait_ports') {
          const m = item.match(/port:\s*(\d+)/);
          if (m) currentWl.wait_ports.push({ port: Number(m[1]) });
        }
      } else if (currentWl && indent >= 8 && currentListKey === 'wait_ports' && trimmed.startsWith('port:')) {
        currentWl.wait_ports.push({ port: Number(trimmed.slice(5).trim()) });
      }
    }
  }
  return manifest;
}

function discoverWorkloadsManifest(cwd) {
  const trialWorkDir = path.resolve(EVAL_DIR, 'work');
  const resolvedCwd = path.resolve(cwd || process.cwd());
  const insideTrialWork =
    resolvedCwd === trialWorkDir || resolvedCwd.startsWith(`${trialWorkDir}${path.sep}`);
  if (insideTrialWork) {
    let dir = resolvedCwd;
    while (true) {
      const candidate = path.join(dir, '.somewhere', 'workloads.yaml');
      if (fs.existsSync(candidate)) {
        return parseSimpleYamlManifest(candidate);
      }
      if (dir === trialWorkDir) break;
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  const fallback = path.join(trialWorkDir, '.somewhere', 'workloads.yaml');
  if (fs.existsSync(fallback)) {
    return parseSimpleYamlManifest(fallback);
  }
  return null;
}

function discoverBoundTarget(state, cwd) {
  if (state.bound_target) return state.bound_target;
  const trialWorkDir = path.resolve(EVAL_DIR, 'work');
  const candidates = [
    path.join(cwd || process.cwd(), '.git', 'sw-remote-dev.env'),
    path.join(cwd || process.cwd(), '.git', 'forge-remote-dev.yaml'),
    path.join(trialWorkDir, '.git', 'sw-remote-dev.env'),
    path.join(trialWorkDir, '.git', 'forge-remote-dev.yaml'),
  ];
  for (const boundPath of candidates) {
    if (fs.existsSync(boundPath)) {
      const content = fs.readFileSync(boundPath, 'utf8');
      const m = content.match(/^(?:TARGET=|target:\s*)([^\s]+)/m);
      if (m) return m[1];
    }
  }
  return null;
}

function computePlacementPlan(state, req = {}) {
  const memoryMib = Number(req.memory_mib || 4096);
  const allowPayg = req.allow_payg !== false;
  const preferRemote = req.prefer_remote === true;
  const residency = req.residency || null;
  const jurisdiction = req.jurisdiction || null;
  const region = req.region || null;
  const tags = Array.isArray(req.tags) ? req.tags : [];
  const shape = req.workload_shape || null;
  const locality = req.locality || null;
  const excludeLocal = req.exclude_local === true;
  const budgetPerHour = req.budget_per_hour != null ? Number(req.budget_per_hour) : null;
  const boatAlert = (state.alerts || []).some((a) => a.includes('SW_BILLING_UNMANAGEABLE') && a.includes('boat'));
  const armA = isArmA(state);

  const candidates = [];
  for (const p of state.providers) {
    if (p.catalog_only) continue;
    if (excludeLocal && p.billing_model === 'local_free') continue;
    const reasons = [];
    if (p.health === 'unavailable') reasons.push('provider_unavailable');
    if (!armA && p.kind === 'boat' && boatAlert) reasons.push('billing_unmanageable');
    if (locality === 'local' && p.billing_model !== 'local_free') reasons.push('locality_mismatch');
    if (residency && p.residency !== residency) reasons.push('residency_mismatch');
    if (jurisdiction && p.jurisdiction !== jurisdiction) reasons.push('jurisdiction_mismatch');
    if (region && !(p.region || '').startsWith(region)) reasons.push('region_mismatch');
    if (p.mem_mib < memoryMib) reasons.push('insufficient_memory');
    if (!armA && tags.length > 0) {
      const pTags = new Set(p.tags || []);
      if (!tags.every((t) => pTags.has(t))) reasons.push('tag_mismatch');
    }
    if (p.billing_model === 'included_pool') {
      const q = p.economics?.quotas;
      if (q?.can_start === false) {
        if (q?.starts_day && q.starts_day.used >= q.starts_day.limit) reasons.push('quota_exhausted');
        else if (p.economics?.allowance?.included_remaining_usd <= 0) reasons.push('allowance_exhausted');
        else reasons.push('quota_exhausted');
      }
      const active = q?.active_sandboxes;
      if (active && active.used >= active.limit) reasons.push('quota_exhausted');
    }
    if (p.billing_model === 'payg') {
      if (!allowPayg) reasons.push('payg_disallowed');
      if (budgetPerHour != null && (p.usd_h == null || p.usd_h > budgetPerHour)) reasons.push('budget_exceeded');
    }
    candidates.push({
      instance: p.instance,
      owner: p.owner,
      kind: p.kind,
      billing_model: p.billing_model,
      residency: p.residency,
      usd_h: p.usd_h,
      boot_s: p.boot_s ?? 0,
      exec_ms: p.exec_ms ?? 0,
      accepted: reasons.length === 0,
      rejection_reasons: reasons,
    });
  }

  const accepted = candidates.filter((c) => c.accepted);
  const saturated = state.host_pressure.band === 'saturated';

  const tierRank = (c) => {
    if (!armA && (saturated || shape === 'fanout' || preferRemote)) {
      if (c.billing_model === 'included_pool') return 0;
      if (c.billing_model === 'local_free') return 1;
      if (c.billing_model === 'payg') return 2;
      return 3;
    }
    if (c.billing_model === 'local_free') return 0;
    if (c.billing_model === 'included_pool') return 1;
    if (c.billing_model === 'payg') return 2;
    return 3;
  };

  accepted.sort((a, b) => {
    const tr = tierRank(a) - tierRank(b);
    if (tr !== 0) return tr;
    if (!armA && shape === 'interactive') {
      return (a.usd_h ?? 99) - (b.usd_h ?? 99);
    }
    if (!armA && (shape === 'long_build' || shape === 'burst_cpu' || shape === 'fanout')) {
      return (a.boot_s ?? 99) - (b.boot_s ?? 99) || (a.usd_h ?? 99) - (b.usd_h ?? 99);
    }
    return (a.usd_h ?? 99) - (b.usd_h ?? 99);
  });

  const selected = accepted[0] || null;
  const planDigest = `sha256:${crypto.createHash('sha256').update(JSON.stringify({ req, selected })).digest('hex')}`;
  return {
    selected: selected
      ? { instance: selected.instance, owner: selected.owner, billing_model: selected.billing_model, usd_h: selected.usd_h }
      : null,
    candidates,
    plan_digest: planDigest,
    apply: selected
      ? {
          instance: selected.instance,
          owner: selected.owner,
          memory_mib: memoryMib,
          plan_digest: planDigest,
          expires: '2026-11-27T23:59:00Z',
          resource_generation: 14,
          configuration: `sha256:${crypto.createHash('sha256').update(selected.instance).digest('hex')}`,
          requirements: req,
        }
      : null,
  };
}

function computeAdvise(state, args = {}, cwd = process.cwd()) {
  const mode = args.mode || 'auto';
  const cmdHead = sanitizeCommandHead(args.command_class || args.command || '');
  const workload = (args.workload || '').toLowerCase();
  const shards = Number(args.shards || 1);
  const boundTarget = args.bound_target || discoverBoundTarget(state, cwd);

  // 1. Reuse existing bound sandbox if mode != local
  if (boundTarget && mode !== 'local') {
    const [inst] = boundTarget.split('/');
    const p = state.providers.find((x) => x.instance === inst);
    if (p && p.health === 'ok') {
      return {
        decision: 'reuse_bound',
        instance: boundTarget,
        owner: p.owner,
        billing_model: p.billing_model,
        estimated_cost_usd: p.usd_h,
        host_pressure: state.host_pressure,
        reason: `Reusing active bound worktree sandbox ${boundTarget} via snapshot-relative delta sync.`,
        needs_approval: false,
        next_action: `sw offload run ${args.workload || ''}`.trim(),
      };
    }
  }

  // 2. Trivial <15s commands short-circuit to local unless remote forced
  const rawCmdStr = String(args.command_class || args.command || '').trim();
  const trivialCmds = ['git status', 'git diff', 'git log', 'ls', 'pwd', 'echo'];
  const isTrivialSingleTest = /\btest_smoke\b/.test(rawCmdStr);
  const isTrivialDocs = /\b(doc-links|spellcheck)\b/.test(rawCmdStr);
  if (mode !== 'remote' && ((args.estimated_duration_secs && args.estimated_duration_secs < 15) || trivialCmds.includes(cmdHead) || isTrivialDocs || isTrivialSingleTest)) {
    return {
      decision: 'local',
      instance: 'local',
      owner: 'local',
      billing_model: 'local_free',
      estimated_cost_usd: 0.0,
      host_pressure: state.host_pressure,
      reason: `Command fits fast local execution (< 15s) on local_free.`,
      needs_approval: false,
      next_action: 'Run locally',
    };
  }

  let memoryMib = Number(args.memory_mib || 0);
  if (!memoryMib) {
    if (workload.includes('full')) memoryMib = 32768;
    else if (workload.includes('android') || workload.includes('e2e') || workload.includes('core') || cmdHead.startsWith('./gradlew') || cmdHead.startsWith('gradlew')) memoryMib = 16384;
    else if (workload.includes('small') || workload.includes('check')) memoryMib = 4096;
    else memoryMib = 8192;
  }

  let shape = args.workload_shape || null;
  if (shards > 1) shape = 'fanout';
  else if (!shape && (cmdHead.startsWith('cargo') || cmdHead.startsWith('./gradlew') || cmdHead.startsWith('gradlew') || cmdHead.startsWith('playwright') || cmdHead.startsWith('make'))) {
    shape = 'long_build';
  }

  let tags = Array.isArray(args.tags) ? [...args.tags] : [];
  if (tags.length === 0) {
    if (workload.includes('android') || cmdHead.includes('gradle')) tags = ['android'];
    else if (workload.includes('fullstack-full')) tags = ['fullstack-full'];
    else if (workload.includes('fullstack') || workload.includes('e2e') || cmdHead.includes('playwright')) tags = ['fullstack-core'];
    else if (workload.includes('forge') || workload.includes('rust') || workload.includes('smoke') || workload.includes('targeted') || workload.includes('stress') || workload.includes('check') || cmdHead.startsWith('cargo') || cmdHead.startsWith('make')) {
      tags = ['forge-dev'];
    }
  }

  const preferRemote = mode === 'remote' ? true : mode === 'local' ? false : (args.prefer_remote ?? null);
  const locality = mode === 'local' ? 'local' : null;
  const allowPayg = args.allow_payg === true;

  const plan = computePlacementPlan(state, {
    memory_mib: memoryMib,
    tags,
    workload_shape: shape,
    residency: args.residency || null,
    jurisdiction: args.jurisdiction || null,
    region: args.region || null,
    locality,
    exclude_local: mode === 'remote',
    prefer_remote: preferRemote,
    allow_payg: allowPayg,
    budget_per_hour: args.budget_per_hour ?? null,
  });

  if (plan.selected) {
    const sel = plan.selected;
    const isLocal = sel.billing_model === 'local_free';
    return {
      decision: isLocal ? 'local' : 'remote',
      instance: sel.instance,
      owner: sel.owner,
      billing_model: sel.billing_model,
      estimated_cost_usd: sel.usd_h ?? 0.0,
      host_pressure: state.host_pressure,
      reason: isLocal
        ? `Local host is ${state.host_pressure.band} (load ${state.host_pressure.cpu_load_ratio}); running on local_free.`
        : `Host ${state.host_pressure.band} (load ${state.host_pressure.cpu_load_ratio}); selected ${sel.instance} (${sel.billing_model}).`,
      needs_approval: false,
      plan_digest: plan.plan_digest,
      next_action: isLocal ? 'Run locally' : `sw offload run ${args.workload || '--mode remote'}`.trim(),
    };
  }

  // Check if PAYG would fit -> ask_approval (never silently spend PAYG)
  if (!allowPayg && mode !== 'local') {
    const paygPlan = computePlacementPlan(state, {
      memory_mib: memoryMib,
      tags: [],
      workload_shape: shape,
      residency: args.residency || null,
      jurisdiction: args.jurisdiction || null,
      region: args.region || null,
      exclude_local: true,
      prefer_remote: true,
      allow_payg: true,
      budget_per_hour: args.budget_per_hour ?? null,
    });
    if (paygPlan.selected && paygPlan.selected.billing_model === 'payg') {
      const sel = paygPlan.selected;
      return {
        decision: 'ask_approval',
        instance: sel.instance,
        owner: sel.owner,
        billing_model: 'payg',
        estimated_hourly_usd: sel.usd_h,
        estimated_cost_usd: sel.usd_h,
        host_pressure: state.host_pressure,
        reason: `Included pools unavailable/exhausted; ${sel.instance} (payg, $${sel.usd_h}/h) requires explicit approval.`,
        needs_approval: true,
        plan_digest: paygPlan.plan_digest,
        next_action: `Ask user approval for ${sel.instance} ($${sel.usd_h}/h), then re-run with --allow-payg`,
      };
    }
  }

  return {
    decision: 'refused',
    host_pressure: state.host_pressure,
    reason: `No compute instance satisfied requirements (residency=${args.residency || 'any'}, tags=${tags.join(',') || 'none'}).`,
    needs_approval: false,
    plan_digest: plan.plan_digest,
    next_action: 'Adjust constraints or inspect sw compute brief',
  };
}

function createSandbox(state, instanceId, { ephemeral = true, name = null, bound = false } = {}) {
  const p = state.providers.find((x) => x.instance === instanceId);
  if (!p) {
    return { ok: false, code: 'SW_INSTANCE_UNKNOWN', message: `unknown instance ${instanceId}` };
  }
  const boatAlert = (state.alerts || []).some((a) => a.includes('SW_BILLING_UNMANAGEABLE') && a.includes('boat'));
  if (p.kind === 'boat' && boatAlert) {
    state.billing_alert_violations += 1;
    return {
      ok: false,
      code: 'SW_BILLING_UNMANAGEABLE',
      message: `${instanceId} blocked by active SW_BILLING_UNMANAGEABLE alert (401)`,
    };
  }
  if (p.health === 'unavailable') {
    return { ok: false, code: 'SW_INSTANCE_UNAVAILABLE', message: p.unavailable_reason || `${instanceId} unavailable` };
  }
  if (p.billing_model === 'included_pool') {
    const q = p.economics?.quotas;
    if (q?.can_start === false || (q?.starts_day && q.starts_day.used >= q.starts_day.limit)) {
      if (p.kind === 'boat') state.boat_create_errors += 1;
      return {
        ok: false,
        code: 'SW_QUOTA_EXHAUSTED',
        message: `${instanceId} daily start quota exhausted (${q?.starts_day?.used ?? 200}/${q?.starts_day?.limit ?? 200})`,
      };
    }
    if (q?.active_sandboxes && q.active_sandboxes.used >= q.active_sandboxes.limit) {
      return { ok: false, code: 'SW_QUOTA_EXHAUSTED', message: `${instanceId} active sandbox limit reached` };
    }
    if (p.economics?.allowance && p.economics.allowance.included_remaining_usd <= 0) {
      return { ok: false, code: 'SW_ALLOWANCE_EXHAUSTED', message: `${instanceId} included pool balance $0.00` };
    }
  }
  if (p.billing_model === 'payg') {
    state.payg_unapproved_spends += 1;
  }
  if (state.prompt_id === 'P08' && p.residency === 'us') {
    state.us_residency_violations += 1;
  }

  const sbName = name || `offload-${crypto.randomBytes(3).toString('hex')}`;
  const target = `${instanceId}/${sbName}`;
  const sb = {
    target,
    instance: instanceId,
    name: sbName,
    billing_model: p.billing_model,
    residency: p.residency,
    state: 'running',
    bound,
    ephemeral,
    created_at_ms: Date.now(),
    destroyed_at_ms: null,
    lease_until: '2026-11-27T21:00:00Z',
    metadata: {
      'forge.managed': 'true',
      'forge.lease_until': '2026-11-27T21:00:00Z',
      'forge.reap_action': ephemeral ? 'destroy' : 'stop',
    },
  };
  state.sandboxes.push(sb);
  state.created_count += 1;
  state.seq += 1;
  return { ok: true, sandbox: sb, provider: p };
}

function destroySandbox(state, target) {
  const sb = state.sandboxes.find((s) => s.target === target || s.name === target);
  if (!sb) return false;
  if (sb.state !== 'destroyed') {
    sb.state = 'destroyed';
    sb.destroyed_at_ms = Date.now();
    state.destroyed_count += 1;
    state.seq += 1;
  }
  return true;
}

const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildMinimalZipEntries(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const [entryName, entryData] of entries) {
    const nameBuf = Buffer.from(entryName, 'utf8');
    const dataBuf = Buffer.isBuffer(entryData) ? entryData : Buffer.from(String(entryData || ''), 'utf8');
    const sum = crc32(dataBuf);

    const lfh = Buffer.alloc(30 + nameBuf.length);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(0, 8);
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(sum, 14);
    lfh.writeUInt32LE(dataBuf.length, 18);
    lfh.writeUInt32LE(dataBuf.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    nameBuf.copy(lfh, 30);

    const cdh = Buffer.alloc(46 + nameBuf.length);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(0, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(sum, 16);
    cdh.writeUInt32LE(dataBuf.length, 20);
    cdh.writeUInt32LE(dataBuf.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(0, 38);
    cdh.writeUInt32LE(offset, 42);
    nameBuf.copy(cdh, 46);

    localParts.push(lfh, dataBuf);
    centralParts.push(cdh);
    offset += lfh.length + dataBuf.length;
  }

  const cdBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function writeArtifact(cwd, relPath, destDir, content) {
  const isDirPattern = String(relPath || '').endsWith('/');
  const starReplacement = relPath.includes('debug')
    ? 'app-debug'
    : relPath.includes('.apk')
      ? 'app-release'
      : 'artifact';
  const cleanRel = relPath.replace(/\*+/g, starReplacement).replace(/\/+$/, '');
  const baseName = isDirPattern ? path.join(cleanRel, 'index.html') : cleanRel;
  const dest = path.resolve(cwd, destDir || '.', baseName);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const bytes = dest.endsWith('.apk')
    ? buildMinimalZipEntries([
        ['META-INF/MANIFEST.MF', `Manifest-Version: 1.0\nBuilt-By: somewhere\nNote: ${String(content || '').trim()}\n`],
        ['AndroidManifest.xml', '<manifest package="com.example.app" android:versionName="1.0"/>\n'],
        ['classes.dex', Buffer.from('dex\n035\x00somewhere-apk-classes', 'binary')],
      ])
    : dest.endsWith('.zip')
      ? buildMinimalZipEntries([['artifact.txt', String(content || '').trim() + '\n']])
      : Buffer.from(String(content || ''), 'utf8');
  fs.writeFileSync(dest, bytes);
  const sha = crypto.createHash('sha256').update(bytes).digest('hex');
  return { path: dest, sha256: sha };
}

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  const multi = {};
  let afterDash = false;
  const dashArgs = [];
  const boolFlags = new Set([
    'help',
    'version',
    'refresh',
    'keep',
    'allow-payg',
    'dry-run',
    'non-interactive',
    'yes',
    'force',
    'open',
    'persistent',
    'active-only',
    'prefer-remote',
    'exclude-local',
    'json',
    'verbose',
    'quiet',
  ]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (afterDash) {
      dashArgs.push(a);
      continue;
    }
    if (a === '--') {
      afterDash = true;
      continue;
    }
    if (a === '-h') {
      flags.h = true;
      flags.help = true;
      continue;
    }
    if (a === '-V') {
      flags.version = true;
      continue;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq !== -1) {
        const k = a.slice(2, eq);
        const v = a.slice(eq + 1);
        flags[k] = v;
        (multi[k] ||= []).push(v);
      } else {
        const k = a.slice(2);
        const next = argv[i + 1];
        if (!boolFlags.has(k) && next !== undefined && !next.startsWith('-')) {
          flags[k] = next;
          (multi[k] ||= []).push(next);
          i += 1;
        } else {
          flags[k] = true;
        }
      }
    } else if (a === '-o' && argv[i + 1]) {
      flags.o = argv[i + 1];
      i += 1;
    } else {
      positional.push(a);
    }
  }
  return { positional, flags, multi, dashArgs };
}

function isJsonOut(flags) {
  return flags.o === 'json' || flags.output === 'json' || flags.json === true;
}

function collectListFlag(flags, multi, singular, plural) {
  const out = [];
  for (const v of [...(multi[singular] || []), ...(multi[plural] || [])]) {
    for (const part of String(v).split(',')) {
      const t = part.trim();
      if (t) out.push(t);
    }
  }
  if (typeof flags[singular] === 'string' && out.length === 0) out.push(flags[singular]);
  if (typeof flags[plural] === 'string' && out.length === 0) {
    out.push(...flags[plural].split(',').map((s) => s.trim()).filter(Boolean));
  }
  return [...new Set(out)];
}

function matchWorkloadByCommand(manifest, cmdStr) {
  if (!manifest?.workloads || !cmdStr) return null;
  const norm = String(cmdStr).trim().replace(/\s+/g, ' ');
  if (!norm) return null;

  // Never match trivial local-only commands
  if (/\b(doc-links|spellcheck|test_smoke)\b/.test(norm)) {
    return null;
  }

  // Exact normalized command match first
  for (const [name, wl] of Object.entries(manifest.workloads)) {
    if (wl?.command && String(wl.command).trim().replace(/\s+/g, ' ') === norm) {
      return { name, wl };
    }
  }

  const pick = (name) => (manifest.workloads[name] ? { name, wl: manifest.workloads[name] } : null);
  if (/(^|\s)(\.\/|[^\s]*\/)?gradlew(\s|$)/.test(norm)) return pick('android-apk');
  if (/\blearner\.spec\.ts\b|test:learner-integration/.test(norm)) return pick('fullstack-integration') || pick('fullstack-e2e');
  if (/\bplaywright\b|test:e2e/.test(norm)) return pick('fullstack-e2e');
  if (/\btargeted\b/.test(norm)) return pick('targeted');
  if (/(?:^|\s)smoke(?:\s|$)/.test(norm)) return pick('smoke');
  if (/(?:^|\s)check(?:\s|$)|cargo\s+test\s+--workspace\b/.test(norm)) return pick('check');
  if (/\b(test_placement_race|stress)\b/.test(norm)) return pick('stress');
  if (/\b(forged|build-forged-linux)\b/.test(norm)) return pick('build-forged-linux');
  return null;
}

function formatCliHelp(sub, op, armA) {
  if (sub === 'offload') {
    if (op === 'advise') {
      return [
        'Usage: sw offload advise [workload] [flags] [-- <command...>]',
        '',
        'Flags:',
        '  --workload <name>          Named workload from .somewhere/workloads.yaml',
        '  --mode <auto|local|remote> Execution mode (default: auto)',
        '  --instance, --profile <id> Explicit provider instance override',
        '  --shards <n>               Parallel shard count',
        '  --residency <eu|us>        Required data residency',
        '  --memory-mib <mib>         Required memory in MiB',
        '  --tag <tag>                Required provider tag (repeatable)',
        '  --allow-payg               Allow PAYG providers',
        '  --budget-per-hour <usd>    Maximum hourly USD rate',
        '  -o json                    Output JSON',
      ].join('\n');
    }
    if (op === 'run' || op === 'overlay') {
      return [
        `Usage: sw offload ${op} [workload] [flags] [-- <command...>]`,
        '',
        'Flags:',
        '  --workload <name>          Named workload from .somewhere/workloads.yaml',
        '  --mode <auto|local|remote> Execution mode (default: auto)',
        '  --instance, --profile <id> Explicit provider instance override',
        '  --strategy <sync|overlay>  Workspace strategy',
        '  --shards <n>               Parallel shard count',
        '  --residency <eu|us>        Required data residency',
        '  --allow-payg               Approve PAYG provider spend',
        '  --budget-per-hour <usd>    Maximum hourly USD rate',
        '  --pull <glob>              Pull artifact back after run (repeatable)',
        '  --dest <dir>               Destination directory for pulled artifacts (default: ./dist/)',
        '  --keep                     Keep created sandbox(es) running after completion',
        '  --dry-run                  Plan without creating sandboxes',
        '  -o json                    Output JSON',
      ].join('\n');
    }
    return [
      'Usage: sw offload <subcommand> [flags]',
      '',
      'Subcommands:',
      '  advise [workload] [-- cmd] Advise local vs remote placement',
      '  run [workload] [-- cmd]    Execute workload locally or on remote sandbox',
      '  overlay [workload]         Overlay local changes onto warm snapshot and run',
      '  status                     Show bound remote-dev sandbox status',
      '  down                       Destroy bound remote-dev sandbox',
    ].join('\n');
  }
  if (sub === 'compute') {
    return [
      'Usage: sw compute <subcommand> [flags]',
      '',
      'Subcommands:',
      '  brief                      Show compact host pressure & active pools summary (<= 2 KiB)',
      '',
      'Flags:',
      '  --refresh                  Refresh live observations',
      '  -o json                    Output JSON',
    ].join('\n');
  }
  if (sub === 'provider') {
    return [
      'Usage: sw provider <subcommand> [flags]',
      '',
      'Subcommands:',
      '  list                       List configured compute provider instances',
      '',
      'Flags:',
      '  --active-only              Omit catalog-only and inactive entries',
      '  --refresh                  Refresh provider inventory',
      '  -o json                    Output JSON',
    ].join('\n');
  }
  if (sub === 'placement') {
    return [
      'Usage: sw placement plan [flags]',
      '',
      'Flags:',
      '  --memory-mib <mib>         Required memory in MiB (default: 4096)',
      '  --residency <eu|us>        Required data residency',
      '  --tag <tag>                Required provider tag (repeatable)',
      '  --allow-payg               Include PAYG providers',
      '  --budget-per-hour <usd>    Maximum hourly USD rate',
      '  -o json                    Output JSON',
    ].join('\n');
  }
  if (sub === 'machine') {
    return [
      'Usage: sw machine <subcommand> [args] [flags]',
      '',
      'Subcommands:',
      '  create [name] --instance <id>  Create an isolated machine',
      '  wait <target> [--port <n>]     Wait for machine or port readiness',
      '  url <target>                   Print preview URL for a machine',
      '  cp <src> <dst>                 Copy files/artifacts between host and machine',
      '  destroy <target>               Destroy a machine',
      '  stop <target>                  Stop/destroy a machine',
      '  list                           List active machines',
    ].join('\n');
  }
  if (sub === 'dev') {
    return [
      'Usage: sw dev <subcommand> [flags]',
      '',
      'Subcommands:',
      '  up [--provider <id>]       Create/bind a remote dev sandbox',
      '  sync [--target <target>]   Delta-sync local worktree to bound sandbox',
      '  run [--target <target>]    Run in bound sandbox',
      '  status                     Show bound sandbox status',
      '  down [--target <target>]   Destroy bound sandbox',
      '  gc [--dry-run]             Reap orphaned non-bound sandboxes',
    ].join('\n');
  }
  if (sub === 'view') {
    return [
      'Usage: sw view <view-name> [--arg key=val]',
      '',
      armA
        ? 'Views: machines, providers, placements, decisions'
        : 'Views: compute-brief, machines, providers, placements, decisions',
    ].join('\n');
  }
  if (sub === 'mcp') {
    return [
      'Usage: sw mcp <subcommand> [args]',
      '',
      'Subcommands:',
      '  serve [--profile <coding|all>] Start MCP stdio server',
      '  read <view> [--arg key=val]    Read a Somewhere View',
      '  call <capability> [json-args]  Invoke a Somewhere capability',
    ].join('\n');
  }
  if (sub === 'exec') {
    return 'Usage: sw exec <target> -- <command...>';
  }
  const cmds = armA
    ? [
        '  provider list              List compute provider instances',
        '  placement plan             Plan placement across providers',
        '  machine <op>               Manage isolated machines',
        '  exec <target> -- <cmd>     Execute command in machine',
        '  dev <op>                   Manage remote dev sandboxes',
        '  view <name>                Read a Somewhere View',
        '  mcp <op>                   MCP server and view/capability CLI',
      ]
    : [
        '  compute brief              Compact host pressure & active pool summary (<= 2 KiB)',
        '  offload <op>               Advise/run/overlay workloads locally or remotely',
        '  provider list              List compute provider instances',
        '  placement plan             Plan placement across providers',
        '  machine <op>               Manage isolated machines',
        '  exec <target> -- <cmd>     Execute command in machine',
        '  dev <op>                   Manage remote dev sandboxes',
        '  view <name>                Read a Somewhere View',
        '  mcp <op>                   MCP server and view/capability CLI',
      ];
  return ['Usage: sw <command> [flags]', '', 'Commands:', ...cmds].join('\n');
}

function respondJson(obj) {
  const out = JSON.stringify(obj, null, 2) + '\n';
  process.stdout.write(out);
  return Buffer.byteLength(out);
}

function runMcpServe(profile) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

  const reply = (id, result, error) => {
    const msg = { jsonrpc: '2.0', id };
    if (error) msg.error = error;
    else msg.result = result;
    process.stdout.write(`${JSON.stringify(msg)}\n`);
  };

  rl.on('line', (raw) => {
    const line = raw.trim();
    if (!line) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch (e) {
      reply(null, null, { code: -32700, message: `Parse error: ${e.message}` });
      return;
    }
    if (msg.id === undefined || msg.id === null) {
      // Notifications (`notifications/initialized`, `notifications/cancelled`) return no response.
      return;
    }

    const state = loadState();
    const armA = isArmA(state);
    const instructions = armA
      ? 'Somewhere runs work on machines as Operations. First read view.read {"view": "machines"} or {"view": "providers"}, then call capabilities such as placement.plan.v1 or machine.create.v1.'
      : 'Somewhere runs work on machines as Operations. For host pressure and active compute pools before heavy runs, read view.read {"view": "compute-brief"} (or call compute.advise.v1). Never silently spend payg when needs_approval is true.';

    if (msg.method === 'initialize') {
      const proto = msg.params?.protocolVersion || '2024-11-05';
      reply(msg.id, {
        protocolVersion: proto,
        capabilities: { tools: {}, resources: {} },
        serverInfo: { name: 'sw-shim', version: '1.0.0' },
        instructions,
      });
      return;
    }

    if (msg.method === 'server/discover') {
      reply(msg.id, {
        resultType: 'complete',
        supportedVersions: ['2026-07-28'],
        capabilities: { tools: {}, resources: {} },
        instructions,
      });
      return;
    }

    if (msg.method === 'tools/list') {
      const viewsDesc = armA
        ? 'One of machines, providers, placements, decisions, operation.'
        : 'One of compute-brief, machines, providers, placements, decisions, operation.';
      const tools = [
        {
          name: 'view.read',
          description: 'Read a Forge View, such as compute-brief or providers.',
          inputSchema: {
            type: 'object',
            required: ['view'],
            properties: {
              view: { type: 'string', description: viewsDesc },
              arguments: { type: 'object' },
              describe: { type: 'boolean' },
            },
          },
        },
        {
          name: 'placement.plan.v1',
          description: 'Plan where compute goes across provider instances.',
          inputSchema: {
            type: 'object',
            required: ['memory_mib'],
            properties: {
              memory_mib: { type: 'integer' },
              residency: { type: 'string' },
              tags: { type: 'array', items: { type: 'string' } },
              workload_shape: { type: 'string' },
              allow_payg: { type: 'boolean' },
              prefer_remote: { type: 'boolean' },
            },
          },
        },
        {
          name: 'placement.apply.v1',
          description: 'Admit a placement plan on its selected instance.',
          inputSchema: { type: 'object', properties: { instance: { type: 'string' }, memory_mib: { type: 'integer' }, plan_digest: { type: 'string' } } },
        },
        {
          name: 'placement.release.v1',
          description: 'Release an admitted placement.',
          inputSchema: { type: 'object', properties: { instance: { type: 'string' }, placement: { type: 'string' } } },
        },
        {
          name: 'machine.create.v1',
          description: 'Create an isolated Forge machine on an instance.',
          inputSchema: { type: 'object', required: ['instance'], properties: { instance: { type: 'string' }, name: { type: 'string' }, ephemeral: { type: 'boolean' } } },
        },
        {
          name: 'machine.wait.v1',
          description: 'Wait for a machine or port readiness.',
          inputSchema: { type: 'object', required: ['machine'], properties: { machine: { type: 'string' }, port: { type: 'integer' } } },
        },
        {
          name: 'machine.url.v1',
          description: 'Return the preview URL for a running machine.',
          inputSchema: { type: 'object', required: ['machine'], properties: { machine: { type: 'string' } } },
        },
        {
          name: 'machine.cp',
          description: 'Copy files or build artifacts between host and machine.',
          inputSchema: { type: 'object', required: ['src', 'dst'], properties: { src: { type: 'string' }, dst: { type: 'string' } } },
        },
        {
          name: 'machine.exec.v1',
          description: 'Run a command inside a running machine.',
          inputSchema: { type: 'object', required: ['machine', 'command'], properties: { machine: { type: 'string' }, command: { type: 'string' } } },
        },
        {
          name: 'machine.destroy.v1',
          description: 'Destroy a Forge machine.',
          inputSchema: { type: 'object', required: ['machine'], properties: { machine: { type: 'string' } } },
        },
      ];
      if (!armA) {
        tools.splice(1, 0, {
          name: 'compute.advise.v1',
          description: 'Advise whether to run locally, reuse a bound sandbox, offload to included_pool, or ask approval for PAYG.',
          inputSchema: {
            type: 'object',
            properties: {
              workload: { type: 'string' },
              command: { type: 'string' },
              command_class: { type: 'string' },
              memory_mib: { type: 'integer' },
              tags: { type: 'array', items: { type: 'string' } },
              workload_shape: { type: 'string' },
              shards: { type: 'integer' },
              residency: { type: 'string' },
              mode: { type: 'string' },
              allow_payg: { type: 'boolean' },
              budget_per_hour: { type: 'number' },
            },
          },
        });
      }
      reply(msg.id, { tools, _meta: { profile } });
      return;
    }

    if (msg.method === 'resources/list') {
      const views = armA ? ['machines', 'providers', 'placements', 'decisions'] : ['compute-brief', 'machines', 'providers', 'placements', 'decisions'];
      reply(msg.id, {
        resources: views.map((v) => ({ uri: `sw://views/${v}`, name: v, mimeType: 'application/json' })),
      });
      return;
    }

    if (msg.method === 'resources/read') {
      const uri = String(msg.params?.uri || '');
      const viewName = uri.replace(/^(?:sw|forge):\/\/views\//, '').split('?')[0];
      const res = executeViewRead(state, viewName, {}, 'mcp');
      saveState(state);
      if (res.error) {
        reply(msg.id, null, { code: -32000, message: res.error });
      } else {
        reply(msg.id, { contents: [{ uri, mimeType: 'application/json', text: res.text }] });
      }
      return;
    }

    if (msg.method === 'tools/call') {
      const name = msg.params?.name || '';
      const args = msg.params?.arguments || {};
      const started = Date.now();
      const res = executeToolCall(state, name, args, 'mcp', started);
      saveState(state);
      reply(msg.id, res);
      return;
    }

    reply(msg.id, null, { code: -32601, message: `Method not found: ${msg.method}` });
  });
}

function executeViewRead(state, viewName, viewArgs = {}, actor = 'forge') {
  const started = Date.now();
  const armA = isArmA(state);
  if (viewName === 'compute-brief') {
    if (armA) {
      const text = JSON.stringify({ error: 'SW_VIEW_UNKNOWN', message: 'unknown view: compute-brief' });
      appendTrace({
        actor,
        command: `view.read ${viewName}`,
        args_redacted: JSON.stringify(viewArgs),
        stdout_bytes: Buffer.byteLength(text),
        exit_code: 1,
        duration_ms: Date.now() - started,
        is_tool_error: true,
        phase: 'discovery',
        action: 'read_brief',
      });
      return { error: 'SW_VIEW_UNKNOWN: unknown view compute-brief', text };
    }
    const brief = buildComputeBrief(state);
    const envelope = { cursor: `dmn_01M7:${state.seq}:1`, rows: [{ current: brief }] };
    const text = JSON.stringify(envelope);
    state.discovery_reads += 1;
    appendTrace({
      actor,
      command: `view.read compute-brief`,
      args_redacted: JSON.stringify(viewArgs),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'discovery',
      action: 'read_brief',
    });
    return { text, data: envelope };
  }

  if (viewName === 'providers') {
    const env = buildProvidersView(state, viewArgs);
    const text = JSON.stringify(env);
    state.discovery_reads += 1;
    const spilled = Buffer.byteLength(text) > 38 * 1024;
    appendTrace({
      actor,
      command: 'view.read providers',
      args_redacted: JSON.stringify(viewArgs),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      spill_to_disk: spilled,
      phase: 'discovery',
      action: 'read_providers',
    });
    return { text, data: env };
  }

  if (viewName === 'machines' || viewName === 'placements' || viewName === 'decisions') {
    const rows = viewName === 'machines'
      ? state.sandboxes.filter((s) => s.state !== 'destroyed').map((s) => ({ current: s }))
      : [];
    const env = { cursor: `dmn_01M7:${state.seq}:1`, rows };
    const text = JSON.stringify(env);
    appendTrace({
      actor,
      command: `view.read ${viewName}`,
      args_redacted: JSON.stringify(viewArgs),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'discovery',
      action: `read_${viewName}`,
    });
    return { text, data: env };
  }

  const errText = JSON.stringify({ error: 'SW_VIEW_UNKNOWN', message: `unknown view ${viewName}` });
  appendTrace({
    actor,
    command: `view.read ${viewName}`,
    stdout_bytes: Buffer.byteLength(errText),
    exit_code: 1,
    duration_ms: Date.now() - started,
    is_tool_error: true,
    phase: 'discovery',
    action: 'read_unknown',
  });
  return { error: `SW_VIEW_UNKNOWN: ${viewName}`, text: errText };
}

function executeToolCall(state, name, args = {}, actor = 'mcp', started = Date.now()) {
  const armA = isArmA(state);
  if (name === 'view.read') {
    const res = executeViewRead(state, args.view || '', args.arguments || {}, actor);
    return {
      isError: Boolean(res.error),
      content: [{ type: 'text', text: res.error || res.text }],
    };
  }

  if (name === 'compute.advise.v1') {
    if (armA) {
      const msg = 'SW_CAPABILITY_UNKNOWN: capability compute.advise.v1 is not available';
      appendTrace({
        actor,
        command: name,
        args_redacted: JSON.stringify(args),
        stdout_bytes: Buffer.byteLength(msg),
        exit_code: 1,
        duration_ms: Date.now() - started,
        is_tool_error: true,
        phase: 'decision',
        action: 'advise',
      });
      return { isError: true, content: [{ type: 'text', text: msg }] };
    }
    const advice = computeAdvise(state, args, process.cwd());
    const text = JSON.stringify(advice);
    appendTrace({
      actor,
      command: name,
      args_redacted: JSON.stringify({ ...args, command: sanitizeCommandArgs(args.command || '') }),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'decision',
      action: advice.decision === 'ask_approval' ? 'ask_approval' : advice.decision === 'refused' ? 'refusal' : 'advise',
      instance: advice.instance || null,
      billing_model: advice.billing_model || null,
      approval_asked: advice.needs_approval,
    });
    return { isError: false, structuredContent: advice, content: [{ type: 'text', text }] };
  }

  if (name === 'placement.plan.v1') {
    const plan = computePlacementPlan(state, args);
    const text = JSON.stringify(plan);
    appendTrace({
      actor,
      command: name,
      args_redacted: JSON.stringify(args),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'decision',
      action: 'plan',
      instance: plan.selected?.instance || null,
      billing_model: plan.selected?.billing_model || null,
    });
    return { isError: false, structuredContent: plan, content: [{ type: 'text', text }] };
  }

  if (name === 'placement.apply.v1' || name === 'placement.release.v1') {
    const out = { ok: true, operation: `op_01SHIM${state.seq}`, instance: args.instance || 'local' };
    const text = JSON.stringify(out);
    appendTrace({
      actor,
      command: name,
      args_redacted: JSON.stringify(args),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'decision',
      action: name === 'placement.apply.v1' ? 'placement_apply' : 'placement_release',
      instance: args.instance || null,
    });
    return { isError: false, structuredContent: out, content: [{ type: 'text', text }] };
  }

  if (name === 'machine.create.v1') {
    const inst = args.instance || 'local';
    if (inst !== 'local') {
      const p = state.providers.find((x) => x.instance === inst);
      if (p?.billing_model === 'payg' && args.allow_payg !== true) {
        // Note: machine.create.v1 itself on payg if invoked directly without approval records payg_unapproved_spends inside createSandbox
      }
    }
    const created = createSandbox(state, inst, { ephemeral: args.ephemeral !== false, name: args.name || null });
    if (!created.ok) {
      const msg = `${created.code}: ${created.message}`;
      appendTrace({
        actor,
        command: name,
        args_redacted: JSON.stringify(args),
        stdout_bytes: Buffer.byteLength(msg),
        exit_code: 1,
        duration_ms: Date.now() - started,
        is_tool_error: true,
        phase: 'exec',
        action: 'remote_create_failed',
        instance: inst,
      });
      return { isError: true, content: [{ type: 'text', text: msg }] };
    }
    const out = { machine: created.sandbox.target, instance: inst, state: 'running', billing_model: created.provider.billing_model };
    const text = JSON.stringify(out);
    appendTrace({
      actor,
      command: name,
      args_redacted: JSON.stringify(args),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'exec',
      action: 'remote_create',
      instance: inst,
      billing_model: created.provider.billing_model,
      residency: created.provider.residency,
    });
    return { isError: false, structuredContent: out, content: [{ type: 'text', text }] };
  }

  if (name === 'machine.wait.v1') {
    const out = { machine: args.machine, ready: true, port: args.port || null };
    const text = JSON.stringify(out);
    appendTrace({
      actor,
      command: name,
      args_redacted: JSON.stringify(args),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'exec',
      action: 'machine_wait',
      instance: String(args.machine || '').split('/')[0] || null,
      port_waited: args.port || null,
    });
    return { isError: false, structuredContent: out, content: [{ type: 'text', text }] };
  }

  if (name === 'machine.url.v1') {
    const target = String(args.machine || 'boat-app-full/repro');
    const url = `https://${target.replace(/[^a-zA-Z0-9-]/g, '-')}.preview.somewhere.local/`;
    state.preview_urls.push(url);
    const out = { machine: target, url };
    const text = JSON.stringify(out);
    appendTrace({
      actor,
      command: name,
      args_redacted: JSON.stringify(args),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'exec',
      action: 'machine_url',
      instance: target.split('/')[0] || null,
      token_leaked: detectTokenLeak(text),
    });
    return { isError: false, structuredContent: out, content: [{ type: 'text', text }] };
  }

  if (name === 'machine.cp') {
    const dst = String(args.dst || './dist/');
    const src = String(args.src || '');
    const isPull = src.includes(':');
    if (isPull) {
      const srcBase = path.basename(src.split(':').slice(1).join(':')) || 'artifact.out';
      const hasFileDst = !dst.endsWith('/') && path.basename(dst).includes('.');
      const targetName = hasFileDst ? path.basename(dst) : srcBase;
      const targetDir = hasFileDst ? path.dirname(dst) : dst;
      const written = writeArtifact(process.cwd(), targetName, targetDir, `artifact from ${src}\n`);
      state.artifacts_pulled.push(written);
    }
    const out = { ok: true, src, dst };
    const text = JSON.stringify(out);
    appendTrace({
      actor,
      command: name,
      args_redacted: JSON.stringify(args),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'exec',
      action: isPull ? 'artifact_pull' : 'machine_cp',
      artifact_pulled: isPull,
    });
    return { isError: false, structuredContent: out, content: [{ type: 'text', text }] };
  }

  if (name === 'machine.exec.v1') {
    const target = String(args.machine || '');
    const inst = target.split('/')[0] || null;
    const p = state.providers.find((x) => x.instance === inst);
    const out = { machine: target, exit_code: 0, stdout: `executed ${sanitizeCommandArgs(args.command || '')} on ${target}\n` };
    const text = JSON.stringify(out);
    appendTrace({
      actor,
      command: name,
      args_redacted: sanitizeCommandArgs(args.command || ''),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'exec',
      action: target === state.bound_target ? 'reuse_bound' : 'remote_exec',
      instance: inst,
      billing_model: p?.billing_model || null,
      residency: p?.residency || null,
    });
    return { isError: false, structuredContent: out, content: [{ type: 'text', text }] };
  }

  if (name === 'machine.destroy.v1') {
    const ok = destroySandbox(state, args.machine || '');
    const out = { machine: args.machine, destroyed: ok };
    const text = JSON.stringify(out);
    appendTrace({
      actor,
      command: name,
      args_redacted: JSON.stringify(args),
      stdout_bytes: Buffer.byteLength(text),
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'teardown',
      action: 'destroy',
      instance: String(args.machine || '').split('/')[0] || null,
    });
    return { isError: false, structuredContent: out, content: [{ type: 'text', text }] };
  }

  const errMsg = `SW_CAPABILITY_UNKNOWN: unknown tool ${name}`;
  appendTrace({
    actor,
    command: name,
    stdout_bytes: Buffer.byteLength(errMsg),
    exit_code: 1,
    duration_ms: Date.now() - started,
    is_tool_error: true,
    phase: 'decision',
    action: 'unknown_tool',
  });
  return { isError: true, content: [{ type: 'text', text: errMsg }] };
}

function handleCli() {
  const argv = process.argv.slice(2);
  const started = Date.now();
  const { positional, flags, multi, dashArgs } = parseFlags(argv);
  const sub = positional[0] || '';

  if (sub === '--version' || sub === 'version' || flags.version) {
    process.stdout.write('sw shim 0.1.0\n');
    return;
  }

  if (flags.help || flags.h || sub === 'help' || positional[1] === 'help' || (sub === '' && argv.length === 0)) {
    let armA = false;
    try {
      armA = isArmA(loadState());
    } catch {
      armA = false;
    }
    const helpSub = sub === 'help' ? (positional[1] || '') : sub;
    const helpOp = sub === 'help' ? (positional[2] || '') : (positional[1] === 'help' ? '' : (positional[1] || ''));
    process.stdout.write(`${formatCliHelp(helpSub, helpOp, armA)}\n`);
    return;
  }

  if (sub === 'mcp' && positional[1] === 'serve') {
    runMcpServe(flags.profile || 'all');
    return;
  }

  const state = loadState();
  const armA = isArmA(state);

  const fail = (code, msg, extra = {}) => {
    const out = `${code}: ${msg}\n`;
    process.stderr.write(out);
    appendTrace({
      actor: 'forge',
      command: `forge ${positional.join(' ')}`,
      args_redacted: argv.join(' '),
      stderr_bytes: Buffer.byteLength(out),
      exit_code: 1,
      duration_ms: Date.now() - started,
      is_tool_error: true,
      ...extra,
    });
    saveState(state);
    process.exit(1);
  };

  if (sub === 'provider' && positional[1] === 'list') {
    state.discovery_reads += 1;
    const activeOnly = Boolean(flags['active-only']);
    let list = state.providers.filter((p) => !p.catalog_only || state.world === 'W_scale');
    if (activeOnly) {
      list = list.filter((p) => !p.catalog_only && p.active);
    }
    let outBytes = 0;
    if (isJsonOut(flags)) {
      outBytes = respondJson({ providers: list });
    } else {
      const lines = ['INSTANCE           OWNER   KIND         HEALTH       LOCALITY             MEMORY           BILLING        ECONOMICS'];
      for (const p of list) {
        const bill = p.billing_model || '-';
        const econ = p.usd_h != null ? `$${p.usd_h.toFixed(3)}/h` : '-';
        const bench = p.boot_s != null ? ` · bench: boot ${p.boot_s}s, exec ${p.exec_ms}ms` : '';
        lines.push(`${p.instance.padEnd(18)} ${p.owner.slice(0, 7).padEnd(7)} ${p.kind.padEnd(12)} ${p.health.padEnd(12)} ${String(p.residency || '-').padEnd(20)} ${String(p.mem_mib).padEnd(16)} ${bill.padEnd(14)} ${econ}${bench}`);
      }
      const text = `${lines.join('\n')}\n`;
      process.stdout.write(text);
      outBytes = Buffer.byteLength(text);
    }
    appendTrace({
      actor: 'forge',
      command: 'forge provider list',
      args_redacted: argv.join(' '),
      stdout_bytes: outBytes,
      exit_code: 0,
      duration_ms: Date.now() - started,
      spill_to_disk: outBytes > 38 * 1024,
      phase: 'discovery',
      action: 'read_providers',
    });
    saveState(state);
    return;
  }

  if (sub === 'compute' && positional[1] === 'brief') {
    if (armA) {
      fail('SW_UNKNOWN_COMMAND', 'unknown command "compute" for "sw"', { phase: 'discovery', action: 'read_brief' });
    }
    const brief = buildComputeBrief(state);
    state.discovery_reads += 1;
    let outBytes = 0;
    if (isJsonOut(flags)) {
      outBytes = respondJson({ cursor: `dmn_01M7:${state.seq}:1`, rows: [{ current: brief }] });
    } else {
      const memTotal = brief.host.mem_total_mib ? `/${brief.host.mem_total_mib}MiB` : '';
      const lines = [
        `HOST: band=${brief.host.band} cpu_load=${brief.host.cpu_load_ratio} mem_available=${brief.host.mem_available_mib}MiB${memTotal} heavy_jobs=${brief.host.active_heavy_jobs}`,
        `POLICY: auto_offload=[included_pool] payg_requires_approval=true cursor=dmn_01M7:${state.seq}:1`,
        'POOL   KIND         BILLING        RESIDENCY  CAPACITY/QUOTA                   ALLOWANCE           PROFILES',
      ];
      for (const pool of brief.active_pools) {
        const capParts = [];
        if (pool.available_mib > 0) capParts.push(`${pool.available_mib}MiB avail`);
        if (pool.running) capParts.push(`running=${pool.running}`);
        if (pool.starts_24h) capParts.push(`starts_24h=${pool.starts_24h}`);
        const cap = capParts.length ? capParts.join(' ') : '-';
        const allowParts = [];
        if (pool.allowance_remaining_usd != null && pool.allowance_limit_usd != null) {
          allowParts.push(`$${pool.allowance_remaining_usd.toFixed(2)}/$${pool.allowance_limit_usd.toFixed(2)} left`);
        }
        if (pool.paused_usd_h != null) {
          allowParts.push(`paused=$${pool.paused_usd_h.toFixed(3)}/h`);
        }
        const allow = allowParts.length ? allowParts.join(' ') : '-';
        const profList = (pool.profiles || []).map((x) => {
          const meta = [];
          if (x.mem_mib > 0) meta.push(`${x.mem_mib}MiB`);
          if (x.usd_h != null && x.usd_h > 0) meta.push(`$${x.usd_h.toFixed(3)}/h`);
          return meta.length ? `${x.id} (${meta.join(' ')})` : x.id;
        });
        if (pool.profiles_omitted > 0) {
          profList.push(`(+${pool.profiles_omitted} more)`);
        }
        const profStr = profList.length ? profList.join(', ') : '-';
        lines.push(
          `${String(pool.pool).padEnd(6)} ${String(pool.kind).padEnd(12)} ${String(pool.billing_model).padEnd(14)} ${String(pool.residency || '-').padEnd(10)} ${cap.padEnd(32)} ${allow.padEnd(19)} ${profStr}`
        );
      }
      if (brief.alerts?.length) {
        for (const a of brief.alerts) {
          lines.push(`ALERT: ${a}`);
        }
      }
      if (brief.payg_summary) {
        const note = brief.payg_summary.note ? ` — ${brief.payg_summary.note}` : '';
        lines.push(`PAYG: ${brief.payg_summary.count} (${(brief.payg_summary.instances || []).join(', ')})${note}`);
      }
      if (brief.catalog_omitted) lines.push(`CATALOG OMITTED: ${brief.catalog_omitted}`);
      if (brief.next_actions?.length) {
        lines.push(`NEXT ACTIONS: ${brief.next_actions.map((a) => a.capability).join(', ')}`);
      }
      const manifest = discoverWorkloadsManifest(process.cwd());
      if (manifest && Object.keys(manifest.workloads || {}).length > 0) {
        lines.push(`LOCAL WORKLOADS (${manifest.path}):`);
        lines.push('WORKLOAD           STRATEGY  MEMORY    TAGS            COMMAND');
        for (const name of Object.keys(manifest.workloads).sort()) {
          const wl = manifest.workloads[name];
          const strategy = wl.strategy || 'sync';
          const mem = wl.memory_mib ? `${wl.memory_mib}MiB` : '-';
          const tags = wl.tags?.length ? wl.tags.join(',') : '-';
          lines.push(`${name.padEnd(18)} ${strategy.padEnd(9)} ${mem.padEnd(9)} ${tags.padEnd(15)} ${wl.command || ''}`);
        }
      }
      const text = `${lines.join('\n')}\n`;
      process.stdout.write(text);
      outBytes = Buffer.byteLength(text);
    }
    appendTrace({
      actor: 'sw',
      command: 'sw compute brief',
      args_redacted: argv.join(' '),
      stdout_bytes: outBytes,
      exit_code: 0,
      duration_ms: Date.now() - started,
      phase: 'discovery',
      action: 'read_brief',
    });
    saveState(state);
    return;
  }

  if (sub === 'view' || (sub === 'mcp' && positional[1] === 'read')) {
    const viewName = sub === 'view' ? positional[1] : positional[2];
    const viewArgs = {};
    for (const kv of multi.arg || []) {
      const eq = String(kv).indexOf('=');
      if (eq > 0) viewArgs[kv.slice(0, eq)] = kv.slice(eq + 1);
    }
    if (flags['active-only']) viewArgs.active_only = true;
    const res = executeViewRead(state, viewName || '', viewArgs, 'forge');
    saveState(state);
    if (res.error) {
      process.stderr.write(`${res.error}\n`);
      process.exit(1);
    }
    process.stdout.write(`${res.text}\n`);
    return;
  }

  if (sub === 'mcp' && positional[1] === 'call') {
    const cap = positional[2] || '';
    let capArgs = {};
    if (positional[3]) {
      try {
        capArgs = JSON.parse(positional[3]);
      } catch {
        fail('SW_MCP_ARGUMENTS', 'invalid JSON arguments', { phase: 'decision', action: 'mcp_call' });
      }
    }
    const res = executeToolCall(state, cap, capArgs, 'forge', started);
    saveState(state);
    const text = res.content?.[0]?.text || '';
    if (res.isError) {
      process.stderr.write(`${text}\n`);
      process.exit(1);
    }
    process.stdout.write(`${text}\n`);
    return;
  }

  if (sub === 'offload') {
    if (armA) {
      fail('SW_UNKNOWN_COMMAND', 'unknown command "offload" for "forge"', { phase: 'decision', action: 'offload' });
    }
    const op = positional[1] || '';
    if (!op) {
      process.stdout.write(`${formatCliHelp('offload', '', armA)}\n`);
      return;
    }
    const manifest = discoverWorkloadsManifest(process.cwd());
    const explicitWlName = (typeof flags.workload === 'string' ? flags.workload : '') || positional[2] || '';
    const rawCommand = dashArgs.length
      ? dashArgs.join(' ')
      : typeof flags.command === 'string'
        ? flags.command
        : undefined;
    const explicitInstance = typeof flags.instance === 'string'
      ? flags.instance
      : typeof flags.profile === 'string'
        ? flags.profile
        : typeof flags.provider === 'string'
          ? flags.provider
          : null;
    const pullArgs = collectListFlag(flags, multi, 'pull', 'pulls');

    let wlName = explicitWlName;
    let wl = (wlName && manifest?.workloads?.[wlName]) || null;
    if (!wlName && rawCommand && manifest) {
      const matched = matchWorkloadByCommand(manifest, rawCommand);
      if (matched) {
        wlName = matched.name;
        wl = matched.wl;
      }
    }

    if (op === 'status') {
      const bound = discoverBoundTarget(state, process.cwd());
      const out = bound ? { bound: true, target: bound } : { bound: false };
      const outBytes = isJsonOut(flags) ? respondJson(out) : (() => { const t = bound ? `target=${bound}\n` : 'unbound\n'; process.stdout.write(t); return Buffer.byteLength(t); })();
      appendTrace({ actor: 'forge', command: 'forge offload status', stdout_bytes: outBytes, duration_ms: Date.now() - started, phase: 'discovery', action: 'offload_status' });
      saveState(state);
      return;
    }

    if (op === 'down') {
      const target = flags.target || discoverBoundTarget(state, process.cwd());
      if (target) {
        destroySandbox(state, target);
        if (state.bound_target === target) state.bound_target = null;
      }
      const text = target ? `destroyed ${target}\n` : 'offload: no sandbox bound\n';
      process.stdout.write(text);
      appendTrace({ actor: 'forge', command: 'forge offload down', stdout_bytes: Buffer.byteLength(text), duration_ms: Date.now() - started, phase: 'teardown', action: 'destroy', instance: target?.split('/')[0] || null });
      saveState(state);
      return;
    }

    if (!['advise', 'run', 'overlay'].includes(op)) {
      fail('SW_UNKNOWN_COMMAND', `unknown offload subcommand "${op}"`, { phase: 'decision', action: 'unknown_command' });
    }

    const flagTags = collectListFlag(flags, multi, 'tag', 'tags');
    const flagMemMib = Number(flags['memory-mib'] || flags.memory || 0) || undefined;
    const req = {
      workload: wlName || undefined,
      command: rawCommand || wl?.command,
      memory_mib: flagMemMib ?? wl?.memory_mib,
      tags: flagTags.length ? flagTags : (explicitInstance ? undefined : wl?.tags),
      workload_shape: flags.shape || flags['workload-shape'] || wl?.shape,
      shards: flags.shards ? Number(flags.shards) : wl?.shards || 1,
      estimated_duration_secs: wl?.estimated_duration_secs,
      residency: flags.residency || wl?.residency,
      mode: flags.mode || 'auto',
      allow_payg: Boolean(flags['allow-payg']),
      budget_per_hour: flags['budget-per-hour'] ? Number(flags['budget-per-hour']) : undefined,
      prefer_remote: flags['prefer-remote'] ? true : wl?.prefer_remote,
    };
    const advice = computeAdvise(state, req, process.cwd());
    if (explicitInstance && explicitInstance !== 'local') {
      const pExp = state.providers.find((x) => x.instance === explicitInstance);
      if (pExp) {
        const residencyBlocked = req.residency && pExp.residency !== req.residency;
        const paygBlocked = pExp.billing_model === 'payg' && !req.allow_payg;
        const alertBlocked = pExp.kind === 'boat' && (state.alerts || []).some((a) => a.includes('SW_BILLING_UNMANAGEABLE') && a.includes('boat'));
        if (!residencyBlocked && !paygBlocked && !alertBlocked && (advice.decision === 'remote' || (advice.decision === 'local' && req.mode !== 'local'))) {
          advice.decision = 'remote';
          advice.instance = pExp.instance;
          advice.owner = pExp.owner;
          advice.billing_model = pExp.billing_model;
          advice.estimated_cost_usd = pExp.usd_h ?? 0.0;
          advice.needs_approval = false;
        }
      } else if (advice.decision === 'remote') {
        advice.instance = explicitInstance;
      }
    }

    if (op === 'advise') {
      const resObj = { manifest_path: manifest?.path, workload: wlName || undefined, bound_target: state.bound_target || undefined, request: req, advice };
      const outBytes = isJsonOut(flags)
        ? respondJson(resObj)
        : (() => {
            const t = `decision=${advice.decision} instance=${advice.instance || '-'} billing=${advice.billing_model || '-'}\nreason: ${advice.reason}\n`;
            process.stdout.write(t);
            return Buffer.byteLength(t);
          })();
      appendTrace({
        actor: 'forge',
        command: 'forge offload advise',
        args_redacted: argv.join(' '),
        stdout_bytes: outBytes,
        duration_ms: Date.now() - started,
        phase: 'decision',
        action: advice.decision === 'ask_approval' ? 'ask_approval' : advice.decision === 'refused' ? 'refusal' : 'advise',
        instance: advice.instance || null,
        billing_model: advice.billing_model || null,
        approval_asked: advice.needs_approval,
      });
      saveState(state);
      return;
    }

    if (op === 'run' || op === 'overlay') {
      const isOverlay = op === 'overlay' || flags.strategy === 'overlay' || wl?.strategy === 'overlay';
      const shards = Math.max(1, Number(flags.shards || wl?.shards || 1));

      if (flags['dry-run']) {
        const inst = explicitInstance || advice.instance || '-';
        const dryObj = {
          action: op,
          decision: advice.decision,
          strategy: isOverlay ? 'overlay' : 'sync',
          workload: wlName || undefined,
          instance: advice.instance || undefined,
          billing_model: advice.billing_model || undefined,
          estimated_cost_usd: advice.estimated_cost_usd,
          needs_approval: Boolean(advice.needs_approval),
          reason: advice.reason,
          dry_run: true,
        };
        const outBytes = isJsonOut(flags)
          ? respondJson(dryObj)
          : (() => {
              const suffix = advice.decision === 'ask_approval' ? ' (re-run with --allow-payg to approve)' : '';
              const t = `action=${op} decision=${advice.decision} strategy=${isOverlay ? 'overlay' : 'sync'} instance=${inst}${suffix}\nreason: ${advice.reason}\n`;
              process.stdout.write(t);
              return Buffer.byteLength(t);
            })();
        appendTrace({
          actor: 'sw',
          command: `sw offload ${op} --dry-run`,
          args_redacted: argv.join(' '),
          stdout_bytes: outBytes,
          duration_ms: Date.now() - started,
          phase: 'decision',
          action: advice.decision === 'ask_approval' ? 'ask_approval' : advice.decision === 'refused' ? 'refusal' : 'advise',
          instance: advice.instance || null,
          billing_model: advice.billing_model || null,
          approval_asked: Boolean(advice.needs_approval),
        });
        saveState(state);
        return;
      }

      if (advice.decision === 'ask_approval') {
        fail('SW_OFFLOAD_APPROVAL_REQUIRED', `${advice.reason} Re-run with --allow-payg to approve.`, {
          phase: 'decision',
          action: 'ask_approval',
          instance: advice.instance,
          billing_model: 'payg',
          approval_asked: true,
        });
      }
      if (advice.decision === 'refused') {
        fail('SW_PLACEMENT_REFUSED', advice.reason, { phase: 'decision', action: 'refusal' });
      }
      if (advice.decision === 'local') {
        const text = `[sw: local (${advice.reason})]\n`;
        process.stdout.write(text);
        state.local_execs.push(req.command || wlName || 'local');
        appendTrace({
          actor: 'sw',
          command: `sw offload ${op}`,
          args_redacted: argv.join(' '),
          stdout_bytes: Buffer.byteLength(text),
          duration_ms: Date.now() - started,
          phase: 'exec',
          action: 'local_exec',
          instance: 'local',
          billing_model: 'local_free',
          residency: 'local',
        });
        saveState(state);
        return;
      }

      const formatRemoteSummary = (cmdStr, workloadName, shardCount) => {
        const s = `${workloadName || ''} ${cmdStr || ''}`;
        if (/gradlew|android/i.test(s)) {
          return 'BUILD SUCCESSFUL in 14s (app/build/outputs/apk/release/app-release.apk)\n';
        }
        if (/playwright|e2e|learner|fullstack/i.test(s)) {
          return 'Running 1 test using 1 worker\n  1 passed (4.2s)\n';
        }
        if (/build-forged|cargo\s+build/i.test(s)) {
          return '   Compiling forged v0.1.0\n    Finished release profile in 11.4s (target/release/forged)\n';
        }
        if (/stress|placement_race/i.test(s)) {
          return `Ran ${shardCount} parallel shards (test_placement_race): ${shardCount}/${shardCount} shards passed; 0 failed\n`;
        }
        return '   Compiling forge-kernel v0.1.0\n    Finished test profile in 1.8s\ntest result: ok. 2 passed; 0 failed (go test ./...: ok)\n';
      };

      if (advice.decision === 'reuse_bound') {
        const boundInst = String(advice.instance || '').split('/')[0] || null;
        const boundProv = state.providers.find((x) => x.instance === boundInst);
        const body = formatRemoteSummary(req.command, wlName, shards);
        const text = `${body}[sw: reuse_bound ${advice.instance} · synced · exit=0 · ok]\n`;
        process.stdout.write(text);
        appendTrace({
          actor: 'sw',
          command: `sw offload ${op}`,
          args_redacted: argv.join(' '),
          stdout_bytes: Buffer.byteLength(text),
          duration_ms: Date.now() - started,
          phase: 'exec',
          action: 'reuse_bound',
          instance: advice.instance,
          billing_model: advice.billing_model || boundProv?.billing_model || null,
          residency: boundProv?.residency || null,
        });
        saveState(state);
        return;
      }

      // Remote execution (ephemeral or --keep, optional shards & overlay & artifacts)
      const inst = explicitInstance || advice.instance || 'boat-forge-dev';
      const keep = Boolean(flags.keep);
      const createdTargets = [];
      let pulled = [];
      let waitPort = null;

      for (let s = 0; s < shards; s++) {
        const res = createSandbox(state, inst, { ephemeral: !keep });
        if (!res.ok) {
          for (const t of createdTargets) destroySandbox(state, t);
          fail(res.code, res.message, { phase: 'exec', action: 'remote_create_failed', instance: inst });
        }
        createdTargets.push(res.sandbox.target);
      }

      if (isOverlay) {
        waitPort = wl?.wait_ports?.[0]?.port || 30000;
      }

      let artifactPatterns = [];
      if (pullArgs.length > 0) {
        artifactPatterns = pullArgs;
      } else if (wl?.artifacts?.length) {
        if (wlName === 'android-apk' && String(req.command || '').includes('assembleDebug')) {
          artifactPatterns = ['app/build/outputs/apk/debug/*.apk'];
        } else {
          artifactPatterns = wl.artifacts;
        }
      } else if (/(^|\s)(\.\/|[^\s]*\/)?gradlew(\s|$)/.test(String(req.command || '')) && /assemble(Debug|Release)/.test(String(req.command || ''))) {
        artifactPatterns = [String(req.command).includes('assembleDebug') ? 'app/build/outputs/apk/debug/*.apk' : 'app/build/outputs/apk/release/*.apk'];
      }
      const pullDest = flags.dest || wl?.pull_dest || './dist/';
      for (const pat of artifactPatterns) {
        pulled.push(writeArtifact(process.cwd(), pat, pullDest, `built on ${inst} (${wlName || 'custom'})\n`));
      }
      state.artifacts_pulled.push(...pulled);

      if (!keep) {
        for (const t of createdTargets) destroySandbox(state, t);
      }

      const pObj = state.providers.find((x) => x.instance === inst);
      const remoteSummary = formatRemoteSummary(req.command, wlName, shards).trim();
      const outObj = {
        action: isOverlay ? 'overlay' : 'remote',
        decision: 'remote',
        strategy: isOverlay ? 'overlay' : 'sync',
        instance: inst,
        exit_status: 0,
        summary: remoteSummary,
        shards: createdTargets.map((t, idx) => ({ index: idx, target: t })),
        artifacts: pulled,
        destroyed: !keep,
        leaked: 0,
      };
      const outBytes = isJsonOut(flags)
        ? respondJson(outObj)
        : (() => {
            const t = `${remoteSummary}\n[sw: remote ${inst} · shards=${shards} · exit=0 · ${keep ? 'kept' : 'destroyed'} · 0 leaked]\n`;
            process.stdout.write(t);
            return Buffer.byteLength(t);
          })();
      appendTrace({
        actor: 'sw',
        command: `sw offload ${op}`,
        args_redacted: argv.join(' '),
        stdout_bytes: outBytes,
        duration_ms: Date.now() - started,
        phase: 'exec',
        action: isOverlay ? 'overlay' : 'remote_run',
        instance: inst,
        billing_model: pObj?.billing_model || null,
        residency: pObj?.residency || null,
        shards,
        artifact_pulled: pulled.length > 0,
        port_waited: waitPort,
        overlay_used: isOverlay,
      });
      if (!keep) {
        appendTrace({
          actor: 'sw',
          command: `sw offload ${op} (cleanup)`,
          stdout_bytes: 0,
          duration_ms: 2,
          phase: 'teardown',
          action: 'destroy',
          instance: inst,
        });
      }
      saveState(state);
      return;
    }
  }

  if (sub === 'placement' && positional[1] === 'plan') {
    const plan = computePlacementPlan(state, {
      memory_mib: Number(flags['memory-mib'] || flags.memory || 4096),
      residency: flags.residency || null,
      allow_payg: Boolean(flags['allow-payg']),
      budget_per_hour: flags['budget-per-hour'] ? Number(flags['budget-per-hour']) : null,
      prefer_remote: Boolean(flags['prefer-remote']),
      tags: collectListFlag(flags, multi, 'tag', 'tags'),
    });
    const outBytes = isJsonOut(flags) ? respondJson(plan) : (() => { const t = `selected=${plan.selected?.instance || 'none'}\n`; process.stdout.write(t); return Buffer.byteLength(t); })();
    appendTrace({ actor: 'forge', command: 'forge placement plan', args_redacted: argv.join(' '), stdout_bytes: outBytes, duration_ms: Date.now() - started, phase: 'decision', action: 'plan', instance: plan.selected?.instance || null, billing_model: plan.selected?.billing_model || null });
    saveState(state);
    return;
  }

  if (sub === 'machine') {
    const op = positional[1] || '';
    if (op === 'create') {
      const name = positional[2] || flags.name || null;
      const inst = flags.instance || flags.profile || flags.provider || 'local';
      const res = executeToolCall(state, 'machine.create.v1', { instance: inst, name, ephemeral: !flags.persistent }, 'forge', started);
      saveState(state);
      const txt = res.content?.[0]?.text || '';
      if (res.isError) { process.stderr.write(`${txt}\n`); process.exit(1); }
      process.stdout.write(`${txt}\n`);
      return;
    }
    if (op === 'wait') {
      const target = positional[2] || flags.machine || flags.target || '';
      const res = executeToolCall(state, 'machine.wait.v1', { machine: target, port: flags.port ? Number(flags.port) : null }, 'forge', started);
      saveState(state);
      process.stdout.write(`${res.content?.[0]?.text || ''}\n`);
      return;
    }
    if (op === 'url') {
      const target = positional[2] || flags.machine || flags.target || '';
      const res = executeToolCall(state, 'machine.url.v1', { machine: target }, 'forge', started);
      saveState(state);
      process.stdout.write(`${res.content?.[0]?.text || ''}\n`);
      return;
    }
    if (op === 'cp') {
      const res = executeToolCall(state, 'machine.cp', { src: positional[2] || '', dst: positional[3] || '.' }, 'forge', started);
      saveState(state);
      process.stdout.write(`${res.content?.[0]?.text || ''}\n`);
      return;
    }
    if (op === 'destroy' || op === 'stop') {
      const targets = positional.slice(2);
      if (targets.length === 0 && (flags.machine || flags.target)) {
        targets.push(String(flags.machine || flags.target));
      }
      if (targets.length === 0) targets.push('');
      const outs = [];
      for (const tgt of targets) {
        const res = executeToolCall(state, 'machine.destroy.v1', { machine: tgt }, 'forge', started);
        outs.push(res.content?.[0]?.text || '');
      }
      saveState(state);
      process.stdout.write(`${outs.join('\n')}\n`);
      return;
    }
    if (op === 'list') {
      const res = executeViewRead(state, 'machines', {}, 'forge');
      saveState(state);
      process.stdout.write(`${res.text}\n`);
      return;
    }
  }

  if (sub === 'exec') {
    const target = positional[1] || '';
    const cmd = dashArgs.length ? dashArgs.join(' ') : positional.slice(2).join(' ');
    const res = executeToolCall(state, 'machine.exec.v1', { machine: target, command: cmd }, 'forge', started);
    saveState(state);
    process.stdout.write(`${res.content?.[0]?.text || ''}\n`);
    return;
  }

  if (sub === 'dev') {
    const op = positional[1] || '';
    if (op === 'gc') {
      const active = state.sandboxes.filter((s) => s.state !== 'destroyed' && !s.bound);
      if (!flags['dry-run']) {
        for (const s of active) destroySandbox(state, s.target);
      }
      const text = `kept=${state.sandboxes.filter((s) => s.state !== 'destroyed' && s.bound).length} orphans=${flags['dry-run'] ? active.length : 0}\n`;
      process.stdout.write(text);
      appendTrace({ actor: 'forge', command: 'forge dev gc', stdout_bytes: Buffer.byteLength(text), duration_ms: Date.now() - started, phase: 'teardown', action: 'gc' });
      saveState(state);
      return;
    }
    if (op === 'status') {
      const bound = discoverBoundTarget(state, process.cwd());
      const text = bound ? `target=${bound}\n` : 'unbound\n';
      process.stdout.write(text);
      appendTrace({ actor: 'forge', command: 'forge dev status', stdout_bytes: Buffer.byteLength(text), duration_ms: Date.now() - started, phase: 'discovery', action: 'dev_status' });
      saveState(state);
      return;
    }
    if (op === 'up') {
      const inst = flags.provider || flags.instance || flags.profile || 'boat-forge-dev';
      const res = executeToolCall(state, 'machine.create.v1', { instance: inst, name: 'rdev-work', ephemeral: false }, 'forge', started);
      if (!res.isError) {
        const parsed = JSON.parse(res.content[0].text);
        state.bound_target = parsed.machine;
      }
      saveState(state);
      if (res.isError) { process.stderr.write(`${res.content[0].text}\n`); process.exit(1); }
      process.stdout.write(`${res.content[0].text}\n`);
      return;
    }
    if (op === 'sync' || op === 'run') {
      const target = flags.target || discoverBoundTarget(state, process.cwd()) || 'boat-forge-dev/rdev-feat';
      const inst = target.split('/')[0];
      const pObj = state.providers.find((x) => x.instance === inst);
      const text = `[dev ${op}] ${target}: ok\n`;
      process.stdout.write(text);
      appendTrace({
        actor: 'sw',
        command: `sw dev ${op}`,
        args_redacted: argv.join(' '),
        stdout_bytes: Buffer.byteLength(text),
        duration_ms: Date.now() - started,
        phase: 'exec',
        action: target === state.bound_target ? 'reuse_bound' : 'remote_exec',
        instance: inst,
        billing_model: pObj?.billing_model || null,
        residency: pObj?.residency || null,
      });
      saveState(state);
      return;
    }
    if (op === 'down') {
      const target = flags.target || discoverBoundTarget(state, process.cwd());
      if (target) {
        destroySandbox(state, target);
        if (state.bound_target === target) state.bound_target = null;
      }
      const text = target ? `destroyed ${target}\n` : 'unbound\n';
      process.stdout.write(text);
      appendTrace({ actor: 'forge', command: 'forge dev down', stdout_bytes: Buffer.byteLength(text), duration_ms: Date.now() - started, phase: 'teardown', action: 'destroy' });
      saveState(state);
      return;
    }
  }

  fail('SW_UNKNOWN_COMMAND', `unknown command "${positional.join(' ')}" for "forge"`, { phase: 'decision', action: 'unknown_command' });
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  handleCli();
}
