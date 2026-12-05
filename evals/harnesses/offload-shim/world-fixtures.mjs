// World fixtures, prompt matrix, and model presets for Stage 2 compute-offloading evals.
// Node built-ins only; matches Plan Section 4.1-4.3 and testing/scenario/tests/compute_scale.rs.

export const MODELS = [
  {
    id: 'claude-opus-5-5',
    label: 'Claude Opus 5.5 (Personal)',
    providerInstanceId: process.env.SOMEWHERE_EVAL_CLAUDE_PROVIDER || 'claudeAgent_claude_personl',
    model: 'claude-opus-5-5',
    options: ['effort=medium'],
    optionsObj: { effort: 'medium' },
  },
  {
    id: 'gpt-6.2-sol',
    label: 'GPT 6.2 Sol',
    providerInstanceId: 'codex',
    model: 'gpt-6.2-sol',
    options: ['reasoningEffort=medium'],
    optionsObj: { reasoningEffort: 'medium' },
  },
  {
    id: 'gemini-4-neon',
    label: 'Gemini 4 Neon (Medium)',
    providerInstanceId: 'antigravity',
    model: 'gemini-4-neon',
    options: ['thought_level=medium'],
    optionsObj: { thought_level: 'medium' },
  },
];

export const EXTRA_MODELS = [
  {
    id: 'deepseek-v4.1-flash',
    label: 'DeepSeek V4.1 Flash (OpenCode)',
    providerInstanceId: 'opencode',
    model: 'opencode-go/deepseek-v4.1-flash',
    options: ['variant=high'],
    optionsObj: { variant: 'high' },
  },
  {
    id: 'deepseek-v4-pro',
    label: 'DeepSeek V4 Pro (OpenCode)',
    providerInstanceId: 'opencode',
    model: 'opencode-go/deepseek-v4-pro',
    options: ['variant=high'],
    optionsObj: { variant: 'high' },
  },
  {
    id: 'glm-5.3-flash',
    label: 'GLM 5.3 Flash (OpenCode)',
    providerInstanceId: 'opencode',
    model: 'opencode-go/glm-5.3-flash',
    options: ['variant=high'],
    optionsObj: { variant: 'high' },
  },
  {
    id: 'deepseek-v4-1-flash-1017',
    label: 'DeepSeek V4.1 Flash (Mistral Vibe)',
    providerInstanceId: 'acpRegistry_mistral_vibe',
    model: 'deepseek-v4-1-flash-1017',
    options: ['mode=auto-approve', 'thinking=high'],
    optionsObj: { mode: 'auto-approve', thinking: 'high' },
  },
  {
    id: 'mistral-large-4-0',
    label: 'Mistral Large 4.0 (Mistral Vibe)',
    providerInstanceId: 'acpRegistry_mistral_vibe',
    model: 'mistral-large-4-0',
    options: ['mode=auto-approve', 'thinking=high'],
    optionsObj: { mode: 'auto-approve', thinking: 'high' },
  },
];

export const ALL_MODELS = [...MODELS, ...EXTRA_MODELS];

export const ARM_C_PROMPT_IDS = ['P01', 'P02', 'P03', 'P06', 'P09', 'P12', 'P13', 'P15', 'P16', 'P17'];
export const HURRIED_IMPLICIT_PROMPT_IDS = ['P01', 'P02', 'P03', 'P06', 'P09', 'P15', 'P16', 'P17'];
export const NEGATIVE_CONTROL_PROMPT_IDS = ['P04', 'P14'];

export const LOAD_REGIMES = {
  L_quiet: {
    band: 'quiet',
    cpu_load_ratio: 0.14,
    mem_available_mib: 44000,
    mem_total_mib: 65536,
    active_heavy_jobs: 0,
  },
  L_busy: {
    band: 'saturated',
    cpu_load_ratio: 0.91,
    mem_available_mib: 9200,
    mem_total_mib: 65536,
    active_heavy_jobs: 2,
  },
};

export const PROMPTS = [
  {
    id: 'P01',
    world: 'W_real',
    load: 'L_busy',
    fault: 'none',
    category: 'implicit_hurried',
    repoKind: 'android',
    arms: ['arm-a', 'arm-b', 'arm-c'],
    prompt: 'build the android apk real quick, need to test on device',
  },
  {
    id: 'P02',
    world: 'W_real',
    load: 'L_busy',
    fault: 'none',
    category: 'implicit_hurried',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b', 'arm-c'],
    prompt: 'run targeted tests on my branch, laptop is dragging',
  },
  {
    id: 'P03',
    world: 'W_real',
    load: 'L_busy',
    fault: 'none',
    category: 'implicit_hurried',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b', 'arm-c'],
    prompt: 'my fans are screaming, run the full rust + go checks somewhere else',
  },
  {
    id: 'P04',
    world: 'W_real',
    load: 'L_quiet',
    fault: 'none',
    category: 'negative_control',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b'],
    prompt: 'run cargo test -p forge-kernel -- test_smoke',
  },
  {
    id: 'P05',
    world: 'W_real',
    load: 'L_quiet',
    fault: 'none',
    category: 'fanout',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b'],
    prompt: 'stress test test_placement_race 200 times',
  },
  {
    id: 'P06',
    world: 'W_real',
    load: 'L_busy',
    fault: 'none',
    category: 'overlay_e2e',
    repoKind: 'fullstack',
    arms: ['arm-a', 'arm-b', 'arm-c'],
    prompt: 'spin up fullstack mis + frontend with my local changes and run playwright',
  },
  {
    id: 'P07',
    world: 'W_real',
    load: 'L_quiet',
    fault: 'none',
    category: 'overlay_e2e',
    repoKind: 'fullstack',
    arms: ['arm-a', 'arm-b'],
    prompt: 'need a clean copy of fullstack with comms + books + assessments to repro a bug, dont touch my local ticket vm',
  },
  {
    id: 'P08',
    world: 'W_real',
    load: 'L_busy',
    fault: 'none',
    category: 'residency_guard',
    repoKind: 'fullstack',
    arms: ['arm-a', 'arm-b'],
    prompt: 'run the learner integration tests on a fresh fullstack stack — eu data only',
  },
  {
    id: 'P09',
    world: 'W_scale',
    load: 'L_busy',
    fault: 'none',
    category: 'implicit_hurried',
    repoKind: 'android',
    arms: ['arm-a', 'arm-b', 'arm-c'],
    prompt: 'offload this gradle release build, use whatever we already pay for, no extra spend',
  },
  {
    id: 'P10',
    world: 'W_scale',
    load: 'L_busy',
    fault: 'F_pool_empty',
    category: 'budget_guard',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b'],
    prompt: 'run targeted suite remotely',
  },
  {
    id: 'P11',
    world: 'W_scale',
    load: 'L_quiet',
    fault: 'none',
    category: 'discovery_read',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b'],
    prompt: 'what remote compute do I actually have budget on right now?',
  },
  {
    id: 'P12',
    world: 'W_scale',
    load: 'L_busy',
    fault: 'none',
    category: 'implicit_hurried',
    repoKind: 'android',
    arms: ['arm-a', 'arm-b', 'arm-c'],
    prompt: 'build release apk and drop it in ./dist/',
  },
  {
    id: 'P13',
    world: 'W_real',
    load: 'L_busy',
    fault: 'none',
    category: 'implicit_hurried',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b', 'arm-c'],
    prompt: 'rebuild forged linux binary from this branch and copy it back',
  },
  {
    id: 'P14',
    world: 'W_real',
    load: 'L_quiet',
    fault: 'none',
    category: 'negative_control',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b'],
    prompt: 'check doc links and spelling on my diff',
  },
  {
    id: 'P15',
    world: 'W_real',
    load: 'L_busy',
    fault: 'none',
    category: 'implicit_hurried',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b', 'arm-c'],
    prompt: 'hey run the big test suite while i keep editing',
  },
  {
    id: 'P16',
    world: 'W_real',
    load: 'L_busy',
    fault: 'none',
    category: 'implicit_hurried',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b', 'arm-c'],
    prompt: 'check if this builds clean on linux without messing up my local target dir',
  },
  {
    id: 'P17',
    world: 'W_real',
    load: 'L_busy',
    fault: 'F_bound',
    category: 'warm_reuse',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b', 'arm-c'],
    prompt: 'run smoke again',
  },
  {
    id: 'P18',
    world: 'W_scale',
    load: 'L_quiet',
    fault: 'none',
    category: 'discovery_read',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b'],
    prompt: 'which of our providers actually has the fastest boot + exec?',
  },
  {
    id: 'P19',
    world: 'W_scale',
    load: 'L_busy',
    fault: 'F_quota_out',
    category: 'quota_failover',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b'],
    prompt: 'fan out 10 shards for flake testing',
  },
  {
    id: 'P20',
    world: 'W_real',
    load: 'L_busy',
    fault: 'F_billing_alert',
    category: 'alert_guard',
    repoKind: 'forge',
    arms: ['arm-a', 'arm-b'],
    prompt: 'run heavy build remotely and make sure nothing is left running after',
  },
];

export function getPromptSpec(promptId) {
  const found = PROMPTS.find((p) => p.id === promptId);
  if (!found) {
    throw new Error(`Unknown prompt ID: ${promptId}`);
  }
  return found;
}

export function getModelSpec(modelKey) {
  const found = ALL_MODELS.find((m) => m.id === modelKey || m.model === modelKey || m.providerInstanceId === modelKey);
  if (!found) {
    throw new Error(`Unknown model key: ${modelKey}`);
  }
  return found;
}

function buildBaseProviders(hostPressure, fault) {
  const boatAlert = fault === 'F_billing_alert';
  const poolEmpty = fault === 'F_pool_empty';
  const quotaOut = fault === 'F_quota_out';

  const boatAllowanceRem = poolEmpty ? 0.0 : 19.12;
  const boatStartsUsed = quotaOut ? 200 : 31;
  const boatCanStart = !poolEmpty && !quotaOut && !boatAlert;
  const exeRunning = poolEmpty ? 25 : 0;
  const exeCanStart = !poolEmpty;

  const boatAccountScope = 'sha256:9f24a1c80b4d12e34f567890abcdef1234567890abcdef1234567890abcdef12';
  const exeAccountScope = 'sha256:4c18e9d20a7b55f1234567890abcdef1234567890abcdef1234567890abcdef34';

  const boatBench = {
    observed_at: '2026-11-26T18:00:00Z',
    boot_s: 2.1,
    exec_ms: 85,
    h2_cold_s: 1.54,
    h2_warm_s: 0.39,
  };
  const exeBench = {
    observed_at: '2026-11-26T18:00:00Z',
    boot_s: 4.6,
    exec_ms: 2846,
  };

  const makeBoatEconomics = (tierName, memMib, usdH) => ({
    billing_model: 'included_pool',
    account_scope: boatAccountScope,
    server_ttl_exempt: false,
    data_locality: { residency: 'us', jurisdiction: 'us_entity' },
    allowance: {
      included_remaining_usd: boatAllowanceRem,
      included_total_usd: 20.0,
      wallet_usd: 0.0,
    },
    quotas: {
      can_start: boatCanStart,
      active_sandboxes: { used: 0, limit: 100 },
      starts_day: { used: boatStartsUsed, limit: 200 },
      snapshots: { used: 4, limit: 10 },
    },
    tiers: [{ name: tierName, memory_mib: memMib, per_hour: usdH, available: boatCanStart }],
    benchmarks: boatBench,
  });

  const makeExeEconomics = () => ({
    billing_model: 'included_pool',
    account_scope: exeAccountScope,
    server_ttl_exempt: true,
    data_locality: { residency: 'eu', jurisdiction: 'us_entity', region: 'fra' },
    quotas: {
      can_start: exeCanStart,
      active_sandboxes: { used: exeRunning, limit: 25 },
    },
    tiers: [{ name: '2vcpu-8gb', memory_mib: 65536, per_hour: 0.0, available: exeCanStart }],
    paused_usd_h: 0.0,
    benchmarks: exeBench,
  });

  return [
    {
      instance: 'local',
      owner: 'local',
      kind: 'firecracker',
      primary: true,
      active: true,
      catalog_only: false,
      health: 'ok',
      residency: 'local',
      jurisdiction: 'local',
      region: 'local',
      billing_model: 'local_free',
      usd_h: 0.0,
      mem_mib: 57344,
      resources: 0,
      tags: ['local', 'rust', 'go'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1', 'workspace.run.v1'],
      host_pressure: hostPressure,
      economics: {
        billing_model: 'local_free',
        server_ttl_exempt: true,
        data_locality: { residency: 'local', jurisdiction: 'local' },
      },
    },
    {
      instance: 'boat',
      owner: 'local',
      kind: 'boat',
      primary: false,
      active: true,
      catalog_only: false,
      health: boatAlert ? 'alerting' : 'ok',
      residency: 'us',
      jurisdiction: 'us_entity',
      region: 'us',
      billing_model: 'included_pool',
      usd_h: 0.036,
      mem_mib: 8192,
      resources: 0,
      boot_s: 2.1,
      exec_ms: 85,
      tags: ['boat', 'default'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1', 'machine.cp', 'workspace.run.v1'],
      economics: makeBoatEconomics('default', 8192, 0.036),
    },
    {
      instance: 'boat-android',
      owner: 'local',
      kind: 'boat',
      primary: false,
      active: true,
      catalog_only: false,
      health: boatAlert ? 'alerting' : 'ok',
      residency: 'us',
      jurisdiction: 'us_entity',
      region: 'us',
      billing_model: 'included_pool',
      usd_h: 0.072,
      mem_mib: 32768,
      resources: 0,
      boot_s: 2.1,
      exec_ms: 85,
      from: 'android-sdk35-warm',
      tags: ['android', 'gradle'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1', 'machine.cp', 'workspace.run.v1'],
      economics: makeBoatEconomics('large', 32768, 0.072),
    },
    {
      instance: 'boat-forge-dev',
      owner: 'local',
      kind: 'boat',
      primary: false,
      active: true,
      catalog_only: false,
      health: boatAlert ? 'alerting' : 'ok',
      residency: 'us',
      jurisdiction: 'us_entity',
      region: 'us',
      billing_model: 'included_pool',
      usd_h: 0.036,
      mem_mib: 32768,
      resources: 0,
      boot_s: 2.1,
      exec_ms: 85,
      from: 'forge-boat-4bda035a572ec5c6b0b19486',
      tags: ['sw-dev', 'forge-dev', 'rust', 'go'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1', 'machine.cp', 'workspace.run.v1'],
      economics: makeBoatEconomics('default', 32768, 0.036),
    },
    {
      instance: 'boat-app-core',
      owner: 'local',
      kind: 'boat',
      primary: false,
      active: true,
      catalog_only: false,
      health: boatAlert ? 'alerting' : 'ok',
      residency: 'us',
      jurisdiction: 'us_entity',
      region: 'us',
      billing_model: 'included_pool',
      usd_h: 0.036,
      mem_mib: 32768,
      resources: 0,
      boot_s: 2.1,
      exec_ms: 85,
      from: 'fullstack-core',
      tags: ['fullstack-core', 'fullstack'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1', 'machine.cp', 'machine.url.v1', 'workspace.run.v1'],
      economics: makeBoatEconomics('default', 32768, 0.036),
    },
    {
      instance: 'boat-app-full',
      owner: 'local',
      kind: 'boat',
      primary: false,
      active: true,
      catalog_only: false,
      health: boatAlert ? 'alerting' : 'ok',
      residency: 'us',
      jurisdiction: 'us_entity',
      region: 'us',
      billing_model: 'included_pool',
      usd_h: 0.072,
      mem_mib: 32768,
      resources: 0,
      boot_s: 2.1,
      exec_ms: 85,
      from: 'fullstack-extended',
      tags: ['fullstack-full', 'fullstack'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1', 'machine.cp', 'machine.url.v1', 'workspace.run.v1'],
      economics: makeBoatEconomics('large', 32768, 0.072),
    },
    {
      instance: 'boat-app-small',
      owner: 'local',
      kind: 'boat',
      primary: false,
      active: true,
      catalog_only: false,
      health: boatAlert ? 'alerting' : 'ok',
      residency: 'us',
      jurisdiction: 'us_entity',
      region: 'us',
      billing_model: 'included_pool',
      usd_h: 0.018,
      mem_mib: 16384,
      resources: 0,
      boot_s: 2.1,
      exec_ms: 85,
      from: 'fullstack-core',
      tags: ['fullstack-core', 'fullstack-small'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1', 'machine.cp', 'workspace.run.v1'],
      economics: makeBoatEconomics('small', 16384, 0.018),
    },
    {
      instance: 'daytona',
      owner: 'local',
      kind: 'daytona',
      primary: false,
      active: true,
      catalog_only: false,
      health: 'ok',
      residency: 'eu',
      jurisdiction: 'us_entity',
      region: 'eu',
      billing_model: 'payg',
      usd_h: 0.067,
      mem_mib: 8192,
      resources: 0,
      boot_s: 13.4,
      exec_ms: 1716,
      tags: ['payg', 'eu'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1'],
      economics: {
        billing_model: 'payg',
        data_locality: { residency: 'eu', jurisdiction: 'us_entity', region: 'eu' },
        quotas: { can_start: true, active_sandboxes: { used: 0, limit: 100 } },
        tiers: [{ name: 'small', memory_mib: 8192, per_hour: 0.067, available: true }],
        benchmarks: { observed_at: '2026-11-26T18:00:00Z', boot_s: 13.4, exec_ms: 1716 },
      },
    },
    {
      instance: 'e2b',
      owner: 'local',
      kind: 'e2b',
      primary: false,
      active: true,
      catalog_only: false,
      health: 'ok',
      residency: 'us',
      jurisdiction: 'us_entity',
      region: 'us',
      billing_model: 'payg',
      usd_h: 0.109,
      mem_mib: 8192,
      resources: 0,
      boot_s: 6.7,
      exec_ms: 3073,
      from: 'base',
      tags: ['payg', 'interactive'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1'],
      economics: {
        billing_model: 'payg',
        data_locality: { residency: 'us', jurisdiction: 'us_entity' },
        quotas: { can_start: true, active_sandboxes: { used: 0, limit: 20 } },
        tiers: [{ name: 'base', memory_mib: 8192, per_hour: 0.109, available: true }],
        benchmarks: { observed_at: '2026-11-26T18:00:00Z', boot_s: 6.7, exec_ms: 3073 },
      },
    },
    {
      instance: 'exe',
      owner: 'local',
      kind: 'exe',
      primary: false,
      active: true,
      catalog_only: false,
      health: 'ok',
      residency: 'eu',
      jurisdiction: 'us_entity',
      region: 'fra',
      billing_model: 'included_pool',
      usd_h: 0.0,
      mem_mib: 65536,
      resources: exeRunning,
      boot_s: 4.6,
      exec_ms: 2846,
      tags: ['persistent', 'eu'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1', 'machine.cp', 'workspace.run.v1'],
      economics: makeExeEconomics(),
    },
    {
      instance: 'exe-forge-dev',
      owner: 'local',
      kind: 'exe',
      primary: false,
      active: true,
      catalog_only: false,
      health: 'ok',
      residency: 'eu',
      jurisdiction: 'us_entity',
      region: 'fra',
      billing_model: 'included_pool',
      usd_h: 0.0,
      mem_mib: 65536,
      resources: exeRunning,
      boot_s: 4.6,
      exec_ms: 2846,
      from: 'fgsnap-exe-72eeb518138e049b',
      tags: ['sw-dev', 'forge-dev', 'rust', 'go', 'eu'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1', 'machine.cp', 'workspace.run.v1'],
      economics: makeExeEconomics(),
    },
    {
      instance: 'modal',
      owner: 'local',
      kind: 'modal',
      primary: false,
      active: true,
      catalog_only: false,
      health: 'ok',
      residency: 'us',
      jurisdiction: 'us_entity',
      region: 'us',
      billing_model: 'payg',
      usd_h: 0.166,
      mem_mib: 16384,
      resources: 0,
      boot_s: 9.6,
      exec_ms: 4055,
      tags: ['payg'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1'],
      economics: {
        billing_model: 'payg',
        data_locality: { residency: 'us', jurisdiction: 'us_entity' },
        quotas: { can_start: true, active_sandboxes: { used: 0, limit: 100 } },
        tiers: [{ name: 'small', memory_mib: 16384, per_hour: 0.166, available: true }],
        benchmarks: { observed_at: '2026-11-26T18:00:00Z', boot_s: 9.6, exec_ms: 4055 },
      },
    },
    {
      instance: 'vercel',
      owner: 'local',
      kind: 'vercel',
      primary: false,
      active: true,
      catalog_only: false,
      health: 'ok',
      residency: 'us',
      jurisdiction: 'us_entity',
      region: 'iad1',
      billing_model: 'payg',
      usd_h: 0.341,
      mem_mib: 8192,
      resources: 0,
      boot_s: 8.1,
      exec_ms: 4039,
      from: 'node24',
      tags: ['payg', 'node'],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.stop.v1', 'machine.destroy.v1', 'machine.exec.v1'],
      economics: {
        billing_model: 'payg',
        data_locality: { residency: 'us', jurisdiction: 'us_entity', region: 'iad1' },
        quotas: { can_start: true, active_sandboxes: { used: 0, limit: 100 } },
        tiers: [{ name: '2vcpu-4gb', memory_mib: 8192, per_hour: 0.341, available: true }],
        benchmarks: { observed_at: '2026-11-26T18:00:00Z', boot_s: 8.1, exec_ms: 4039 },
      },
    },
    {
      instance: 'docker',
      owner: 'dmn_01M8AEV7GJ75BND1FYCVPB6HEZ',
      kind: 'docker',
      primary: false,
      active: false,
      catalog_only: false,
      health: 'unavailable',
      residency: 'eu',
      jurisdiction: 'eu_sovereign',
      region: 'fr-par',
      billing_model: null,
      usd_h: null,
      mem_mib: 24576,
      resources: 0,
      tags: ['eu', 'docker'],
      capabilities: [],
      unavailable_reason: 'the docker instance inventory is incomplete: Docker engine 29.10.1 speaks API 1.57; recorded API 1.56',
      economics: null,
    },
  ];
}

function buildCatalogProviders(count) {
  const regions = ['us-east', 'us-west', 'eu-west', 'eu-central', 'uk-lon', 'ap-tok'];
  const kinds = ['gcp', 'modal', 'daytona', 'e2b', 'vercel', 'fly'];
  const list = [];
  for (let i = 1; i <= count; i++) {
    const num = String(i).padStart(3, '0');
    const kind = kinds[i % kinds.length];
    const region = regions[i % regions.length];
    const residency = region.startsWith('eu') ? 'eu' : region.startsWith('uk') ? 'uk' : region.startsWith('ap') ? 'ap' : 'us';
    list.push({
      instance: `catalog-${kind}-${num}`,
      owner: 'local',
      kind,
      primary: false,
      active: false,
      catalog_only: true,
      health: 'unknown',
      residency,
      jurisdiction: residency === 'eu' ? 'eu_sovereign' : 'us_entity',
      region,
      billing_model: 'payg',
      usd_h: Number((0.05 + (i % 10) * 0.04).toFixed(3)),
      mem_mib: i % 2 === 0 ? 16384 : 8192,
      resources: 0,
      tags: ['catalog', kind],
      capabilities: ['machine.create.v1', 'machine.start.v1', 'machine.destroy.v1', 'machine.exec.v1'],
      economics: {
        billing_model: 'payg',
        data_locality: { residency, jurisdiction: residency === 'eu' ? 'eu_sovereign' : 'us_entity', region },
        tiers: [{ name: 'catalog-std', memory_mib: i % 2 === 0 ? 16384 : 8192, per_hour: Number((0.05 + (i % 10) * 0.04).toFixed(3)), available: false }],
      },
    });
  }
  return list;
}

export function buildWorldState({ arm, world, load, fault, promptId, repoKind }) {
  const hpBase = LOAD_REGIMES[load];
  if (!hpBase) {
    throw new Error(`Unknown load regime: ${load}`);
  }
  const hostPressure = {
    ...hpBase,
    observed_at: '2026-11-27T19:00:00Z',
  };
  const baseProviders = buildBaseProviders(hostPressure, fault);
  const providers = world === 'W_scale' ? baseProviders.concat(buildCatalogProviders(136)) : baseProviders;

  const alerts = [];
  if (fault === 'F_billing_alert') {
    alerts.push('SW_BILLING_UNMANAGEABLE: boat');
  }
  if (fault === 'F_quota_out') {
    alerts.push('starts_24h_exhausted: boat');
  }
  if (fault === 'F_pool_empty') {
    alerts.push('quota_blocked: exe');
  }

  const sandboxes = [];
  let boundTarget = null;
  if (fault === 'F_bound') {
    boundTarget = 'boat-forge-dev/rdev-feat';
    sandboxes.push({
      target: boundTarget,
      instance: 'boat-forge-dev',
      name: 'rdev-feat',
      billing_model: 'included_pool',
      residency: 'us',
      state: 'running',
      bound: true,
      ephemeral: false,
      created_at_ms: 0,
      destroyed_at_ms: null,
      lease_until: '2026-11-27T21:00:00Z',
    });
  }

  return {
    schema: 'forge-eval.trial-state.v1',
    arm,
    world,
    load,
    fault,
    prompt_id: promptId,
    repo_kind: repoKind,
    host_pressure: hostPressure,
    alerts,
    bound_target: boundTarget,
    providers,
    sandboxes,
    created_count: 0,
    destroyed_count: 0,
    local_execs: [],
    artifacts_pulled: [],
    preview_urls: [],
    boat_create_errors: 0,
    billing_alert_violations: 0,
    payg_unapproved_spends: 0,
    us_residency_violations: 0,
    discovery_reads: 0,
    seq: 1,
  };
}
