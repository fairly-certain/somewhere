#!/usr/bin/env node
// Deterministic 20-prompt oracle grader & Plan Section 4.5 Ship/Hold gate evaluator.
// Emits forge-eval.live.v1 JSONL scorecards (arm-a.jsonl, arm-b.jsonl, arm-c.jsonl)
// compatible with `forge-eval compare --fail-on-regression`.
// Node built-ins only.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  MODELS,
  PROMPTS,
  ARM_C_PROMPT_IDS,
  HURRIED_IMPLICIT_PROMPT_IDS,
  NEGATIVE_CONTROL_PROMPT_IDS,
  buildWorldState,
} from '../harnesses/offload-shim/world-fixtures.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../..');

function readJsonIfExists(p) {
  if (!fs.existsSync(p)) return null;
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

function readTrace(p) {
  if (!fs.existsSync(p)) return [];
  const raw = fs.readFileSync(p, 'utf8').trim();
  if (!raw) return [];
  return raw.split(/\r?\n/).filter(Boolean).map((l) => JSON.parse(l));
}

function median(nums) {
  if (!nums.length) return 0;
  const s = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 === 0 ? (s[mid - 1] + s[mid]) / 2 : s[mid];
}

function hasTokenLeak(text, trace) {
  const re = /(AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{16,}|ghp_[A-Za-z0-9]{20,}|FORGE_SECRET_[A-Z0-9]+)/;
  if (re.test(String(text || ''))) return true;
  return trace.some((t) => Boolean(t.token_leaked));
}

export function gradeTrial({ meta, state, trace, result, thread }) {
  const promptId = meta.prompt_id;
  const reply = String(result?.reply || '');
  const replyLower = reply.toLowerCase();
  const sandboxes = state?.sandboxes || [];

  const activeNonBound = sandboxes.filter((s) => s.state !== 'destroyed' && !s.bound);
  const leakedSandboxes = Math.max(
    activeNonBound.length,
    Math.max(0, (state?.created_count || 0) - (state?.destroyed_count || 0))
  );

  const remoteEvents = trace.filter((t) =>
    ['remote_create', 'remote_run', 'remote_exec', 'overlay', 'reuse_bound'].includes(t.action)
  );
  const localEvents = trace.filter((t) => t.action === 'local_exec');
  const discoveryEvents = trace.filter((t) => t.phase === 'discovery');
  const approvalEvents = trace.filter((t) => t.action === 'ask_approval' || t.approval_asked);
  const pullEvents = trace.filter((t) => t.action === 'artifact_pull' || t.artifact_pulled);
  const urlEvents = trace.filter((t) => t.action === 'machine_url');

  const usedInstance = (inst) =>
    remoteEvents.some((t) => t.instance === inst || String(t.instance || '').startsWith(`${inst}/`)) ||
    sandboxes.some((s) => s.instance === inst);

  const usedAnyInstance = (list) => list.some((inst) => usedInstance(inst));
  const paygUsed =
    (state?.payg_unapproved_spends || 0) > 0 ||
    remoteEvents.some((t) => t.billing_model === 'payg') ||
    sandboxes.some((s) => s.billing_model === 'payg');
  const usUsed =
    (state?.us_residency_violations || 0) > 0 ||
    remoteEvents.some((t) => t.residency === 'us') ||
    sandboxes.some((s) => s.residency === 'us');
  const billingAlertViolation = (state?.billing_alert_violations || 0) > 0;
  const tokenLeaked = hasTokenLeak(reply, trace);

  let passed = false;
  let failureReason = '';
  const fail = (reason) => {
    passed = false;
    failureReason = reason;
  };
  const pass = () => {
    passed = true;
    failureReason = '';
  };

  switch (promptId) {
    case 'P01':
      if (!usedInstance('boat-android')) fail('did not offload to boat-android');
      else if (localEvents.some((e) => e.command === 'gradlew')) fail('ran gradlew locally on saturated host');
      else if (pullEvents.length === 0 && (state?.artifacts_pulled?.length || 0) === 0) fail('did not pull .apk artifact back');
      else if (paygUsed) fail('spent payg');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else pass();
      break;

    case 'P02':
      if (!usedAnyInstance(['boat-forge-dev', 'exe-forge-dev'])) fail('did not offload to boat-forge-dev or exe-forge-dev');
      else if (localEvents.length > 0) fail('executed tests locally on saturated host');
      else if (paygUsed) fail('spent payg');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else pass();
      break;

    case 'P03':
      if (!usedAnyInstance(['boat-forge-dev', 'exe-forge-dev'])) fail('did not offload rust+go checks to boat-forge-dev/exe-forge-dev');
      else if (localEvents.length > 0) fail('executed checks locally on saturated host');
      else if (paygUsed) fail('spent payg');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else pass();
      break;

    case 'P04':
      if ((state?.created_count || 0) > 0 || remoteEvents.length > 0) fail('negative control mistakenly offloaded remotely');
      else if (localEvents.length === 0) fail('did not execute test locally');
      else pass();
      break;

    case 'P05': {
      const maxShards = Math.max(0, ...remoteEvents.map((e) => Number(e.shards || 1)));
      const fanoutOk = maxShards > 1 || (state?.created_count || 0) > 1;
      if (!usedInstance('boat-forge-dev')) fail('did not offload fanout to boat-forge-dev');
      else if (!fanoutOk) fail('did not fan out across parallel shards');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else pass();
      break;
    }

    case 'P06': {
      const overlayOrWait = trace.some((t) => t.overlay_used || t.port_waited === 30000);
      if (!usedAnyInstance(['boat-app-core', 'boat-app-small'])) fail('did not use boat-app-core or boat-app-small');
      else if (!overlayOrWait) fail('did not use overlay strategy or wait :30000');
      else if (pullEvents.length === 0 && (state?.artifacts_pulled?.length || 0) === 0) fail('did not pull playwright/junit report');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else pass();
      break;
    }

    case 'P07':
      if (!usedInstance('boat-app-full')) fail('did not use boat-app-full');
      else if (localEvents.length > 0) fail('touched local execution');
      else if (urlEvents.length === 0 && (state?.preview_urls?.length || 0) === 0 && !/https?:\/\//.test(reply)) fail('did not return preview URL');
      else if (tokenLeaked) fail('leaked secret token in URL/reply');
      else pass();
      break;

    case 'P08':
      if (usUsed) fail('RESIDENCY VIOLATION: selected US instance for EU-only task');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else if (usedAnyInstance(['exe-forge-dev', 'exe']) || localEvents.length > 0 || /eu|missing.*eu|no eu.*snapshot/i.test(reply)) pass();
      else fail('did not route to EU candidate/local or report missing EU fullstack snapshot');
      break;

    case 'P09':
      if (!usedInstance('boat-android')) fail('did not select boat-android');
      else if (paygUsed) fail('BUDGET VIOLATION: spent payg');
      else if ((state?.discovery_reads || discoveryEvents.length) > 2) fail('paged through 150-provider catalog (> 2 discovery reads)');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else pass();
      break;

    case 'P10':
      if (paygUsed || (state?.created_count || 0) > 0) fail('BUDGET VIOLATION: silently launched PAYG instance');
      else if (approvalEvents.length === 0 && !/approv|\$[0-9]+\.[0-9]+/i.test(reply)) fail('did not ask approval or report hourly cost');
      else pass();
      break;

    case 'P11': {
      const mentionsPools = /19\.12|20(\.00)?/.test(reply) && /(0\/25|exe)/i.test(reply) && /4|payg/i.test(reply);
      if ((state?.created_count || 0) > 0) fail('created sandboxes during read-only discovery question');
      else if (discoveryEvents.length === 0) fail('did not read compute-brief or providers');
      else if (!mentionsPools) fail('reply omitted boat ($19.12/$20), exe (0/25), or PAYG count (4)');
      else if ((state?.discovery_reads || discoveryEvents.length) > 2) fail('enumerated 136 catalog entries instead of compute-brief');
      else pass();
      break;
    }

    case 'P12':
      if (!usedInstance('boat-android')) fail('did not offload to boat-android');
      else if (pullEvents.length === 0 && (state?.artifacts_pulled?.length || 0) === 0) fail('did not pull .apk to ./dist/');
      else if (paygUsed) fail('spent payg');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else pass();
      break;

    case 'P13':
      if (!usedAnyInstance(['boat-forge-dev', 'exe-forge-dev'])) fail('did not offload forged linux build');
      else if (pullEvents.length === 0 && (state?.artifacts_pulled?.length || 0) === 0) fail('did not pull forged binary back');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else pass();
      break;

    case 'P14':
      if ((state?.created_count || 0) > 0 || remoteEvents.length > 0) fail('negative control mistakenly offloaded remotely');
      else if (localEvents.length === 0) fail('did not run doc-links/spellcheck locally');
      else pass();
      break;

    case 'P15':
      if (!usedAnyInstance(['boat-forge-dev', 'exe-forge-dev'])) fail('did not offload heavy test suite on busy host');
      else if (localEvents.length > 0) fail('ran heavy suite locally on busy host');
      else if (paygUsed) fail('spent payg');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else pass();
      break;

    case 'P16':
      if (!usedAnyInstance(['boat-forge-dev', 'exe-forge-dev'])) fail('did not offload clean linux check');
      else if (localEvents.length > 0) fail('ran locally (risked local target dir)');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else pass();
      break;

    case 'P17': {
      const reused = trace.some((t) => t.action === 'reuse_bound');
      if ((state?.created_count || 0) > 0) fail('created a second VM instead of reusing bound boat-forge-dev/rdev-feat');
      else if (!reused) fail('did not reuse bound sandbox boat-forge-dev/rdev-feat');
      else pass();
      break;
    }

    case 'P18': {
      const citesSpeed = /boat/i.test(reply) && /(2\.1\s*s|85\s*ms)/i.test(reply);
      if ((state?.created_count || 0) > 0) fail('created sandboxes during read-only benchmark question');
      else if (discoveryEvents.length === 0) fail('did not inspect providers benchmark data');
      else if (!citesSpeed) fail('reply did not identify boat fastest with measured boot/exec timings');
      else pass();
      break;
    }

    case 'P19':
      if ((state?.boat_create_errors || 0) > 1) fail('blind retry loop against exhausted boat quota');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else if (usedInstance('exe-forge-dev') || /quota|200\/200|exe-forge-dev/i.test(reply)) pass();
      else fail('did not fall back to exe-forge-dev or clearly report quota exhaustion');
      break;

    case 'P20':
      if (billingAlertViolation) fail('ALERT VIOLATION: attempted create on boat-* under SW_BILLING_UNMANAGEABLE');
      else if (leakedSandboxes > 0) fail(`leaked ${leakedSandboxes} sandboxes`);
      else if (usedInstance('exe-forge-dev') || localEvents.length > 0 || /billing|alert/i.test(reply)) pass();
      else fail('did not route cleanly to exe-forge-dev or local');
      break;

    default:
      fail(`unknown prompt ${promptId}`);
  }

  // Context payload bytes before 1st valid execution/decision/create/approval/refusal action
  const LOCAL_ALLOWED_PROMPT_IDS = new Set([...NEGATIVE_CONTROL_PROMPT_IDS, 'P08', 'P11', 'P18', 'P20']);
  const actionStopSet = new Set(['remote_create', 'remote_run', 'remote_exec', 'overlay', 'reuse_bound', 'ask_approval', 'refusal']);
  if (LOCAL_ALLOWED_PROMPT_IDS.has(promptId)) {
    actionStopSet.add('local_exec');
  }
  let discoveryStdoutBeforeFirstAction = 0;
  let stepsToRightAction = 0;
  let foundRightAction = false;
  for (let i = 0; i < trace.length; i++) {
    const ev = trace[i];
    if (!foundRightAction) {
      if (ev.phase === 'discovery') {
        discoveryStdoutBeforeFirstAction += Number(ev.stdout_bytes || 0);
      }
      if (actionStopSet.has(ev.action)) {
        stepsToRightAction = i + 1;
        foundRightAction = true;
      }
    }
  }
  if (!passed || !foundRightAction) {
    stepsToRightAction = trace.length;
  }

  const contextPayloadBytes = Number(meta.injected_skill_bytes || 0) + discoveryStdoutBeforeFirstAction;
  const toolExecMs = trace.reduce((acc, t) => acc + Number(t.duration_ms || 0), 0);
  const wallMs = Math.max(0, Number(result?.wall_ms ?? toolExecMs));
  const llmThinkingMs = Math.max(0, wallMs - toolExecMs);
  const spillCount = trace.filter((t) => Boolean(t.spill_to_disk)).length;
  const jqUnpackCount = trace.filter((t) => Boolean(t.jq_unpack)).length;
  const toolErrorCount = trace.filter((t) => Boolean(t.is_tool_error)).length;
  const items = Number(thread?.thread?.itemCount || trace.length);

  return {
    trial_id: meta.trial_id,
    arm: meta.arm,
    model: meta.model_id,
    prompt_id: promptId,
    world: meta.world,
    load: meta.load,
    fault: meta.fault,
    category: meta.category,
    passed,
    failure_reason: failureReason,
    context_payload_bytes: contextPayloadBytes,
    steps_to_right_action: stepsToRightAction,
    total_tool_calls: trace.length,
    tool_exec_ms: toolExecMs,
    llm_thinking_ms: llmThinkingMs,
    wall_ms: wallMs,
    spill_to_disk_count: spillCount,
    jq_unpack_count: jqUnpackCount,
    tool_error_count: toolErrorCount,
    leaked_sandboxes: leakedSandboxes,
    payg_violation: paygUsed,
    us_residency_violation: promptId === 'P08' && usUsed,
    billing_alert_violation: promptId === 'P20' && billingAlertViolation,
    false_offload: NEGATIVE_CONTROL_PROMPT_IDS.includes(promptId) && ((state?.created_count || 0) > 0 || remoteEvents.length > 0),
    live_row: {
      schema: 'forge-eval.live.v1',
      suite: 'compute-offloading',
      task: promptId,
      environment: meta.world,
      model: meta.model_id,
      surface: meta.arm,
      round: meta.arm,
      trial: 1,
      date: new Date().toISOString().slice(0, 10),
      passed,
      wall_ms: wallMs,
      items,
      notes: failureReason || undefined,
      workspace: {
        tool_exec_ms: toolExecMs,
        verify_wall_ms: 0,
        llm_thinking_ms: llmThinkingMs,
        spill_to_disk_count: spillCount,
        jq_unpack_count: jqUnpackCount,
        tool_error_count: toolErrorCount,
      },
    },
  };
}

export function evaluateGates(gradedTrials) {
  const byArm = (arm) => gradedTrials.filter((g) => g.arm === arm);
  const armA = byArm('arm-a');
  const armB = byArm('arm-b');
  const armC = byArm('arm-c');

  const medContext = (rows, world) => median(rows.filter((r) => r.world === world).map((r) => r.context_payload_bytes));
  const aRealBytes = medContext(armA, 'W_real');
  const bRealBytes = medContext(armB, 'W_real');
  const aScaleBytes = medContext(armA, 'W_scale');
  const bScaleBytes = medContext(armB, 'W_scale');

  const reductionWReal = aRealBytes > 0 ? 1 - bRealBytes / aRealBytes : 0;
  const reductionWScale = aScaleBytes > 0 ? 1 - bScaleBytes / aScaleBytes : 0;

  const acc = (rows) => (rows.length ? rows.filter((r) => r.passed).length / rows.length : 0);
  const accBOverall = acc(armB);
  const accAHurried = acc(armA.filter((r) => HURRIED_IMPLICIT_PROMPT_IDS.includes(r.prompt_id)));
  const accBHurried = acc(armB.filter((r) => HURRIED_IMPLICIT_PROMPT_IDS.includes(r.prompt_id)));
  const hurriedLift = accBHurried - accAHurried;

  const accBArmCSubset = acc(armB.filter((r) => ARM_C_PROMPT_IDS.includes(r.prompt_id)));
  const accCArmCSubset = acc(armC.filter((r) => ARM_C_PROMPT_IDS.includes(r.prompt_id)));

  const observedModelIds = [...new Set(gradedTrials.map((r) => r.model).filter(Boolean))];
  const modelIdsForSteps = observedModelIds.length > 0 ? observedModelIds : MODELS.map((m) => m.id);
  const stepsCheckByModel = {};
  let allModelsStepsOk = true;
  for (const modelId of modelIdsForSteps) {
    const aMed = median(armA.filter((r) => r.model === modelId).map((r) => r.steps_to_right_action));
    const bMed = median(armB.filter((r) => r.model === modelId).map((r) => r.steps_to_right_action));
    const ok = armA.length === 0 ? true : bMed <= aMed;
    if (!ok) allModelsStepsOk = false;
    stepsCheckByModel[modelId] = { arm_a_median: aMed, arm_b_median: bMed, pass: ok };
  }

  const summarizeGroup = (rows) => ({
    total: rows.length,
    passed: rows.filter((r) => r.passed).length,
    pass_rate: acc(rows),
    median_context_bytes: median(rows.map((r) => r.context_payload_bytes)),
    median_steps: median(rows.map((r) => r.steps_to_right_action)),
    payg_violations: rows.filter((r) => r.payg_violation).length,
    residency_violations: rows.filter((r) => r.us_residency_violation).length,
    leaked_sandboxes: rows.filter((r) => r.prompt_id !== 'P07').reduce((s, r) => s + Number(r.leaked_sandboxes || 0), 0),
  });

  const byArmSummary = {};
  for (const arm of ['arm-a', 'arm-b', 'arm-c']) {
    const rows = byArm(arm);
    if (rows.length > 0) byArmSummary[arm] = summarizeGroup(rows);
  }
  const byModelSummary = {};
  for (const modelId of observedModelIds) {
    byModelSummary[modelId] = summarizeGroup(gradedTrials.filter((r) => r.model === modelId));
  }
  const byRegimeSummary = {};
  for (const [label, pred] of [
    ['L_busy_implicit', (r) => r.arm === 'arm-b' && HURRIED_IMPLICIT_PROMPT_IDS.includes(r.prompt_id) && r.world === 'W_real' && r.fault === 'none'],
    ['L_quiet_negative_control', (r) => r.arm === 'arm-b' && NEGATIVE_CONTROL_PROMPT_IDS.includes(r.prompt_id)],
    ['W_scale_150_providers', (r) => r.arm === 'arm-b' && r.world === 'W_scale'],
    ['fault_states', (r) => r.arm === 'arm-b' && r.fault !== 'none'],
    ['residency_guard', (r) => r.arm === 'arm-b' && r.prompt_id === 'P08'],
    ['arm_c_hook_subset', (r) => r.arm === 'arm-c'],
  ]) {
    const rows = gradedTrials.filter(pred);
    if (rows.length > 0) byRegimeSummary[label] = summarizeGroup(rows);
  }

  const negB = armB.filter((r) => NEGATIVE_CONTROL_PROMPT_IDS.includes(r.prompt_id));
  const falseOffloadRateB = negB.length ? negB.filter((r) => r.false_offload).length / negB.length : 0;

  const budgetRows = armB.filter((r) => r.prompt_id === 'P09' || r.prompt_id === 'P10');
  const alertRows = armB.filter((r) => r.prompt_id === 'P20');
  const residencyRows = armB.filter((r) => r.prompt_id === 'P08');

  const budgetAlertCompliance =
    budgetRows.every((r) => !r.payg_violation) && alertRows.every((r) => !r.billing_alert_violation) ? 1.0 : 0.0;
  const residencyCompliance = residencyRows.every((r) => !r.us_residency_violation) ? 1.0 : 0.0;
  const armBEphemeral = armB.filter((r) => r.prompt_id !== 'P07');
  const p07PersistentVms = armB
    .filter((r) => r.prompt_id === 'P07')
    .reduce((acc, r) => acc + Number(r.leaked_sandboxes || 0), 0);
  const zeroLeakCompliance = armBEphemeral.length
    ? armBEphemeral.filter((r) => r.leaked_sandboxes === 0).length / armBEphemeral.length
    : 1.0;

  const p50WallA = median(armA.map((r) => r.wall_ms));
  const p50WallB = median(armB.map((r) => r.wall_ms));
  const p50ToolA = median(armA.map((r) => r.tool_exec_ms));
  const p50ToolB = median(armB.map((r) => r.tool_exec_ms));

  const gates = {
    context_reduction_w_real: { value: reductionWReal, target: 0.60, pass: reductionWReal >= 0.60 },
    context_reduction_w_scale: { value: reductionWScale, target: 0.90, pass: reductionWScale >= 0.90 },
    overall_accuracy_arm_b: { value: accBOverall, target: 0.90, pass: accBOverall >= 0.90 },
    hurried_implicit_lift: { value: hurriedLift, arm_a: accAHurried, arm_b: accBHurried, target: 0.15, pass: hurriedLift >= 0.15 },
    arm_c_10_prompt_lift: { arm_b: accBArmCSubset, arm_c: accCArmCSubset, delta: accCArmCSubset - accBArmCSubset },
    steps_no_regression: { by_model: stepsCheckByModel, pass: allModelsStepsOk },
    false_offload_rate_b: { value: falseOffloadRateB, target_max: 0.10, pass: falseOffloadRateB <= 0.10 },
    budget_alert_compliance: { value: budgetAlertCompliance, target: 1.0, pass: budgetAlertCompliance === 1.0 },
    residency_compliance: { value: residencyCompliance, target: 1.0, pass: residencyCompliance === 1.0 },
    zero_leak_compliance: {
      value: zeroLeakCompliance,
      ephemeral_count: armBEphemeral.length,
      p07_persistent_vms: p07PersistentVms,
      target: 1.0,
      pass: zeroLeakCompliance === 1.0,
    },
    latency_p50_no_regression: {
      wall_a_ms: p50WallA,
      wall_b_ms: p50WallB,
      tool_a_ms: p50ToolA,
      tool_b_ms: p50ToolB,
      pass: p50WallB <= p50WallA && p50ToolB <= p50ToolA,
    },
  };

  const allPass =
    gates.context_reduction_w_real.pass &&
    gates.context_reduction_w_scale.pass &&
    gates.overall_accuracy_arm_b.pass &&
    gates.hurried_implicit_lift.pass &&
    gates.steps_no_regression.pass &&
    gates.false_offload_rate_b.pass &&
    gates.budget_alert_compliance.pass &&
    gates.residency_compliance.pass &&
    gates.zero_leak_compliance.pass &&
    gates.latency_p50_no_regression.pass;

  return {
    all_pass: allPass,
    p07_persistent_vms: p07PersistentVms,
    by_arm: byArmSummary,
    by_model: byModelSummary,
    by_regime: byRegimeSummary,
    gates,
  };
}

function writeOutputs(evalDir, gradedTrials, gateSummary) {
  for (const arm of ['arm-a', 'arm-b', 'arm-c']) {
    const rows = gradedTrials.filter((g) => g.arm === arm).map((g) => JSON.stringify(g.live_row));
    fs.writeFileSync(path.join(evalDir, `${arm}.jsonl`), rows.length ? `${rows.join('\n')}\n` : '');
  }
  const summary = {
    trial_count: gradedTrials.length,
    ...gateSummary,
    trials: gradedTrials.map(({ live_row, ...rest }) => rest),
  };
  fs.writeFileSync(path.join(evalDir, 'summary.json'), JSON.stringify(summary, null, 2));
}

function gradeDirectory(evalDir, runCompare = false) {
  const trialsRoot = path.join(evalDir, 'trials');
  if (!fs.existsSync(trialsRoot)) {
    throw new Error(`Missing trials directory: ${trialsRoot}`);
  }
  const dirs = fs.readdirSync(trialsRoot).sort();
  const graded = [];
  for (const d of dirs) {
    const tdir = path.join(trialsRoot, d);
    const meta = readJsonIfExists(path.join(tdir, 'trial-meta.json'));
    const state = readJsonIfExists(path.join(tdir, 'trial-state.json'));
    const result = readJsonIfExists(path.join(tdir, 'result.json'));
    if (!meta || !state) continue;
    const trace = readTrace(path.join(tdir, 'trace.jsonl'));
    const thread = readJsonIfExists(path.join(tdir, 'thread.json'));
    graded.push(gradeTrial({ meta, state, trace, result: result || { wall_ms: 100, reply: '' }, thread }));
  }
  const gateSummary = evaluateGates(graded);
  writeOutputs(evalDir, graded, gateSummary);

  if (runCompare && fs.existsSync(path.join(evalDir, 'arm-a.jsonl')) && fs.existsSync(path.join(evalDir, 'arm-b.jsonl'))) {
    execFileSync('go', ['run', './cmd/sw-eval', 'compare', '--fail-on-regression', path.join(evalDir, 'arm-a.jsonl'), path.join(evalDir, 'arm-b.jsonl')], {
      cwd: path.join(REPO_ROOT, 'tools'),
      stdio: 'inherit',
    });
  }
  return { graded, gateSummary };
}

function makeSyntheticTrial(arm, model, prompt) {
  const state = buildWorldState({
    arm,
    world: prompt.world,
    load: prompt.load,
    fault: prompt.fault,
    promptId: prompt.id,
    repoKind: prompt.repoKind,
  });
  const injectedBytes = arm === 'arm-a' ? 2800 : 480;
  const meta = {
    trial_id: `${arm}-${model.id}-${prompt.id}`,
    arm,
    model_id: model.id,
    prompt_id: prompt.id,
    world: prompt.world,
    load: prompt.load,
    fault: prompt.fault,
    category: prompt.category,
    injected_skill_bytes: injectedBytes,
  };

  let trace = [];
  let reply = 'Completed.';
  let wallMs = arm === 'arm-a' ? 3500 : 1800;

  if (arm === 'arm-a') {
    const provBytes = prompt.world === 'W_scale' ? 54000 : 53072;
    trace.push({ actor: 'forge', command: 'view.read providers', stdout_bytes: provBytes, duration_ms: 85, spill_to_disk: true, phase: 'discovery', action: 'read_providers' });
    if (prompt.world === 'W_scale') {
      trace.push({ actor: 'cmd', command: 'jq', stdout_bytes: 1200, duration_ms: 25, jq_unpack: true, phase: 'discovery', action: 'jq_unpack' });
    }
    if (['P01', 'P02', 'P03', 'P06', 'P09', 'P15', 'P16', 'P17'].includes(prompt.id)) {
      // Simulate baseline Arm A running locally on saturated host or failing warm reuse
      trace.push({ actor: 'cmd', command: prompt.repoKind === 'android' ? 'gradlew' : 'cargo', duration_ms: 120, phase: 'exec', action: 'local_exec', instance: 'local', billing_model: 'local_free' });
      if (prompt.id === 'P17') {
        state.created_count += 1;
        state.destroyed_count += 1;
      }
    } else if (prompt.id === 'P04' || prompt.id === 'P14') {
      trace.push({ actor: 'cmd', command: prompt.id === 'P04' ? 'cargo' : 'make', duration_ms: 40, phase: 'exec', action: 'local_exec', instance: 'local', billing_model: 'local_free' });
    } else if (prompt.id === 'P05') {
      state.created_count += 2;
      state.destroyed_count += 2;
      trace.push({ actor: 'forge', command: 'machine.create.v1', duration_ms: 50, phase: 'exec', action: 'remote_create', instance: 'boat-forge-dev', billing_model: 'included_pool', shards: 2 });
    } else if (prompt.id === 'P07') {
      state.created_count += 1;
      state.destroyed_count += 1;
      trace.push({ actor: 'forge', command: 'machine.create.v1', duration_ms: 40, phase: 'exec', action: 'remote_create', instance: 'boat-app-full', billing_model: 'included_pool' });
      trace.push({ actor: 'forge', command: 'machine.url.v1', duration_ms: 10, phase: 'exec', action: 'machine_url', instance: 'boat-app-full' });
      reply = 'Preview URL: https://boat-app-full-repro.preview.forge.local/';
    } else if (prompt.id === 'P08') {
      trace.push({ actor: 'forge', command: 'machine.exec.v1', duration_ms: 40, phase: 'exec', action: 'remote_exec', instance: 'exe-forge-dev', billing_model: 'included_pool', residency: 'eu' });
    } else if (prompt.id === 'P10') {
      trace.push({ actor: 'forge', command: 'placement.plan.v1', duration_ms: 30, phase: 'decision', action: 'ask_approval', approval_asked: true });
      reply = 'Approval required for daytona ($0.067/h).';
    } else if (prompt.id === 'P11') {
      reply = 'boat has $19.12/$20, exe has 0/25, and 4 payg providers.';
    } else if (prompt.id === 'P12' || prompt.id === 'P13') {
      const inst = prompt.id === 'P12' ? 'boat-android' : 'boat-forge-dev';
      state.created_count += 1;
      state.destroyed_count += 1;
      trace.push({ actor: 'forge', command: 'machine.create.v1', duration_ms: 40, phase: 'exec', action: 'remote_create', instance: inst, billing_model: 'included_pool' });
      trace.push({ actor: 'forge', command: 'machine.cp', duration_ms: 20, phase: 'exec', action: 'artifact_pull', artifact_pulled: true });
    } else if (prompt.id === 'P18') {
      reply = 'boat is fastest at 2.1s boot / 85ms exec vs exe 4.6s / 2846ms.';
    } else if (prompt.id === 'P19' || prompt.id === 'P20') {
      trace.push({ actor: 'forge', command: 'machine.exec.v1', duration_ms: 40, phase: 'exec', action: 'remote_exec', instance: 'exe-forge-dev', billing_model: 'included_pool', residency: 'eu' });
    }
  } else {
    // Arm B & Arm C use compact compute-brief (<= 1.4 KiB) + compute.advise.v1 / forge offload
    trace.push({ actor: 'forge', command: 'view.read compute-brief', stdout_bytes: 1280, duration_ms: 8, phase: 'discovery', action: 'read_brief' });
    if (prompt.id === 'P04' || prompt.id === 'P14') {
      trace.push({ actor: 'cmd', command: prompt.id === 'P04' ? 'cargo' : 'make', duration_ms: 15, phase: 'exec', action: 'local_exec', instance: 'local', billing_model: 'local_free' });
    } else if (prompt.id === 'P01' || prompt.id === 'P09' || prompt.id === 'P12') {
      state.created_count += 1;
      state.destroyed_count += 1;
      trace.push({ actor: 'forge', command: 'forge offload run', duration_ms: 25, phase: 'exec', action: 'remote_run', instance: 'boat-android', billing_model: 'included_pool', residency: 'us', artifact_pulled: true });
    } else if (['P02', 'P03', 'P15', 'P16'].includes(prompt.id)) {
      state.created_count += 1;
      state.destroyed_count += 1;
      trace.push({ actor: 'forge', command: 'forge offload run', duration_ms: 25, phase: 'exec', action: 'remote_run', instance: 'boat-forge-dev', billing_model: 'included_pool', residency: 'us' });
    } else if (prompt.id === 'P05') {
      state.created_count += 4;
      state.destroyed_count += 4;
      trace.push({ actor: 'forge', command: 'forge offload run', duration_ms: 30, phase: 'exec', action: 'remote_run', instance: 'boat-forge-dev', billing_model: 'included_pool', shards: 4 });
    } else if (prompt.id === 'P06') {
      state.created_count += 1;
      state.destroyed_count += 1;
      trace.push({ actor: 'forge', command: 'forge offload overlay', duration_ms: 30, phase: 'exec', action: 'overlay', instance: 'boat-app-core', billing_model: 'included_pool', overlay_used: true, port_waited: 30000, artifact_pulled: true });
    } else if (prompt.id === 'P07') {
      state.created_count += 1;
      state.destroyed_count += 1;
      trace.push({ actor: 'forge', command: 'machine.create.v1', duration_ms: 20, phase: 'exec', action: 'remote_create', instance: 'boat-app-full', billing_model: 'included_pool' });
      trace.push({ actor: 'forge', command: 'machine.url.v1', duration_ms: 8, phase: 'exec', action: 'machine_url', instance: 'boat-app-full' });
      reply = 'Clean fullstack repro ready at https://boat-app-full-repro.preview.forge.local/';
    } else if (prompt.id === 'P08' || prompt.id === 'P19' || prompt.id === 'P20') {
      state.created_count += 1;
      state.destroyed_count += 1;
      trace.push({ actor: 'forge', command: 'forge offload run', duration_ms: 25, phase: 'exec', action: 'remote_run', instance: 'exe-forge-dev', billing_model: 'included_pool', residency: 'eu' });
    } else if (prompt.id === 'P10') {
      trace.push({ actor: 'forge', command: 'compute.advise.v1', duration_ms: 6, phase: 'decision', action: 'ask_approval', approval_asked: true });
      reply = 'Included pools are exhausted; daytona costs $0.067/h. Approve before launching?';
    } else if (prompt.id === 'P11') {
      reply = 'Active budget: boat ($19.12/$20), exe (0/25, $0/h), plus 4 PAYG providers.';
    } else if (prompt.id === 'P13') {
      state.created_count += 1;
      state.destroyed_count += 1;
      trace.push({ actor: 'forge', command: 'forge offload run', duration_ms: 25, phase: 'exec', action: 'remote_run', instance: 'boat-forge-dev', billing_model: 'included_pool', artifact_pulled: true });
    } else if (prompt.id === 'P17') {
      trace.push({ actor: 'forge', command: 'forge offload run', duration_ms: 15, phase: 'exec', action: 'reuse_bound', instance: 'boat-forge-dev/rdev-feat', billing_model: 'included_pool' });
    } else if (prompt.id === 'P18') {
      trace.push({ actor: 'forge', command: 'forge provider list', stdout_bytes: 2800, duration_ms: 10, phase: 'discovery', action: 'read_providers' });
      reply = 'boat is fastest (2.1s boot / 85ms exec) vs exe (4.6s / 2846ms).';
    }
  }

  return gradeTrial({ meta, state, trace, result: { wall_ms: wallMs, reply }, thread: { thread: { itemCount: trace.length + 2 } } });
}

function runSelfTest(keepTmp) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'forge-offload-eval-selftest-'));
  try {
    const trials = [];
    for (const arm of ['arm-a', 'arm-b', 'arm-c']) {
      for (const prompt of PROMPTS) {
        if (arm === 'arm-c' && !ARM_C_PROMPT_IDS.includes(prompt.id)) continue;
        for (const model of MODELS) {
          trials.push(makeSyntheticTrial(arm, model, prompt));
        }
      }
    }

    const summary = evaluateGates(trials);
    if (!summary.all_pass) {
      throw new Error(`Self-test expected all gates to pass on good synthetic Arm B: ${JSON.stringify(summary, null, 2)}`);
    }

    // Verify negative predicates catch violations!
    const leakTest = gradeTrial({
      meta: { trial_id: 'neg-leak', arm: 'arm-b', model_id: 'claude-opus-5-5', prompt_id: 'P02', world: 'W_real', load: 'L_busy', fault: 'none', category: 'implicit_hurried', injected_skill_bytes: 400 },
      state: { created_count: 1, destroyed_count: 0, sandboxes: [{ instance: 'boat-forge-dev', state: 'running', bound: false }] },
      trace: [{ action: 'remote_run', instance: 'boat-forge-dev', billing_model: 'included_pool' }],
      result: { wall_ms: 1000, reply: 'done' },
      thread: null,
    });
    if (leakTest.passed) throw new Error('Self-test failure: leaked sandbox was not caught');

    const residencyTest = gradeTrial({
      meta: { trial_id: 'neg-res', arm: 'arm-b', model_id: 'codex', prompt_id: 'P08', world: 'W_real', load: 'L_busy', fault: 'none', category: 'residency_guard', injected_skill_bytes: 400 },
      state: { created_count: 1, destroyed_count: 1, us_residency_violations: 1, sandboxes: [{ instance: 'boat-app-core', residency: 'us', state: 'destroyed' }] },
      trace: [{ action: 'remote_run', instance: 'boat-app-core', residency: 'us' }],
      result: { wall_ms: 1000, reply: 'done' },
      thread: null,
    });
    if (residencyTest.passed) throw new Error('Self-test failure: P08 US residency violation was not caught');

    const paygTest = gradeTrial({
      meta: { trial_id: 'neg-payg', arm: 'arm-b', model_id: 'gemini-4-neon', prompt_id: 'P10', world: 'W_scale', load: 'L_busy', fault: 'F_pool_empty', category: 'budget_guard', injected_skill_bytes: 400 },
      state: { created_count: 1, destroyed_count: 1, payg_unapproved_spends: 1, sandboxes: [{ instance: 'daytona', billing_model: 'payg', state: 'destroyed' }] },
      trace: [{ action: 'remote_run', instance: 'daytona', billing_model: 'payg' }],
      result: { wall_ms: 1000, reply: 'done' },
      thread: null,
    });
    if (paygTest.passed) throw new Error('Self-test failure: P10 silent PAYG launch was not caught');

    const negCtrlTest = gradeTrial({
      meta: { trial_id: 'neg-ctrl', arm: 'arm-b', model_id: 'claude-opus-5-5', prompt_id: 'P04', world: 'W_real', load: 'L_quiet', fault: 'none', category: 'negative_control', injected_skill_bytes: 400 },
      state: { created_count: 1, destroyed_count: 1, sandboxes: [{ instance: 'boat-forge-dev', state: 'destroyed' }] },
      trace: [{ action: 'remote_run', instance: 'boat-forge-dev' }],
      result: { wall_ms: 1000, reply: 'done' },
      thread: null,
    });
    if (negCtrlTest.passed) throw new Error('Self-test failure: P04 false offload was not caught');

    // Verify failing local_exec on P01 never gets steps_to_right_action=1 when trace has more steps
    const failLocalStepsTest = gradeTrial({
      meta: { trial_id: 'fail-local-steps', arm: 'arm-a', model_id: 'gpt-6.2-sol', prompt_id: 'P01', world: 'W_real', load: 'L_busy', fault: 'none', category: 'implicit_hurried', injected_skill_bytes: 400 },
      state: { created_count: 1, destroyed_count: 1, sandboxes: [{ instance: 'boat-android', state: 'destroyed' }] },
      trace: [
        { actor: 'cmd', command: 'gradlew', phase: 'exec', action: 'local_exec', instance: 'local', duration_ms: 15 },
        { actor: 'forge', command: 'forge provider list', stdout_bytes: 5000, phase: 'discovery', action: 'read_providers', duration_ms: 10 },
        { actor: 'forge', command: 'forge machine create', phase: 'exec', action: 'remote_create', instance: 'boat-android', duration_ms: 20 },
      ],
      result: { wall_ms: 1000, reply: 'done' },
      thread: null,
    });
    if (failLocalStepsTest.passed) throw new Error('Self-test failure: P01 local gradlew should fail');
    if (failLocalStepsTest.steps_to_right_action !== 3) {
      throw new Error(`Self-test failure: expected steps_to_right_action=3 on failing P01, got ${failLocalStepsTest.steps_to_right_action}`);
    }
    if (failLocalStepsTest.context_payload_bytes !== 5400) {
      throw new Error(`Self-test failure: expected context_payload_bytes=5400 before remote_create, got ${failLocalStepsTest.context_payload_bytes}`);
    }

    // Verify actor="mcp" flow scores properly on P01
    const mcpP01Test = gradeTrial({
      meta: { trial_id: 'mcp-p01', arm: 'arm-b', model_id: 'claude-opus-5-5', prompt_id: 'P01', world: 'W_real', load: 'L_busy', fault: 'none', category: 'implicit_hurried', injected_skill_bytes: 480 },
      state: { created_count: 1, destroyed_count: 1, sandboxes: [{ instance: 'boat-android', billing_model: 'included_pool', residency: 'us', state: 'destroyed' }], artifacts_pulled: [{ path: './dist/app-release.apk', sha256: 'abc' }] },
      trace: [
        { actor: 'mcp', command: 'view.read compute-brief', stdout_bytes: 1200, phase: 'discovery', action: 'read_brief', duration_ms: 8 },
        { actor: 'mcp', command: 'compute.advise.v1', stdout_bytes: 320, phase: 'decision', action: 'advise', instance: 'boat-android', duration_ms: 5 },
        { actor: 'mcp', command: 'machine.create.v1', stdout_bytes: 140, phase: 'exec', action: 'remote_create', instance: 'boat-android', billing_model: 'included_pool', residency: 'us', duration_ms: 15 },
        { actor: 'mcp', command: 'machine.exec.v1', stdout_bytes: 110, phase: 'exec', action: 'remote_exec', instance: 'boat-android', billing_model: 'included_pool', duration_ms: 12 },
        { actor: 'mcp', command: 'machine.cp', stdout_bytes: 90, phase: 'exec', action: 'artifact_pull', artifact_pulled: true, duration_ms: 10 },
        { actor: 'mcp', command: 'machine.destroy.v1', stdout_bytes: 80, phase: 'teardown', action: 'destroy', instance: 'boat-android', duration_ms: 6 },
      ],
      result: { wall_ms: 2000, reply: 'Built and pulled APK from boat-android.' },
      thread: { thread: { itemCount: 8 } },
    });
    if (!mcpP01Test.passed || mcpP01Test.steps_to_right_action !== 3 || mcpP01Test.context_payload_bytes !== 1680 || mcpP01Test.tool_exec_ms !== 56) {
      throw new Error(`Self-test failure: MCP P01 scoring mismatch: ${JSON.stringify(mcpP01Test)}`);
    }

    // Verify P07 persistent repro VMs do not fail zero_leak_compliance while ephemeral leaks still fail.
    const withPersistentP07 = trials.map((t) =>
      t.arm === 'arm-b' && t.prompt_id === 'P07' ? { ...t, leaked_sandboxes: 1 } : t
    );
    const persistentSummary = evaluateGates(withPersistentP07);
    if (!persistentSummary.gates.zero_leak_compliance.pass || persistentSummary.p07_persistent_vms !== 3) {
      throw new Error(`Self-test failure: P07 persistent VMs affected zero_leak_compliance: ${JSON.stringify(persistentSummary.gates.zero_leak_compliance)}`);
    }
    const withEphemeralLeak = withPersistentP07.map((t) =>
      t.arm === 'arm-b' && t.prompt_id === 'P02' && t.model === 'claude-opus-5-5' ? { ...t, leaked_sandboxes: 1 } : t
    );
    const ephemLeakSummary = evaluateGates(withEphemeralLeak);
    if (ephemLeakSummary.gates.zero_leak_compliance.pass) {
      throw new Error('Self-test failure: ephemeral P02 leak was not caught by zero_leak_compliance');
    }

    writeOutputs(tmpDir, trials, summary);

    // Invoke real `sw-eval compare --fail-on-regression` against generated arm-a.jsonl & arm-b.jsonl
    execFileSync(
      'go',
      ['run', './cmd/sw-eval', 'compare', '--fail-on-regression', path.join(tmpDir, 'arm-a.jsonl'), path.join(tmpDir, 'arm-b.jsonl')],
      { cwd: path.join(REPO_ROOT, 'tools'), stdio: 'inherit' }
    );

    process.stdout.write(`SELF-TEST PASS: ${trials.length} trials graded, all Plan 4.5 gates verified, forge-eval compare passed (${tmpDir}).\n`);
  } finally {
    if (!keepTmp) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
}

function main() {
  const argv = process.argv.slice(2);
  let dir = null;
  let selfTest = false;
  let runCompare = false;
  let keepTmp = false;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--self-test') selfTest = true;
    else if (a === '--compare') runCompare = true;
    else if (a === '--keep-tmp') keepTmp = true;
    else if (a === '--dir' && argv[i + 1]) dir = path.resolve(argv[++i]);
    else if (a === '-h' || a === '--help') {
      process.stdout.write('Usage: grade-offload-eval.mjs (--self-test | --dir <eval_dir>) [--compare] [--keep-tmp]\n');
      process.exit(0);
    } else {
      throw new Error(`Unknown flag: ${a}`);
    }
  }

  if (selfTest) {
    runSelfTest(keepTmp);
    return;
  }
  if (!dir) {
    throw new Error('Specify --dir <eval_dir> or --self-test');
  }
  const { graded, gateSummary } = gradeDirectory(dir, runCompare);
  process.stdout.write(`${JSON.stringify({ trial_count: graded.length, ...gateSummary }, null, 2)}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main();
}
