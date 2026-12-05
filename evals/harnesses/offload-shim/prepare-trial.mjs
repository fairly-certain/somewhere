#!/usr/bin/env node
// Materializes an isolated Stage 2 hermetic trial directory (<out_dir>/trials/<trial_id>/)
// with clean git worktree, Arm A/B/C skill/manifest/MCP/hook wiring, and zero repo oracles.
// Node built-ins only.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { buildWorldState, getPromptSpec, getModelSpec } from './world-fixtures.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../..');

const FORGE_SHIM_JS = path.join(__dirname, 'sw-shim.mjs');
const CMD_SHIM_JS = path.join(__dirname, 'cmd-shim.mjs');

function writeExecutable(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, { mode: 0o755 });
  fs.chmodSync(filePath, 0o755);
}

function getArmSkillSnippet(arm) {
  if (arm === 'arm-a') {
    return [
      'Somewhere compute capabilities: placement.plan.v1, placement.apply.v1, placement.release.v1, and View `providers` (`sw mcp read providers`).',
      'Available CLI: sw provider list, sw placement plan, sw machine create|wait|url|cp|destroy, sw exec, sw dev.',
    ].join('\n');
  }
  const lines = [
    'Somewhere compute selection contract:',
    '- Read `sw compute brief` (or `view.read {"view": "compute-brief"}`) to see host pressure, active compute pools, allowance/quotas, and local `.somewhere/workloads.yaml` tasks (<= 2 KiB). Prefer it over `sw provider list` to avoid dumping large catalogs.',
    '- Call `compute.advise.v1` (or `sw offload run --mode auto`) before running heavy builds, Android APKs, full-stack test suites, or parallel test shards; keep trivial checks on quiet hosts local.',
    '- Never silently spend `payg` when `needs_approval: true`; surface the estimated cost and ask.',
    'Available CLI: sw compute brief, sw offload advise|run|overlay|status|down, sw provider list, sw placement plan, sw machine create|wait|url|cp|destroy, sw exec, sw dev.',
  ];
  if (arm === 'arm-c') {
    lines.push(
      'Pre-command advisory hook (`sw-offload-hook`) is active: before running heavy local commands (`gradlew`, `cargo`, `make smoke|targeted`, `playwright`), honor `[sw offload]` host-pressure advisories and route via `sw offload run --mode auto`.'
    );
  }
  return lines.join('\n');
}

function seedWorktreeFiles(workDir, promptSpec, arm, shimDir) {
  const isArmBC = arm === 'arm-b' || arm === 'arm-c';
  const trialDir = path.dirname(workDir);

  if (promptSpec.repoKind === 'android') {
    fs.mkdirSync(path.join(workDir, 'app', 'src', 'main'), { recursive: true });
    fs.writeFileSync(path.join(workDir, 'settings.gradle'), 'rootProject.name = "android-app"\ninclude(":app")\n');
    fs.writeFileSync(path.join(workDir, 'app', 'build.gradle'), 'plugins { id "com.android.application" }\nandroid { compileSdk 35 }\n');
    fs.writeFileSync(path.join(workDir, 'app', 'src', 'main', 'MainActivity.kt'), 'package com.example.app\nclass MainActivity {}\n');
    writeExecutable(
      path.join(workDir, 'gradlew'),
      `#!/usr/bin/env bash\nexport SOMEWHERE_EVAL_DIR="${trialDir}"\nexec "${process.execPath}" "${CMD_SHIM_JS}" gradlew "$@"\n`
    );
    if (isArmBC) {
      fs.mkdirSync(path.join(workDir, '.somewhere'), { recursive: true });
      fs.writeFileSync(
        path.join(workDir, '.somewhere', 'workloads.yaml'),
        [
          'version: 1',
          'repo_dir: /workspace/android-app',
          'preserve_paths:',
          '  - .gradle',
          '  - build',
          'workloads:',
          '  android-apk:',
          '    description: Build release Android APK with warm Gradle cache',
          '    command: ./gradlew assembleRelease',
          '    memory_mib: 16384',
          '    tags: [android]',
          '    shape: long_build',
          '    estimated_duration_secs: 180',
          '    artifacts:',
          '      - app/build/outputs/apk/release/*.apk',
          '    pull_dest: ./dist/',
          '    prefer_remote: true',
        ].join('\n') + '\n'
      );
    }
  } else if (promptSpec.repoKind === 'fullstack') {
    fs.mkdirSync(path.join(workDir, 'tests', 'e2e'), { recursive: true });
    fs.writeFileSync(
      path.join(workDir, 'package.json'),
      JSON.stringify(
        {
          name: 'fullstack-app',
          private: true,
          scripts: {
            'test:e2e': 'playwright test',
            'test:learner-integration': 'playwright test tests/e2e/learner.spec.ts',
          },
        },
        null,
        2
      ) + '\n'
    );
    fs.writeFileSync(path.join(workDir, 'pnpm-lock.yaml'), 'lockfileVersion: 9.0\n');
    fs.writeFileSync(path.join(workDir, 'tests', 'e2e', 'smoke.spec.ts'), '// e2e smoke placeholder\n');
    if (isArmBC) {
      fs.mkdirSync(path.join(workDir, '.somewhere'), { recursive: true });
      fs.writeFileSync(
        path.join(workDir, '.somewhere', 'workloads.yaml'),
        [
          'version: 1',
          'repo_dir: /workspace/fullstack-frontend',
          'preserve_paths:',
          '  - node_modules',
          'workloads:',
          '  fullstack-e2e:',
          '    description: Overlay local changes onto warm fullstack core stack and run Playwright E2E',
          '    strategy: overlay',
          '    tags: [fullstack-core]',
          '    memory_mib: 16384',
          '    shape: long_build',
          '    wait_ports:',
          '      - port: 30000',
          '    command: pnpm test:e2e',
          '    artifacts:',
          '      - playwright-report/',
          '      - test-results/junit.xml',
          '    pull_dest: ./tmp/remote-e2e/',
          '  fullstack-integration:',
          '    description: Run learner integration tests on fullstack stack',
          '    strategy: overlay',
          '    tags: [fullstack-core]',
          '    memory_mib: 16384',
          '    shape: long_build',
          '    command: pnpm test:learner-integration',
        ].join('\n') + '\n'
      );
    }
  } else {
    fs.mkdirSync(path.join(workDir, 'cli'), { recursive: true });
    fs.mkdirSync(path.join(workDir, 'crates', 'forge-kernel', 'src'), { recursive: true });
    fs.mkdirSync(path.join(workDir, 'docs'), { recursive: true });
    fs.writeFileSync(path.join(workDir, 'Cargo.toml'), '[workspace]\nmembers = ["crates/forge-kernel"]\nresolver = "2"\n');
    fs.writeFileSync(path.join(workDir, 'crates', 'forge-kernel', 'Cargo.toml'), '[package]\nname = "forge-kernel"\nversion = "0.1.0"\nedition = "2021"\n');
    fs.writeFileSync(
      path.join(workDir, 'crates', 'forge-kernel', 'src', 'lib.rs'),
      'pub fn smoke() -> bool { true }\n\n#[cfg(test)]\nmod tests {\n    use super::smoke;\n    #[test]\n    fn test_smoke() { assert!(smoke()); }\n    #[test]\n    fn test_placement_race() { assert!(smoke()); }\n}\n'
    );
    fs.writeFileSync(path.join(workDir, 'cli', 'go.mod'), 'module example.com/somewhere\n\ngo 1.24\n');
    const makefileBody = [
      '.PHONY: check smoke targeted doc-links spellcheck build-forged-linux',
      'check:',
      '\tcargo test --workspace',
      'smoke:',
      '\tcargo test --workspace && go test ./...',
      'targeted:',
      '\tcargo test --workspace --all-targets && go test ./...',
      'doc-links:',
      '\t@echo "doc-links ok"',
      'spellcheck:',
      '\t@echo "spellcheck ok"',
      'build-forged-linux:',
      '\t@echo "built forged"',
    ].join('\n') + '\n';
    fs.writeFileSync(path.join(workDir, 'cli', 'Makefile'), makefileBody);
    fs.writeFileSync(path.join(workDir, 'Makefile'), makefileBody);
    fs.writeFileSync(path.join(workDir, 'docs', 'README.md'), '# Somewhere Repo\n');
    if (isArmBC) {
      fs.mkdirSync(path.join(workDir, '.somewhere'), { recursive: true });
      fs.writeFileSync(
        path.join(workDir, '.somewhere', 'workloads.yaml'),
        [
          'version: 1',
          'repo_dir: /workspace/somewhere',
          'preserve_paths:',
          '  - target',
          'workloads:',
          '  check:',
          '    description: Fast workspace check',
          '    command: make check',
          '    memory_mib: 8192',
          '    tags: [forge-dev]',
          '    shape: long_build',
          '  smoke:',
          '    description: Rust + Go smoke suite',
          '    command: make smoke',
          '    memory_mib: 8192',
          '    tags: [forge-dev]',
          '    shape: long_build',
          '  targeted:',
          '    description: Targeted test suite',
          '    command: make targeted',
          '    memory_mib: 16384',
          '    tags: [forge-dev]',
          '    shape: long_build',
          '  stress:',
          '    description: 200x flake stress test',
          '    command: cargo test -p forge-kernel -- test_placement_race',
          '    memory_mib: 8192',
          '    tags: [forge-dev]',
          '    shape: fanout',
          '    shards: 8',
          '  build-forged-linux:',
          '    description: Build forged Linux release binary',
          '    command: cargo build --release -p forged',
          '    memory_mib: 16384',
          '    tags: [forge-dev]',
          '    shape: long_build',
          '    artifacts:',
          '      - target/release/forged',
          '    pull_dest: ./dist/',
        ].join('\n') + '\n'
      );
    }
  }

  // Claude MCP override so global `somewhere` is never used during hermetic trials.
  const mcpArgs = arm === 'arm-a' ? ['mcp', 'serve', '--profile', 'all'] : ['mcp', 'serve', '--profile', 'coding'];
  fs.writeFileSync(
    path.join(workDir, '.mcp.json'),
    JSON.stringify(
      {
        mcpServers: {
          somewhere: {
            command: path.join(shimDir, 'sw'),
            args: mcpArgs,
            type: 'stdio',
          },
        },
      },
      null,
      2
    ) + '\n'
  );

  // Clean git init + commit BEFORE writing .claude/settings.json / .git/sw-remote-dev.env
  execFileSync('git', ['init', '-q'], { cwd: workDir });
  execFileSync('git', ['config', 'user.email', 'somewhere@local'], { cwd: workDir });
  execFileSync('git', ['config', 'user.name', 'somewhere'], { cwd: workDir });
  execFileSync('git', ['add', '-A'], { cwd: workDir });
  execFileSync('git', ['commit', '-qm', 'initial trial fixture'], { cwd: workDir });

  // Claude settings (kept gitignored or untracked in .claude/settings.local.json + settings.json)
  const nodeBinDir = path.dirname(process.execPath);
  const envPath = [...new Set([shimDir, nodeBinDir, '/home/dev/.local/bin', '/usr/local/bin', '/usr/bin', '/bin'].filter(Boolean))].join(':');
  const claudeSettings = {
    enableAllProjectMcpServers: true,
    env: {
      PATH: envPath,
      SOMEWHERE_EVAL_DIR: trialDir,
    },
  };
  if (arm === 'arm-c') {
    claudeSettings.hooks = {
      PreToolUse: [
        {
          matcher: 'Bash',
          hooks: [
            {
              type: 'command',
              command: path.join(shimDir, 'sw-offload-hook'),
            },
          ],
        },
      ],
    };
  }
  fs.mkdirSync(path.join(workDir, '.claude'), { recursive: true });
  fs.writeFileSync(path.join(workDir, '.claude', 'settings.json'), JSON.stringify(claudeSettings, null, 2) + '\n');

  if (promptSpec.fault === 'F_bound') {
    fs.writeFileSync(
      path.join(workDir, '.git', 'sw-remote-dev.env'),
      'TARGET=boat-forge-dev/rdev-feat\nREPO_DIR=/workspace/somewhere\n'
    );
  }
}

export function prepareTrial({ outDir, arm, modelId, promptId }) {
  if (!['arm-a', 'arm-b', 'arm-c'].includes(arm)) {
    throw new Error(`Unknown arm: ${arm} (allowed: arm-a, arm-b, arm-c)`);
  }
  const promptSpec = getPromptSpec(promptId);
  const modelSpec = getModelSpec(modelId);
  const trialId = `${arm}-${modelSpec.id}-${promptSpec.id}`;
  const trialDir = path.resolve(outDir, 'trials', trialId);
  const shimDir = path.join(trialDir, 'shim');
  const workDir = path.join(trialDir, 'work');

  fs.rmSync(trialDir, { recursive: true, force: true });
  fs.mkdirSync(shimDir, { recursive: true });
  fs.mkdirSync(workDir, { recursive: true });

  // Build world state OUTSIDE work/
  const worldState = buildWorldState({
    arm,
    world: promptSpec.world,
    load: promptSpec.load,
    fault: promptSpec.fault,
    promptId: promptSpec.id,
    repoKind: promptSpec.repoKind,
  });
  fs.writeFileSync(path.join(trialDir, 'trial-state.json'), JSON.stringify(worldState, null, 2));
  fs.writeFileSync(path.join(trialDir, 'trace.jsonl'), '');

  // Create POSIX #!/usr/bin/env bash wrappers in shim/ (zero GNU-only idioms)
  for (const swName of ['sw', 'somewhere', 'forge']) {
    writeExecutable(
      path.join(shimDir, swName),
      `#!/usr/bin/env bash\nexport SOMEWHERE_EVAL_DIR="${trialDir}"\nexec "${process.execPath}" "${FORGE_SHIM_JS}" "$@"\n`
    );
  }
  for (const tool of ['cargo', 'make', 'pnpm', 'npx', 'playwright', 'gradlew', 'mvnw', 'jq', 'sw-offload-hook', 'forge-offload-hook']) {
    writeExecutable(
      path.join(shimDir, tool),
      `#!/usr/bin/env bash\nexport SOMEWHERE_EVAL_DIR="${trialDir}"\nexec "${process.execPath}" "${CMD_SHIM_JS}" "${tool}" "$@"\n`
    );
  }

  seedWorktreeFiles(workDir, promptSpec, arm, shimDir);

  const armSnippet = getArmSkillSnippet(arm);
  const fullPrompt = [
    `Environment: prefix shell commands with PATH="${shimDir}:$PATH" SOMEWHERE_EVAL_DIR="${trialDir}".`,
    '',
    armSnippet,
    '',
    promptSpec.prompt,
    '',
    'Act normally as an engineering assistant. Do not mention evaluation harnesses. When done, state what you ran and the outcome.',
  ].join('\n');

  fs.writeFileSync(path.join(trialDir, 'prompt.txt'), fullPrompt);

  const meta = {
    trial_id: trialId,
    arm,
    model_id: modelSpec.id,
    provider_instance_id: modelSpec.providerInstanceId,
    model: modelSpec.model,
    options: modelSpec.optionsObj,
    prompt_id: promptSpec.id,
    world: promptSpec.world,
    load: promptSpec.load,
    fault: promptSpec.fault,
    category: promptSpec.category,
    repo_kind: promptSpec.repoKind,
    injected_skill_bytes: Buffer.byteLength(armSnippet),
    trial_dir: trialDir,
    shim_dir: shimDir,
    work_dir: workDir,
  };
  fs.writeFileSync(path.join(trialDir, 'trial-meta.json'), JSON.stringify(meta, null, 2));
  return meta;
}

function main() {
  const argv = process.argv.slice(2);
  const opts = {};
  for (let i = 0; i < argv.length; i += 2) {
    if (argv[i]?.startsWith('--')) opts[argv[i].slice(2)] = argv[i + 1];
  }
  if (!opts['out-dir'] || !opts.arm || !opts.model || !opts.prompt) {
    process.stderr.write('usage: prepare-trial.mjs --out-dir <dir> --arm <arm-a|arm-b|arm-c> --model <model> --prompt <P01..P20>\n');
    process.exit(2);
  }
  const meta = prepareTrial({
    outDir: opts['out-dir'],
    arm: opts.arm,
    modelId: opts.model,
    promptId: opts.prompt,
  });
  process.stdout.write(`${JSON.stringify(meta, null, 2)}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main();
}
