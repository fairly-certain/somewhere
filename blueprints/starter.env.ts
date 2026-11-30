#!/usr/bin/env bun
/**
 * Generic, provider-agnostic Forge developer environment blueprint (`starter.env.ts`).
 *
 * Works identically on Firecracker, Apple, Docker, `boat.dev`, and GCP:
 *   SOMEWHERE_PROVIDER=boat forge env diff blueprints/starter.env.ts
 *   SOMEWHERE_PROVIDER=gcp  forge env up   blueprints/starter.env.ts
 */
import { Somewhere, Stack, type Blueprint } from "../sdk/ts/alchemy/src/index.ts";

export interface StarterEnvOptions {
  machineName?: string;
  provider?: string;
  memoryMiB?: number;
  arch?: string;
  stateDir?: string;
}

export function createStarterBlueprint(opts?: StarterEnvOptions): Blueprint<{
  machine: string;
  provider: string;
  profilePath: string;
}> {
  const machineName = opts?.machineName ?? process.env.SOMEWHERE_MACHINE ?? "starter-dev";
  const provider = opts?.provider ?? process.env.SOMEWHERE_PROVIDER ?? "auto";
  const memoryMiB = opts?.memoryMiB ?? Number(process.env.SOMEWHERE_MEMORY_MIB ?? "4096");
  const arch = opts?.arch ?? process.env.SOMEWHERE_ARCH ?? "amd64";

  return Stack(`starter-${machineName}`, { state: Somewhere.state({ rootDir: opts?.stateDir }) }, async () => {
    const vm = await Somewhere.Machine("dev", {
      name: machineName,
      provider,
      memoryMiB,
      arch,
    });

    const profile = await Somewhere.File("shell-profile", {
      machine: vm,
      path: "/etc/profile.d/forge-starter.sh",
      mode: "0644",
      content: [
        "# Managed by @somewhere/alchemy (starter.env.ts)",
        `export SOMEWHERE_ENV_STACK="starter-${machineName}"`,
        'export PATH="$HOME/.local/share/mise/shims:$HOME/.local/bin:$PATH"',
        "",
      ].join("\n"),
    });

    await Somewhere.Exec("mise-toolchain", {
      machine: vm,
      check: ["sh", "-lc", "command -v mise >/dev/null 2>&1"],
      run: ["sh", "-lc", "mkdir -p ~/.local/bin && curl -fsSL https://mise.run | sh"],
    });

    await Somewhere.Exec("workspace-dir", {
      machine: vm,
      check: ["test", "-d", "/workspace"],
      run: [
        "sh",
        "-c",
        'mkdir -p /workspace 2>/dev/null || (sudo mkdir -p /workspace && sudo chown "$(id -un):$(id -gn)" /workspace)',
      ],
    });

    return {
      machine: vm.qualifiedName,
      provider: vm.provider,
      profilePath: profile.path,
    };
  });
}

const blueprint = createStarterBlueprint();
export default blueprint;

if (import.meta.main) {
  await blueprint.runCli();
}
