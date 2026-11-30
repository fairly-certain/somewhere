#!/usr/bin/env bun
/**
 * Starter Vite developer environment blueprint (`starter-vite.env.ts`).
 *
 * Spins up an isolated Forge VM (Firecracker, Apple, boat.dev, or GCP), scaffolds a
 * minimal Vite app in `/home/dev/vite-starter` (or `$HOME/vite-starter`), installs
 * dependencies, launches Vite on port 5173, and verifies `http://127.0.0.1:5173/`.
 *
 * Usage:
 *   forge env up blueprints/starter-vite.env.ts --machine vite-starter
 *   forge env down blueprints/starter-vite.env.ts --machine vite-starter
 */
import { Somewhere, Stack, type Blueprint } from "../sdk/ts/alchemy/src/index.ts";

export interface StarterViteOptions {
  machineName?: string;
  provider?: string;
  memoryMiB?: number;
  port?: number;
  stateDir?: string;
}

export function createStarterViteBlueprint(opts?: StarterViteOptions): Blueprint<{
  machine: string;
  provider: string;
  appDir: string;
  url: string;
}> {
  const machineName = opts?.machineName ?? process.env.SOMEWHERE_MACHINE ?? "vite-starter";
  const provider = opts?.provider ?? process.env.SOMEWHERE_PROVIDER ?? "auto";
  const memoryMiB = opts?.memoryMiB ?? Number(process.env.SOMEWHERE_MEMORY_MIB ?? "4096");
  const port = opts?.port ?? Number(process.env.SOMEWHERE_VITE_PORT ?? "5173");
  const appDir = "/tmp/vite-starter";

  return Stack(
    `starter-vite-${machineName}`,
    { state: Somewhere.state({ rootDir: opts?.stateDir }) },
    async () => {
      const vm = await Somewhere.Machine("dev", {
        name: machineName,
        provider,
        memoryMiB,
        offline: true,
        noCredentials: true,
        noAgentCredentials: true,
      });

      await Somewhere.File("package-json", {
        machine: vm,
        path: `${appDir}/package.json`,
        content:
          JSON.stringify(
            {
              name: "forge-vite-starter",
              private: true,
              version: "0.1.0",
              type: "module",
              scripts: {
                dev: `vite --host 0.0.0.0 --port ${port}`,
                build: "vite build",
              },
              devDependencies: {
                vite: "^6.0.0",
              },
            },
            null,
            2,
          ) + "\n",
      });

      await Somewhere.File("vite-config", {
        machine: vm,
        path: `${appDir}/vite.config.js`,
        content: [
          "export default {",
          "  server: {",
          "    host: true,",
          "    allowedHosts: true,",
          "  },",
          "};",
          "",
        ].join("\n"),
      });

      await Somewhere.File("index-html", {
        machine: vm,
        path: `${appDir}/index.html`,
        content: [
          "<!doctype html>",
          '<html lang="en">',
          "  <head>",
          '    <meta charset="UTF-8" />',
          "    <title>Forge Starter Vite</title>",
          "  </head>",
          "  <body>",
          '    <div id="app"><h1>Forge + Vite Starter</h1></div>',
          '    <script type="module" src="/src/main.js"></script>',
          "  </body>",
          "</html>",
          "",
        ].join("\n"),
      });

      await Somewhere.File("main-js", {
        machine: vm,
        path: `${appDir}/src/main.js`,
        content: [
          'const el = document.querySelector("#app");',
          "if (el) {",
          '  el.innerHTML = "<h1>Forge + Vite Starter Ready</h1><p>Provisioned by @somewhere/alchemy</p>";',
          "}",
          "",
        ].join("\n"),
      });

      await Somewhere.Exec("install-deps", {
        machine: vm,
        cwd: appDir,
        check: ["test", "-d", `${appDir}/node_modules/vite`],
        run: [
          "sh",
          "-lc",
          'export PATH="$HOME/.local/share/mise/shims:$HOME/.bun/bin:$HOME/.local/bin:$PATH"; if command -v bun >/dev/null 2>&1; then bun install; else npm install --no-audit --no-fund; fi',
        ],
      });

      await Somewhere.Service("vite-dev", {
        machine: vm,
        name: "vite-dev",
        cwd: appDir,
        cmd: [
          "sh",
          "-lc",
          `export PATH="$HOME/.local/share/mise/shims:$HOME/.bun/bin:$HOME/.local/bin:$PATH"; if command -v bun >/dev/null 2>&1; then exec bun --bun ./node_modules/.bin/vite --host 0.0.0.0 --port ${port}; else exec ./node_modules/.bin/vite --host 0.0.0.0 --port ${port}; fi`,
        ],
        port,
        healthUrl: `http://127.0.0.1:${port}/`,
      });

      return {
        machine: vm.qualifiedName,
        provider: vm.provider,
        appDir,
        url: `http://127.0.0.1:${port}/`,
      };
    },
  );
}

const blueprint = createStarterViteBlueprint();
export default blueprint;

if (import.meta.main) {
  await blueprint.runCli();
}
