/**
 * High-level entrypoint for defining and running a Forge TypeScript compute provider.
 */
import type { Readable, Writable } from "node:stream";
import { buildManifest, writeManifest, type GeneratedBundle } from "./manifest.ts";
import { Protocol2Server } from "./transport.ts";
import type { ComputeInstance, ComputeProviderSpec } from "./types.ts";

export interface ComputeProviderApp<TConfig, TInstance extends ComputeInstance> {
  readonly spec: ComputeProviderSpec<TConfig, TInstance>;
  manifest(): GeneratedBundle;
  writeManifest(dir: string): GeneratedBundle;
  serve(input?: Readable, output?: Writable): Promise<void>;
  /**
   * Standard CLI entrypoint for compiled provider binaries:
   * - `<exe> manifest <dir>` writes `manifest.json` and `schemas.json` and exits 0.
   * - `<exe>` serves Forge bundle host protocol 2 on stdin/stdout.
   */
  runMain(argv?: string[]): Promise<void>;
}

export function defineComputeProvider<
  TConfig = Record<string, unknown>,
  TInstance extends ComputeInstance = ComputeInstance,
>(spec: ComputeProviderSpec<TConfig, TInstance>): ComputeProviderApp<TConfig, TInstance> {
  // Eagerly validate kind name, verb pairing, and JSON pointers at definition time.
  buildManifest(spec);

  return {
    spec,
    manifest(): GeneratedBundle {
      return buildManifest(spec);
    },
    writeManifest(dir: string): GeneratedBundle {
      return writeManifest(dir, spec);
    },
    async serve(input: Readable = process.stdin, output: Writable = process.stdout): Promise<void> {
      const server = new Protocol2Server(spec, input, output);
      await server.run();
    },
    async runMain(argv: string[] = process.argv.slice(2)): Promise<void> {
      if (argv[0] === "manifest") {
        const dir = argv[1];
        if (!dir) {
          process.stderr.write(`usage: ${spec.package?.bundle ?? `sw-kind-${spec.kind}`} manifest <dir>\n`);
          process.exit(2);
        }
        writeManifest(dir, spec);
        return;
      }
      await this.serve(process.stdin, process.stdout);
    },
  };
}
