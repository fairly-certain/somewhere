/**
 * Self-contained conformance entrypoint for the Lima compute provider using the local
 * Unix-socket bridge and deterministic fake `LimaRunner`.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { startLimaBridge } from "../bridge/server.ts";
import { createLimaProvider } from "../src/provider.ts";
import { createFakeLimaRunner } from "./mock-lima.ts";

if (process.argv.includes("--bridge-only")) {
  const dir = mkdtempSync("/tmp/sw-lima-conform-");
  const unixSocket = process.env.SW_LIMA_SOCKET ?? join(dir, "lima-bridge.sock");
  const fake = createFakeLimaRunner(dir);
  const bridge = await startLimaBridge({ unixSocket, runner: fake.runner });
  console.log(`Lima mock conformance bridge listening on ${bridge.unixSocket}`);
  for (const sig of ["SIGINT", "SIGTERM"] as const) {
    process.once(sig, async () => {
      await bridge.close();
      rmSync(dir, { recursive: true, force: true });
      process.exit(0);
    });
  }
} else {
  await createLimaProvider().runMain();
}
