/**
 * Conformance entry point for the Blaxel compute provider against a local mock server
 * or live `SW_BLAXEL_API_BASE` / `SW_BLAXEL_RUN_BASE` endpoints.
 */
import { createBlaxelProvider } from "../src/provider.ts";

await createBlaxelProvider({
  apiBase: process.env.SW_BLAXEL_API_BASE ?? "https://127.0.0.1:47121/v0",
  runBase: process.env.SW_BLAXEL_RUN_BASE ?? "https://127.0.0.1:47121/run",
}).runMain();
