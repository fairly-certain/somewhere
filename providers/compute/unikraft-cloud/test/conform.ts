/**
 * Conformance entry point for the Unikraft Cloud compute provider against a local mock
 * server or live `SW_UNIKRAFT_API_BASE` endpoint.
 */
import { createUnikraftCloudProvider } from "../src/provider.ts";

await createUnikraftCloudProvider({
  base: process.env.SW_UNIKRAFT_API_BASE ?? "https://127.0.0.1:47122/v1",
}).runMain();
