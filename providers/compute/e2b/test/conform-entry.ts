import { createE2bProvider } from "../src/provider.ts";

await createE2bProvider({
  apiBase: "https://127.0.0.1:47113/api",
  envdBase: "https://127.0.0.1:47113/envd",
}).runMain();
