import { createDaytonaProvider } from "../src/provider.ts";

await createDaytonaProvider({
  apiBase: "https://127.0.0.1:47111/api",
  toolboxEuBase: "https://127.0.0.1:47111/toolbox",
  toolboxUsBase: "https://127.0.0.1:47111/toolbox",
}).runMain();
