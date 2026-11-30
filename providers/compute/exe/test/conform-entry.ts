import { createExeProvider } from "../src/provider.ts";

await createExeProvider({
  base: "https://127.0.0.1:47114",
}).runMain();
