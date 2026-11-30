import { createGcpProvider } from "../src/provider.ts";

await createGcpProvider({ base: "https://127.0.0.1:47103" }).runMain();
