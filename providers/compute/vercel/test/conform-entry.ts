import { createVercelProvider } from "../src/provider.ts";

await createVercelProvider({ base: "https://127.0.0.1:47112" }).runMain();
