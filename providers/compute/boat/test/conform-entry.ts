import { createBoatProvider } from "../src/provider.ts";

await createBoatProvider({ base: "https://127.0.0.1:47102/api/v1" }).runMain();
