import { createFlyMachinesProvider } from "../src/provider.ts";

declare const SW_FLY_MOCK_BASE: string;
await createFlyMachinesProvider(SW_FLY_MOCK_BASE).runMain();
