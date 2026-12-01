#!/usr/bin/env bun
import { createCloudflareTunnelProvider } from "./provider.ts";

const app = createCloudflareTunnelProvider();
await app.runMain();
