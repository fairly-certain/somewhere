#!/usr/bin/env bun
import { createVpnGcpProvider } from "./provider.ts";

const app = createVpnGcpProvider();
await app.runMain();
