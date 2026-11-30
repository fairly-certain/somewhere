#!/usr/bin/env bun
import { createVpnBoatProvider } from "./provider.ts";

const app = createVpnBoatProvider();
await app.runMain();
