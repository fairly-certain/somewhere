import { expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { Libpod } from "../bridge/libpod.ts";
import { OUTPUT_BYTES } from "../src/protocol.ts";

const native = "1".repeat(64);
const session = "2".repeat(64);

function frame(channel: number, content: Buffer) {
  const header = Buffer.alloc(8);
  header[0] = channel;
  header.writeUInt32BE(content.length, 4);
  return Buffer.concat([header, content]);
}

test.each([false, true])("Libpod demultiplexes output and rejects a cut frame (cut: %s)", async (cut) => {
  const directory = await mkdtemp("/tmp/sw-podman-test-");
  const path = join(directory, "api.sock");
  const stdout = Buffer.alloc(OUTPUT_BYTES + 100, 0xff);
  const stderr = Buffer.from([0x00, 0xa2, 0x7f]);
  const finalFrame = frame(2, stderr);
  let removed = false;
  interface ConnState {
    req: string;
    pending: Buffer;
  }
  function sendAllAndEnd(socket: import("bun").Socket<ConnState>, payload: Buffer) {
    const written = socket.write(payload);
    if (written < payload.length) {
      socket.data.pending = payload.subarray(written);
    } else {
      socket.end();
    }
  }
  const server = Bun.listen<ConnState>({
    unix: path,
    socket: {
      open(socket) {
        socket.data = { req: "", pending: Buffer.alloc(0) };
      },
      drain(socket) {
        if (!socket.data.pending.length) return;
        const written = socket.write(socket.data.pending);
        socket.data.pending = socket.data.pending.subarray(written);
        if (!socket.data.pending.length) socket.end();
      },
      data(socket, chunk) {
        socket.data.req += chunk.toString();
        if (!socket.data.req.includes("\r\n\r\n")) return;
        const path = socket.data.req.split(" ")[1] ?? "";
        if (path.endsWith("/start")) {
          const streamPayload = Buffer.concat([
            Buffer.from("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"),
            frame(1, stdout),
            cut ? finalFrame.subarray(0, -1) : finalFrame,
          ]);
          sendAllAndEnd(socket, streamPayload);
          return;
        }
        let value: unknown;
        if (path.endsWith("/remove")) {
          removed = true;
          value = {};
        } else if (path.endsWith("/json")) {
          value = {Running: false, ExitCode: 125, ContainerID: native};
        } else {
          value = {Id: session};
        }
        const body = JSON.stringify(value);
        const status = path.endsWith("/exec") ? "201 Created" : "200 OK";
        sendAllAndEnd(
          socket,
          Buffer.from(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n${body}`),
        );
      },
    },
  });
  try {
    const result = new Libpod(path).execute(native, {
      key: "a".repeat(32), target: native, cwd: "/tmp", argv: ["true"], env: {}, timeout_ms: 1000,
    });
    if (cut) {
      await expect(result).rejects.toThrow("incomplete exec frame");
    } else {
      expect(await result).toEqual({kind: "exited", status: 125, truncated: true,
        stdout: stdout.subarray(0, OUTPUT_BYTES).toString("base64"), stderr: stderr.toString("base64")});
    }
    expect(removed).toBe(true);
  } finally {
    server.stop(true);
    await rm(directory, {force: true, recursive: true});
  }
});
