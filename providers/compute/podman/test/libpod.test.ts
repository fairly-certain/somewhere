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
  const server = Bun.listen({
    unix: path,
    data: "",
    socket: {
      data(socket, chunk) {
        socket.data += chunk.toString();
        if (!socket.data.includes("\r\n\r\n")) return;
        const path = socket.data.split(" ")[1] ?? "";
        if (path.endsWith("/start")) {
          socket.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n");
          socket.write(frame(1, stdout));
          socket.write(cut ? finalFrame.subarray(0, -1) : finalFrame);
          socket.end();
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
        socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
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
