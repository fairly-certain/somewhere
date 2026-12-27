// Runs inside a Somewhere machine: WebSocket connections on a loopback-forwarded port, one `pi-env serve` each.
// Somewhere's port forwards carry HTTP and WebSockets on every provider, raw TCP only on some. No dependencies: the
// machine may have none. It listens on every interface, as edge-hosted providers' forwards need, so the path is a secret:
// whoever has it runs commands as this user. It is read from a file once, which is then gone. One bridge serves one Pi,
// and ends by itself when that Pi is away for a quarter of an hour.
import { spawn } from "node:child_process";
import { createHash, timingSafeEqual } from "node:crypto";
import { readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";

const [, , port, piEnv, secretFile] = process.argv;
const secret = readFileSync(secretFile, "utf8").trim();
rmSync(secretFile);
if (secret.length < 32) throw new Error("bridge: no secret");
const hash = (text) => createHash("sha256").update(text).digest();
const MAX_FRAME = 64 * 1024 * 1024;
const IDLE_MS = 15 * 60_000;

/** The open streams, and when one last ended or a request came. */
let open = 0;
let used = Date.now();
setInterval(() => {
	if (open === 0 && Date.now() - used > IDLE_MS) process.exit(0);
}, 30_000);

/** One WebSocket frame, unmasked, as a server sends it. */
function frame(opcode, payload) {
	const size = payload.length;
	const head = size < 126 ? Buffer.alloc(2) : size < 65536 ? Buffer.alloc(4) : Buffer.alloc(10);
	head[0] = 0x80 | opcode;
	if (size < 126) head[1] = size;
	else if (size < 65536) {
		head[1] = 126;
		head.writeUInt16BE(size, 2);
	} else {
		head[1] = 127;
		head.writeBigUInt64BE(BigInt(size), 2);
	}
	return [head, payload];
}

/** The address without its query: a forward may add one (`?_generation=1`). */
const pathOf = (request) => (request.url ?? "").split("?")[0];

const server = createServer((request, response) => {
	used = Date.now();
	response.writeHead(pathOf(request) === "/health" ? 200 : 404).end();
});

server.on("upgrade", (request, socket, first) => {
	const [, given = "", token = ""] = pathOf(request).split("/");
	const key = request.headers["sec-websocket-key"];
	if (!timingSafeEqual(hash(given), hash(secret)) || !/^[0-9a-f]+$/.test(token) || key === undefined)
		return socket.end("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
	const accept = createHash("sha1").update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
	socket.write(
		`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
	);
	socket.setNoDelay(true);
	open += 1;
	socket.on("close", () => {
		open -= 1;
		used = Date.now();
	});
	const child = spawn(piEnv, ["serve", "--token", token], {
		cwd: process.env.HOME,
		stdio: ["pipe", "pipe", "ignore"],
	});
	const send = (opcode, payload) => {
		if (socket.writable) for (const part of frame(opcode, payload)) socket.write(part);
	};
	child.stdout.on("data", (chunk) => {
		send(2, chunk);
		if (socket.writableNeedDrain) {
			child.stdout.pause();
			socket.once("drain", () => child.stdout.resume());
		}
	});
	child.on("error", () => socket.destroy());
	child.on("exit", () => {
		send(8, Buffer.alloc(0));
		socket.end();
	});
	child.stdin.on("error", () => {});
	// A pi-env whose stdin ended detaches its kept terminals and exits.
	socket.on("close", () => child.stdin.end());
	socket.on("error", () => socket.destroy());
	const beat = setInterval(() => send(9, Buffer.alloc(0)), 20_000);
	socket.on("close", () => clearInterval(beat));

	let pending = Buffer.alloc(0);
	const read = (chunk) => {
		pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);
		for (;;) {
			if (pending.length < 2) return;
			const opcode = pending[0] & 0x0f;
			let size = pending[1] & 0x7f;
			let at = 2;
			if (size === 126) {
				if (pending.length < 4) return;
				size = pending.readUInt16BE(2);
				at = 4;
			} else if (size === 127) {
				if (pending.length < 10) return;
				size = Number(pending.readBigUInt64BE(2));
				at = 10;
			}
			// A client masks every frame (RFC 6455).
			if ((pending[1] & 0x80) === 0 || size > MAX_FRAME) return void socket.destroy();
			if (pending.length < at + 4 + size) return;
			const mask = pending.subarray(at, at + 4);
			const payload = Buffer.from(pending.subarray(at + 4, at + 4 + size));
			for (let i = 0; i < size; i++) payload[i] ^= mask[i & 3];
			pending = pending.subarray(at + 4 + size);
			// 0, 1 and 2 carry bytes (a stream: a fragment is no different), 9 asks for a pong, 8 closes.
			if (opcode <= 2) child.stdin.write(payload);
			else if (opcode === 9) send(10, payload);
			else if (opcode === 8) return void socket.end();
		}
	};
	socket.on("data", read);
	if (first.length > 0) read(first);
});

server.listen(Number(port), "0.0.0.0", () => console.log(`bridge: listening on ${port}`));
