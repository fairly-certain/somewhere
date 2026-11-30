"""Run in a guest: forge exec MACHINE -- python3 - < cli/scripts/verify-agent-tools.py."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b'<!doctype html><title>Forge MCP check</title><body>Forge MCP check'
                         b'<script>console.log("forge-mcp-console-ok");fetch("/probe")</script>')

    def log_message(self, *_args):
        pass


def verify(launcher):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen([str(launcher)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=log, start_new_session=True)
        serial = 0
        pending = b""

        def send(value):
            process.stdin.write(json.dumps(value).encode() + b"\n")
            process.stdin.flush()

        def request(method, params):
            nonlocal serial, pending
            serial += 1
            send({"jsonrpc": "2.0", "id": serial, "method": method, "params": params})
            deadline = time.monotonic() + 90
            while True:
                if b"\n" not in pending:
                    timeout = max(0, deadline - time.monotonic())
                    if not select.select([process.stdout], [], [], timeout)[0]:
                        raise RuntimeError(f"MCP timed out: {method}")
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        raise RuntimeError(f"MCP exited during {method}; check browser availability and launcher")
                    pending += chunk
                    continue
                line, pending = pending.split(b"\n", 1)
                reply = json.loads(line)
                if reply.get("id") == serial:
                    if "error" in reply:
                        raise RuntimeError(f"MCP request failed: {method}: {reply['error']}")
                    return reply["result"]

        def call(name, args):
            result = request("tools/call", {"name": name, "arguments": args})
            if result.get("isError"):
                raise RuntimeError(f"MCP tool failed: {name}: {result}")
            return "\n".join(item.get("text", "") for item in result.get("content", []))

        try:
            info = request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                         "clientInfo": {"name": "forge-verification", "version": "1"}})
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            tools = request("tools/list", {})["tools"]
            print(f"Connected: {info['serverInfo']['version']}, {len(tools)} tools", flush=True)
            call("new_page", {"url": f"http://127.0.0.1:{server.server_port}/"})
            pages = call("list_pages", {})
            match = re.search(r"(\d+): .*http://127\.0\.0\.1:", pages)
            if not match:
                raise RuntimeError("test page missing from browser")
            page = {"pageId": int(match[1])}
            console = call("list_console_messages", page)
            network = call("list_network_requests", page)
            if "forge-mcp-console-ok" not in console or "/probe" not in network:
                raise RuntimeError("console or fetch event missing from local test page")
            call("performance_start_trace", {**page, "reload": True, "autoStop": False})
            time.sleep(1)
            trace = call("performance_stop_trace", page)
            if "trace" not in trace.lower():
                raise RuntimeError("performance tool returned no trace")
            print("PASS: navigation, console, network, performance trace", flush=True)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    verify(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home() / ".local/bin/forge-chrome-devtools-mcp")
