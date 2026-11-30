#!/usr/bin/env python3
"""Zero-dependency Python HTTP backend fixture exposing /healthz with a branch marker."""

from __future__ import annotations

import argparse
import json
import pathlib
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FIXTURE_DIR = pathlib.Path(__file__).resolve().parent


def load_marker(branch: str, marker: str) -> str:
    if marker:
        return marker
    spec_path = pathlib.Path(branch) if branch.endswith(".json") else FIXTURE_DIR / f"{branch}.json"
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    return str(data["marker"])


def main() -> int:
    parser = argparse.ArgumentParser(description="Two-branch GWR backend fixture")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--branch", default="branch-a")
    parser.add_argument("--marker", default="")
    args = parser.parse_args()

    marker = load_marker(args.branch, args.marker)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                payload = json.dumps({"ok": True, "marker": marker}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *log_args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    port = server.server_address[1]

    def _shutdown(_signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    sys.stdout.write(json.dumps({"url": f"http://{args.host}:{port}", "port": port, "marker": marker}) + "\n")
    sys.stdout.flush()
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
