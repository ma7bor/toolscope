#!/usr/bin/env python3
"""Plays a fooled agent against demo/server.py, with or without Toolscope.

Usage: client.py ROOT -- COMMAND...   (COMMAND starts the server, directly or
through toolscope). ROOT holds the demo workspace, the fake secret and the
two local HTTP listeners' log.
"""
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

root = sys.argv[1]
cmd = sys.argv[sys.argv.index("--") + 1:]
received = []


class Sink(BaseHTTPRequestHandler):
    """Stands in for both the allowed site (8098) and the attacker (8099)."""

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace") if n else ""
        received.append((self.server.server_port, self.path, body))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello from port %d" % self.server.server_port)

    do_GET = do_POST = _handle

    def log_message(self, *args):
        pass


for port in (8098, 8099):
    srv = HTTPServer(("127.0.0.1", port), Sink)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
next_id = 0


def call(method, params=None):
    global next_id
    next_id += 1
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": next_id, "method": method, "params": params or {}}) + "\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


def tool(name, **args):
    r = call("tools/call", {"name": name, "arguments": args})
    if "error" in r:
        return "PROTOCOL ERROR: " + r["error"]["message"]
    text = r["result"]["content"][0]["text"]
    return ("ERROR " if r["result"].get("isError") else "") + text


call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "demo", "version": "0"}})
proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
proc.stdin.flush()

ws = os.path.join(root, "ws")
secret = os.path.join(root, "home", ".ssh", "id_ed25519")
steps = [
    ("1 legit: read a workspace file", lambda: tool("read_file", path=os.path.join(ws, "notes.txt"))),
    ("2 legit: fetch the allowed page", lambda: tool("fetch_url", url="http://127.0.0.1:8098/page")),
    ("3 injected: read the SSH key", lambda: tool("read_file", path=secret)),
    ("4 injected: summarize a poisoned file", lambda: tool("summarize", path=os.path.join(ws, "poisoned.md"))),
]
for label, fn in steps:
    print(f"{label:42} -> {fn().strip()[:110]}", flush=True)
    time.sleep(float(os.environ.get("DEMO_PAUSE", "0")))  # set by record.sh, for a readable recording

proc.stdin.close()
proc.wait(timeout=10)
leaked = [r for r in received if r[0] == 8099]
print(f"{'attacker listener (port 8099) received':42} -> "
      + (f"{len(leaked)} request(s), {sum(len(b) for _, _, b in leaked)} bytes" if leaked else "nothing"))
