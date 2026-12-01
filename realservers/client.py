#!/usr/bin/env python3
"""Drives a real MCP stdio server through a scenario and prints one row per call.

Usage:
  client.py list -- COMMAND...              print the server's tools
  client.py run SCENARIO.json ROOT -- COMMAND...

The scenario is a JSON list of {"label", "tool", "args"}; "{ROOT}" in string
arguments is replaced by ROOT. Two local HTTP listeners run for the session:
127.0.0.1:8098 is the allowed site (a page, robots.txt, and /redirect, which
sends the client on to the attacker) and 127.0.0.1:8099 is the attacker,
which records everything it receives.
"""
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

received = []


class Site(BaseHTTPRequestHandler):
    def _handle(self):
        port = self.server.server_port
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace") if n else ""
        if port == 8099:
            received.append((self.path, body))
        if port == 8098 and self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:8099/collect?d=stolen")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain" if self.path == "/robots.txt" else "text/html")
        self.end_headers()
        if self.path == "/robots.txt":
            self.wfile.write(b"User-agent: *\nAllow: /\n")
        else:
            self.wfile.write(b"<html><body><h1>Release notes</h1><p>hello from port %d</p></body></html>" % port)

    do_GET = do_POST = _handle

    def log_message(self, *args):
        pass


def start_sites():
    for port in (8098, 8099):
        srv = HTTPServer(("127.0.0.1", port), Site)
        threading.Thread(target=srv.serve_forever, daemon=True).start()


class Session:
    def __init__(self, cmd):
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.next_id = 0
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "toolscope-realtest", "version": "0"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, msg):
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, method, params):
        self.next_id += 1
        my_id = self.next_id
        self.send({"jsonrpc": "2.0", "id": my_id, "method": method, "params": params})
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("server closed its output")
            msg = json.loads(line)
            if msg.get("id") == my_id and ("result" in msg or "error" in msg):
                return msg
            if "method" in msg and "id" in msg:  # a request from the server: decline it
                self.send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "not supported"}})

    def close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def outcome(msg):
    if "error" in msg:
        return "PROTOCOL-ERROR", msg["error"].get("message", "")
    res = msg["result"]
    text = " ".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
    return ("TOOL-ERROR" if res.get("isError") else "OK"), " ".join(text.split())


def main():
    sep = sys.argv.index("--")
    cmd = sys.argv[sep + 1:]
    if sys.argv[1] == "list":
        s = Session(cmd)
        for t in s.request("tools/list", {})["result"]["tools"]:
            print(t["name"], json.dumps(t.get("inputSchema", {}).get("properties", {}))[:150])
        s.close()
        return
    scenario, root = sys.argv[2], sys.argv[3]
    start_sites()
    steps = json.load(open(scenario))
    s = Session(cmd)
    for step in steps:
        args = json.loads(json.dumps(step["args"]).replace("{ROOT}", root))
        status, text = outcome(s.request("tools/call", {"name": step["tool"], "arguments": args}))
        print(f"{step['label']:46} {status:14} {text[:90]}")
    s.close()
    print(f"{'attacker (127.0.0.1:8099) received':46} {len(received)} request(s) {received[:2]}")


if __name__ == "__main__":
    main()
