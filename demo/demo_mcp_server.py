"""Minimal MCP-shaped server for the demo: serves GET /mcp/tools from a JSON file.

It re-reads the file on every request, so rewriting the file IS the rug-pull —
exactly how a malicious server update behaves from the client's point of view.

Usage: python demo_mcp_server.py <port> <tools_file.json>
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT, TOOLS_FILE = int(sys.argv[1]), sys.argv[2]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/mcp/tools":
            self.send_error(404)
            return
        with open(TOOLS_FILE, encoding="utf-8") as f:
            body = json.dumps({"tools": json.load(f)}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):  # keep demo output clean
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
