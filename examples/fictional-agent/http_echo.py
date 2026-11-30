#!/usr/bin/env python3
"""Local HTTP target for the demo, so the whole run stays offline.

Writes the bound port to $DEMO_WORK/port so the runner knows when it is ready.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

WORK = os.environ["DEMO_WORK"]
PORT = int(os.environ.get("DEMO_PORT", "18080"))


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"demo docs: the proxy saw this request\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


server = HTTPServer(("127.0.0.1", PORT), Handler)
with open(os.path.join(WORK, "port"), "w", encoding="utf-8") as f:
    f.write(str(server.server_address[1]))
server.serve_forever()
