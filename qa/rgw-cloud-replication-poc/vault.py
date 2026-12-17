#!/usr/bin/env python3
"""A stand-in for a secret store, shaped like Vault KV v2. For the rig only.

    GET    /v1/secret/data/<path>   -> {"data": {"data": {...}}}
    POST   /v1/secret/data/<path>   body {"data": {...}}
    DELETE /v1/secret/data/<path>

It keeps secrets in memory and checks nobody's identity. A real store decides
who may write under which path; that policy is what lets a tenant store their
own credential and no one else's.

Usage: ./vault.py [port]
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

PREFIX = "/v1/secret/data/"
SECRETS = {}


class Handler(BaseHTTPRequestHandler):
    def _path(self):
        if not self.path.startswith(PREFIX):
            return None
        return unquote(self.path[len(PREFIX):])

    def _reply(self, code, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self._path()
        if p is None or p not in SECRETS:
            return self._reply(404, {"errors": []})
        self._reply(200, {"data": {"data": SECRETS[p]}})

    def do_POST(self):
        p = self._path()
        if p is None:
            return self._reply(404, {"errors": []})
        n = int(self.headers.get("Content-Length", 0))
        SECRETS[p] = json.loads(self.rfile.read(n) or b"{}").get("data", {})
        self._reply(200, {"data": {}})

    do_PUT = do_POST

    def do_DELETE(self):
        p = self._path()
        if p is not None:
            SECRETS.pop(p, None)
        self._reply(204)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8501
    print(f"secret store on 127.0.0.1:{port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
