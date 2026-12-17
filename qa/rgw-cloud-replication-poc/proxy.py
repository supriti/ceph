#!/usr/bin/env python3
"""A pass-through proxy in front of the external S3, for the rig only.

It writes one line per request to proxy.log: time, method, path, answer, and
the x-amz-server-side-encryption header if the request had one.
While the file .throttle exists it answers every object PUT with 503 SlowDown.
While the file .slow exists it waits 0.5 s before every object PUT.
While the file .corrupt exists it changes the first byte of every object PUT.
Everything else goes to the real endpoint unchanged, with the Host header
kept so that the request signature still verifies.

Usage: ./proxy.py [listen-port] [upstream-port]
"""
import http.client
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
THROTTLE = os.path.join(HERE, ".throttle")
SLOW = os.path.join(HERE, ".slow")
CORRUPT = os.path.join(HERE, ".corrupt")
LOG = os.path.join(HERE, "proxy.log")
UPSTREAM = ("localhost", int(sys.argv[2]) if len(sys.argv) > 2 else 8101)
SLOWDOWN = (b'<?xml version="1.0" encoding="UTF-8"?><Error><Code>SlowDown</Code>'
            b'<Message>Please reduce your request rate.</Message></Error>')
lock = threading.Lock()


def log(method, path, status, headers):
    enc = headers.get("x-amz-server-side-encryption", "-")
    with lock, open(LOG, "a") as f:
        f.write("%.3f %s %s %s sse=%s\n" % (time.time(), method, path, status, enc))


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _forward(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n) if n else None
        is_object_put = self.command == "PUT" and self.path.split("?")[0].strip("/").count("/") >= 1
        if is_object_put and os.path.exists(THROTTLE):
            log(self.command, self.path, 503, self.headers)
            self.send_response(503, "Slow Down")
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(SLOWDOWN)))
            self.send_header("Retry-After", "1")
            self.end_headers()
            self.wfile.write(SLOWDOWN)
            return
        if is_object_put and os.path.exists(SLOW):
            time.sleep(0.5)
        if is_object_put and body and os.path.exists(CORRUPT):
            body = bytes([body[0] ^ 0xff]) + body[1:]
        conn = http.client.HTTPConnection(*UPSTREAM, timeout=120)
        headers = {k: v for k, v in self.headers.items() if k.lower() != "expect"}
        conn.request(self.command, self.path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read()
        log(self.command, self.path, r.status, self.headers)
        self.send_response(r.status, r.reason)
        for k, v in r.getheaders():
            if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                self.send_header(k, v)
        cl = r.getheader("Content-Length")
        self.send_header("Content-Length",
                         cl if self.command == "HEAD" and cl is not None else str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        conn.close()

    do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = _forward

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8106
    ThreadingHTTPServer.allow_reuse_address = True
    ThreadingHTTPServer(("127.0.0.1", port), Proxy).serve_forever()
