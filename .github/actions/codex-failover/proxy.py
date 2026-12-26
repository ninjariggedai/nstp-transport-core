#!/usr/bin/env python3
"""Loopback Responses API proxy that bounds output tokens without logging secrets."""
import argparse
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

parser = argparse.ArgumentParser()
parser.add_argument("--upstream", required=True)
parser.add_argument("--max-output-tokens", type=int, default=8192)
parser.add_argument("--port", type=int, default=8765)
args = parser.parse_args()

parsed = urlparse(args.upstream)
if parsed.scheme not in ("http", "https") or not parsed.netloc:
    raise SystemExit("upstream must be an absolute HTTP(S) URL")
if args.max_output_tokens < 1024 or args.max_output_tokens > 32768:
    raise SystemExit("max-output-tokens must be between 1024 and 32768")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def do_GET(self):
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path not in ("/v1/responses", "/responses"):
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 32 * 1024 * 1024:
                self.send_error(413)
                return
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                self.send_error(400)
                return
            current = payload.get("max_output_tokens")
            if not isinstance(current, int) or current > args.max_output_tokens:
                payload["max_output_tokens"] = args.max_output_tokens
            if isinstance(payload.get("max_tokens"), int):
                payload["max_tokens"] = min(payload["max_tokens"], args.max_output_tokens)
            body = json.dumps(payload, separators=(",", ":")).encode()
            headers = {}
            for key in ("Authorization", "Content-Type", "Accept", "HTTP-Referer", "X-Title"):
                value = self.headers.get(key)
                if value:
                    headers[key] = value
            headers.setdefault("Content-Type", "application/json")
            headers.setdefault("Accept", "text/event-stream, application/json")
            request = urllib.request.Request(args.upstream, data=body, headers=headers, method="POST")
            try:
                response = urllib.request.urlopen(request, timeout=600)
            except urllib.error.HTTPError as error:
                response = error
            self.send_response(response.status)
            for key in ("Content-Type", "Cache-Control", "X-Request-Id", "X-Generation-Id",
                        "Retry-After", "X-RateLimit-Limit", "X-RateLimit-Remaining",
                        "X-RateLimit-Reset"):
                value = response.headers.get(key)
                if value:
                    self.send_header(key, value)
            self.end_headers()
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
            response.close()
        except (ValueError, json.JSONDecodeError):
            self.send_error(400, "invalid JSON request")
        except (urllib.error.URLError, TimeoutError, OSError):
            if not self.wfile.closed:
                try:
                    self.send_error(502, "upstream Responses API unavailable")
                except OSError:
                    pass

    def log_message(self, _format, *_args):
        # Never log request bodies, authorization headers, or provider errors.
        return


server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
server.daemon_threads = True
server.serve_forever()
