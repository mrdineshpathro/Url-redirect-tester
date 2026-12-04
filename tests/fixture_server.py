#!/usr/bin/env python3
"""Shared fixture HTTP server for tests (and manual smoke runs).

Simulates an app you own on 127.0.0.1 (ephemeral port when created via
make_server()). NOT part of the shipped tool.

Endpoints:
  /login      reflects any query value containing the marker host (302)
  /ok         200 with the marker only in the BODY (must never be a finding)
  /meta       200 with a meta-refresh body (body-scan indicator only)
  /loop       302 to same host (not a finding)
  /noloc      302 without Location (informational)
  /crlf       302 with encoded CRLF appended to the reflected Location
  /auth       200 only when X-Test-Auth matches, else 401
  /throttle   always 429 (adaptive-backoff / stop-on-throttle tests)
  /robots.txt /sitemap.xml   for --from-sitemap tests (includes an
              off-host URL that MUST be filtered out)
  /dashboard  200
"""
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MARKER_HOST = "redirect-check.invalid"
AUTH_TOKEN = "SUP3RS3CRET-TOKEN"


class FixtureState:
    """Records every request the fixture receives (for assertions)."""

    def __init__(self):
        self.requests = []
        self.lock = threading.Lock()

    def log(self, entry):
        with self.lock:
            self.requests.append(entry)

    def snapshot(self):
        with self.lock:
            return list(self.requests)


STATE = FixtureState()


class Handler(BaseHTTPRequestHandler):
    state = STATE

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        self.state.log({"path": parsed.path, "full": self.path,
                        "headers": dict(self.headers)})

        if parsed.path == "/login":
            reflected = None
            for values in query.values():
                for v in values:
                    if MARKER_HOST in v:
                        reflected = v
                        break
                if reflected:
                    break
            self._send(302, location=reflected or "/dashboard")
        elif parsed.path == "/ok":
            body = ("OK page. Marker only in body: "
                    f"https://{MARKER_HOST}/probe").encode()
            self._send(200, body=body, ctype="text/plain")
        elif parsed.path == "/meta":
            body = (
                '<html><head><meta http-equiv="refresh" '
                f'content="0;url=https://{MARKER_HOST}/probe"></head>'
                "<body>meta refresh page</body></html>"
            ).encode()
            self._send(200, body=body, ctype="text/html")
        elif parsed.path == "/loop":
            self._send(302, location="/login?next=/home")
        elif parsed.path == "/noloc":
            self._send(302)
        elif parsed.path == "/crlf":
            nxt = query.get("next", [""])[0]
            base = nxt or f"https://{MARKER_HOST}/probe"
            self._send(302, location=base + "%0d%0aX-Injected:%20yes")
        elif parsed.path == "/auth":
            if self.headers.get("X-Test-Auth") == AUTH_TOKEN:
                self._send(200, body=b"authed")
            else:
                self._send(401, body=b"nope")
        elif parsed.path == "/robots.txt":
            port = self.server.server_address[1]
            body = (f"User-agent: *\nDisallow:\n"
                    f"Sitemap: http://127.0.0.1:{port}/sitemap.xml\n").encode()
            self._send(200, body=body, ctype="text/plain")
        elif parsed.path == "/sitemap.xml":
            port = self.server.server_address[1]
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                f"<url><loc>http://127.0.0.1:{port}/ok</loc></url>"
                f"<url><loc>http://127.0.0.1:{port}/loop</loc></url>"
                "<url><loc>http://evil.example.com/should-be-filtered</loc></url>"
                "</urlset>"
            ).encode()
            self._send(200, body=body, ctype="application/xml")
        elif parsed.path == "/throttle":
            self._send(429, body=b"slow down")  # Phase 6.4 backoff testing
        elif parsed.path == "/dashboard":
            self._send(200, body=b"dashboard")
        else:
            self._send(404)

    def _send(self, code, body=None, ctype=None, location=None):
        self.send_response(code)
        if location is not None:
            self.send_header("Location", location)
        if ctype:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body or b"")))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, fmt, *args):  # keep test output clean
        pass


def make_server(host="127.0.0.1", port=0):
    """Start the fixture server in a daemon thread; return the server."""
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"[fixture] listening on 127.0.0.1:{port}", flush=True)
    server.serve_forever()