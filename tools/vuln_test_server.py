#!/usr/bin/env python3
"""Deliberately vulnerable HTTP server used to verify Night Crawler's
red-team operation modules end-to-end.

This mirrors the fixture used by ``tests/redteam_integration.rs`` but runs
standalone so the full recursive agent (recon -> discovery -> red-team ->
report) can be pointed at it.

It is intentionally vulnerable and binds to the loopback interface only.

Usage:
    python3 tools/vuln_test_server.py [port]
"""

import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


HOME = (
    '<html><head><title>Test</title></head><body>'
    '<a href="/search?q=test&page=2">Search</a>'
    '<a href="/item?id=42">Item</a>'
    '<a href="/profile?id=42">Profile</a>'
    '<a href="/page?q=hello">Page</a>'
    '<a href="/setheader?v=one">Set header</a>'
    '<a href="/redirect?next=/home">Redirect</a>'
    '<form action="/login" method="post">'
    '<input name="username" value=""><input name="password" type="password" value="">'
    '</form>'
    '<script src="/app.js"></script>'
    '</body></html>'
)

APP_JS = (
    "fetch('/api/v1/users?org=');"
    "var q = location.search;"
    "document.getElementById('a').innerHTML = q;"
)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "vuln-fixture/1.0"

    def log_message(self, fmt, *args):  # noqa: A003 - silence request log
        pass

    # -- helpers ---------------------------------------------------------
    def _send(self, status, ctype, body, extra=None):
        raw = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        if extra:
            for k, v in extra:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _query(self):
        parsed = urllib.parse.urlparse(self.path)
        return parsed.path, urllib.parse.parse_qs(parsed.query)

    def _one(self, q, key, default=""):
        vals = q.get(key)
        return vals[0] if vals else default

    # -- GET -------------------------------------------------------------
    def do_GET(self):  # noqa: N802
        path, q = self._query()

        if path == "/":
            self._send(200, "text/html; charset=utf-8", HOME)
            return

        if path == "/app.js":
            self._send(200, "application/javascript", APP_JS)
            return

        if path == "/api/v1/users":
            self._send(
                200,
                "application/json",
                '[{"id":42,"email":"user42@example.com"}]',
            )
            return

        # --- SQL injection surface ---------------------------------------
        if path == "/search":
            raw = self._one(q, "q")
            if "'" in raw:
                self._send(
                    500,
                    "text/html",
                    "<html><body>Warning: mysql_fetch_array(): You have an error "
                    "in your SQL syntax near '' at line 1</body></html>",
                )
                return
            if "UNION SELECT" in raw:
                self._send(
                    200,
                    "text/html",
                    "<html><body><ul><li>alpha</li><li>beta</li>"
                    "<li>NCUNION7x9</li></ul></body></html>",
                )
                return
            if "AND 1=2" in raw:
                self._send(200, "text/html", "<html><body>No results found.</body></html>")
                return
            self._send(
                200,
                "text/html",
                "<html><body><ul><li>alpha result one</li><li>beta result two</li>"
                "<li>gamma result three</li></ul></body></html>",
            )
            return

        # --- unauthenticated object endpoint (echo only) -------------------
        if path == "/item":
            oid = self._one(q, "id")
            self._send(
                200,
                "application/json",
                '{"id":%s,"email":"user%s@example.com","name":"User %s"}'
                % (oid, oid, oid),
            )
            return

        # --- true IDOR: a different record per identifier ------------------
        if path == "/profile":
            oid = self._one(q, "id")
            owner = "alice" if oid == "42" else "bob"
            self._send(
                200,
                "application/json",
                '{"id":"%s","name":"%s","email":"%s@corp.example","phone":"+1-555-01%s"}'
                % (oid, owner, owner, oid),
            )
            return

        # --- HTML reflection (real XSS sink) -------------------------------
        if path == "/page":
            val = self._one(q, "q")
            self._send(
                200,
                "text/html; charset=utf-8",
                '<html><body><h1>Search</h1><div class="result">%s</div></body></html>'
                % val,
            )
            return

        # --- CRLF sink: value copied into a response header ----------------
        if path == "/setheader":
            val = self._one(q, "v")
            self._send(
                200,
                "text/html; charset=utf-8",
                "<html><body>ok</body></html>",
                extra=[("X-Custom", val)],
            )
            return

        # --- open redirect ---------------------------------------------------
        if path == "/redirect":
            nxt = self._one(q, "next")
            self._send(
                302,
                "text/html",
                "<html><body>Redirecting</body></html>",
                extra=[("Location", "http://evil.example.com/%s" % nxt)],
            )
            return

        self._send(404, "text/html", "<html><body>Not found</body></html>")

    # -- POST ------------------------------------------------------------
    def do_POST(self):  # noqa: N802
        path, _q = self._query()
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        fields = urllib.parse.parse_qs(body)

        if path == "/login":
            user = (fields.get("username") or [""])[0]
            if user.startswith("nc-no-such-user"):
                self._send(401, "text/html", "<html><body>No such user</body></html>")
            else:
                self._send(401, "text/html", "<html><body>Invalid credentials</body></html>")
            return

        self._send(404, "text/html", "<html><body>Not found</body></html>")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("vulnerable fixture listening on http://127.0.0.1:%d" % port, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
