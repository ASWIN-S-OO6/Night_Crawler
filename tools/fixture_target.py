#!/usr/bin/env python3
"""A deliberately vulnerable loopback HTTP target for the end-to-end harness.

The end-to-end harness has to produce **findings**, not just a clean scan.
A run against a dead port yields an empty register, and every report-quality
check that depends on a finding — the adjudication, the attack paths, the
drill-down payload — silently degenerates into "there is nothing to check".
A green verifier over an empty target is not evidence.

This server mirrors the fixture the Rust integration tests use
(``tests/redteam_integration.rs``), so the same differential probes that are
unit-tested against it are exercised end to end here:

===========================  ==========================================
Route                        Behaviour
===========================  ==========================================
``/search?q=``               SQL injection sink: a quote produces a
                             database error, ``UNION SELECT`` appends a
                             marker, ``AND 1=2`` empties the result set
``/item?id=``                object endpoint served without any
                             authentication
``/profile?id=``             a *different* record per identifier — the
                             true-IDOR positive control
``/page?q=``                 HTML reflection — the XSS sink
``/setheader?v=``            the value is copied into a response header
                             (the CRLF sink)
``/redirect?next=``          open redirect
``/ssti?view=``              the value is rendered through a tiny
                             template engine that evaluates ``{{7*N}}``
``/static?v=``               a static page that merely *contains* the
                             digits of a classic marker — the negative
                             control that must NOT be reported
``/login`` (POST)            different answer for a known versus an
                             unknown username
===========================  ==========================================

It binds to loopback only and serves no real data. It exists so the
harness can prove that the agent finds, adjudicates and reports what it
actually found.

Usage::

    python3 tools/fixture_target.py [port]
"""

import http.server
import json
import os
import re
import socketserver
import sys
import threading
import urllib.parse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8766

# The NSE positive control.
#
# The nmap script `http-vuln-cve2015-1635` reports VULNERABLE when the
# server answers an over-long `Range` request with HTTP 416, a body that
# contains "Requested Range Not Satisfiable", and a `Server` header that
# names Microsoft. The engine's NSE verdict → finding promotion needs a
# script that actually says "VULNERABLE" to be exercised end to end, and
# the main fixture is deliberately clean. This mode is that control: it
# is started on demand, never by the end-to-end harness, so the harness's
# expected findings do not move.
NSE_MODE = len(sys.argv) > 2 and sys.argv[2] == "nse-vulnerable"

# The CDN-edge control.
#
# A target behind a content delivery network answers with the edge's
# headers, and the engine has to recognise that from the response alone —
# an address in a CDN's network is not evidence, the headers are. This
# mode publishes the Cloudflare markers on every response so the edge
# detection, the scenario delegation and the origin hunt can be exercised
# against a live target. It is started on demand, never by the end-to-end
# harness, so the harness's expected findings do not move.
CDN_MODE = len(sys.argv) > 2 and sys.argv[2] == "cdn-edge"

# The number of requests the fixture actually received. The harness reads it
# back to prove the engine's egress accounting matches the wire.
STATE = {"requests": 0}
LOCK = threading.Lock()

INDEX = """<html><head><title>Fixture</title></head><body>
<a href="/search?q=test&page=2">Search</a>
<a href="/item?id=42">Item</a>
<a href="/profile?id=42">Profile</a>
<a href="/page?q=hello">Page</a>
<a href="/setheader?v=one">Set header</a>
<a href="/redirect?next=/home">Redirect</a>
<a href="/ssti?view=home">SSTI</a>
<a href="/static?v=1">Static</a>
<form action="/login" method="post">
<input name="username" value=""><input name="password" type="password" value="">
</form>
<script src="/app.js"></script>
</body></html>"""

APP_JS = (
    "fetch('/api/v1/users?org=');"
    "var q = location.search;"
    "document.getElementById('a').innerHTML = q;"
)

ARITH = re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}")


def evaluate_template(text):
    """Evaluate ``{{N*M}}`` and leave everything else untouched.

    This is the positive control for the SSTI detector: the arithmetic is
    really performed, so the output differs from the baseline in a way the
    differential probe can see.
    """
    return ARITH.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), text)


class Handler(http.server.BaseHTTPRequestHandler):
    # HTTP/1.0 closes the connection after every response, so one accepted
    # connection is exactly one request — the same accounting invariant the
    # Rust fixture relies on.
    protocol_version = "HTTP/1.0"
    server_version = "nc-fixture/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # noqa: A003 - stdlib signature
        pass

    def version_string(self):
        # The NSE control has to look like the stack the script probes
        # for, because the script's verdict depends on the server banner.
        if NSE_MODE:
            return "Microsoft-IIS/10.0"
        return self.server_version

    # -- helpers ---------------------------------------------------------
    def _send(self, status, ctype, body, extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        head = "HTTP/1.1 %d %s\r\n" % (status, self.reason(status))
        head += "Content-Type: %s\r\n" % ctype
        head += "Content-Length: %d\r\n" % len(body)
        # The NSE control needs a server banner: the script's verdict
        # depends on the `Server` header naming Microsoft. The normal
        # fixture is left byte-identical so the harness's expected
        # behaviour does not move.
        if NSE_MODE:
            head += "Server: %s\r\n" % self.version_string()
        if CDN_MODE:
            # The edge's own markers. The engine must recognise the edge
            # from these and not from the address it answered on.
            head += "Server: cloudflare\r\n"
            head += "CF-RAY: 8a1b2c3d4e5f6789-LHR\r\n"
            head += "CF-Cache-Status: DYNAMIC\r\n"
        head += "Connection: close\r\n"
        if extra:
            head += extra + "\r\n"
        head += "\r\n"
        try:
            self.wfile.write(head.encode("utf-8", "replace") + body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    @staticmethod
    def reason(status):
        return {
            200: "OK",
            302: "Found",
            401: "Unauthorized",
            404: "Not Found",
            416: "Requested Range Not Satisfiable",
            500: "Internal Server Error",
        }.get(status, "OK")

    def _query(self):
        parsed = urllib.parse.urlparse(self.path)
        return parsed.path, urllib.parse.parse_qs(parsed.query)

    def _one(self, query, key):
        vals = query.get(key) or []
        return vals[0] if vals else ""

    # -- routing ---------------------------------------------------------
    def do_GET(self):  # noqa: N802 - stdlib signature
        with LOCK:
            STATE["requests"] += 1
        path, query = self._query()

        # The NSE positive control answers every request the way the
        # vulnerable stack does, so the nmap script reaches its VULNERABLE
        # verdict and the engine's promotion path is exercised for real.
        if NSE_MODE:
            return self._send(
                416,
                "text/html; charset=utf-8",
                "<html><body><h1>416 Requested Range Not Satisfiable</h1></body></html>",
            )

        if path == "/":
            return self._send(200, "text/html; charset=utf-8", INDEX)
        if path == "/app.js":
            return self._send(200, "application/javascript", APP_JS)
        if path == "/api/v1/users":
            return self._send(
                200,
                "application/json",
                '[{"id":42,"email":"user42@example.com"}]',
            )
        if path == "/__stats":
            with LOCK:
                body = json.dumps({"requests": STATE["requests"]})
            return self._send(200, "application/json", body)

        # --- SQL injection sink -------------------------------------------
        if path == "/search":
            q = self._one(query, "q")
            if "'" in q:
                return self._send(
                    500,
                    "text/html",
                    "<html><body>Warning: mysql_fetch_array(): You have an error "
                    "in your SQL syntax near '' at line 1</body></html>",
                )
            if "UNION SELECT" in q:
                return self._send(
                    200,
                    "text/html",
                    "<html><body><ul><li>alpha</li><li>beta</li>"
                    "<li>NCUNION7x9</li></ul></body></html>",
                )
            if "AND 1=2" in q:
                return self._send(
                    200, "text/html", "<html><body>No results found.</body></html>"
                )
            return self._send(
                200,
                "text/html",
                "<html><body><ul><li>alpha result one</li>"
                "<li>beta result two</li><li>gamma result three</li></ul></body></html>",
            )

        # --- unauthenticated object endpoint --------------------------------
        if path == "/item":
            ident = self._one(query, "id")
            return self._send(
                200,
                "application/json",
                '{"id":%s,"email":"user%s@example.com","name":"User %s"}'
                % (ident or 0, ident or 0, ident or 0),
            )

        # --- true IDOR: a different record per identifier --------------------
        if path == "/profile":
            ident = self._one(query, "id")
            owner = "alice" if ident == "42" else "bob"
            return self._send(
                200,
                "application/json",
                '{"id":"%s","name":"%s","email":"%s@corp.example",'
                '"phone":"+1-555-01%s"}' % (ident, owner, owner, ident),
            )

        # --- HTML reflection (real XSS sink) ---------------------------------
        if path == "/page":
            q = self._one(query, "q")
            return self._send(
                200,
                "text/html; charset=utf-8",
                '<html><body><h1>Search</h1><div class="result">%s</div></body></html>'
                % q,
            )

        # --- CRLF sink: the value is copied into a response header -----------
        if path == "/setheader":
            v = self._one(query, "v")
            return self._send(
                200,
                "text/html; charset=utf-8",
                "<html><body>ok</body></html>",
                extra="X-Custom: %s" % v,
            )

        # --- open redirect ---------------------------------------------------
        if path == "/redirect":
            nxt = self._one(query, "next")
            return self._send(
                302,
                "text/html",
                "<html><body>Redirecting</body></html>",
                extra="Location: http://evil.example.com/%s" % nxt,
            )

        # --- server-side template injection ----------------------------------
        if path == "/ssti":
            rendered = evaluate_template(self._one(query, "view"))
            return self._send(
                200,
                "text/html; charset=utf-8",
                '<html><body><div class="view">%s</div></body></html>' % rendered,
            )

        # --- negative control: contains "49" but evaluates nothing -----------
        if path == "/static":
            return self._send(
                200,
                "text/css; charset=utf-8",
                "body { color: #494949; margin: 49px; }\n/* build 49 */\n",
            )

        return self._send(404, "text/html", "<html><body>Not found</body></html>")

    def do_POST(self):  # noqa: N802 - stdlib signature
        with LOCK:
            STATE["requests"] += 1
        path, _query = self._query()
        if path != "/login":
            return self._send(404, "text/html", "<html><body>Not found</body></html>")

        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        fields = urllib.parse.parse_qs(raw)
        user = (fields.get("username") or [""])[0]
        if user.startswith("nc-no-such-user"):
            return self._send(
                401, "text/html", "<html><body>No such user</body></html>"
            )
        return self._send(
            401, "text/html", "<html><body>Invalid credentials</body></html>"
        )

    def do_HEAD(self):  # noqa: N802 - stdlib signature
        self.do_GET()


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    srv = Server(("127.0.0.1", PORT), Handler)
    # The harness waits for this line before it starts the engagement.
    sys.stdout.write("fixture target listening on 127.0.0.1:%d\n" % PORT)
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    # Keep the linter honest about the unused import in some environments.
    os.environ.setdefault("NC_FIXTURE", "1")
    main()
