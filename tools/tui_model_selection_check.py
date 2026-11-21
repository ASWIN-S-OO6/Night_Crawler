#!/usr/bin/env python3
"""Regression check: model selection must advance the operator immediately.

The bug this guards against
---------------------------
``Enter`` on the model picker used to be gated on a live chat ping: the
transition to the next screen only happened when ``POST /v1/chat/completions``
succeeded. A key that could list models but not complete a chat — which is
exactly what an unauthorised key looks like (``HTTP 403 Authorization
failed``) — left the operator stuck on the picker pressing Enter forever.

The contract now is:

* ``Enter`` **selects and advances** — always, immediately, with no network
  round-trip in the critical path.
* The chat ping continues in the **background** and is **advisory**.
* A failed ping is surfaced as a **warning**, never as an error, and never
  changes the screen.

This script proves that contract against the real binary through a PTY, using
a deliberately **broken provider**: ``GET /v1/models`` succeeds (so the
picker is reachable) while ``POST /v1/chat/completions`` returns 403 (so the
advisory check fails). The operator must still land on the target screen.

Usage:
    python3 tools/tui_model_selection_check.py [--bin PATH] [--out DIR]
                                               [--seconds N] [--keep]

Exit status is 0 on pass, 1 on failure.
"""

import argparse
import fcntl
import json
import os
import pty
import select
import struct
import sys
import termios
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vt_screen import screen_sequence  # noqa: E402

MODELS = [
    "nvidia/nemotron-3.5-lightning-30b-a3b",
    "nvidia/nemotron-3.5-super-49b-a3b",
    "nvidia/llama-3.1-nemotron-nano-vl-8b-v1",
    "nvidia/llama-3.1-nemotron-ultra-253b-v1",
    "nvidia/llama-3.1-nemotron-70b-instruct",
]


class BrokenProvider(BaseHTTPRequestHandler):
    """Lists models happily; refuses every chat completion with 403."""

    protocol_version = "HTTP/1.1"
    server_version = "broken-nvidia/1.0"

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def _json(self, obj, status=200):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        if self.path.rstrip("/").endswith("/models"):
            self._json(
                {
                    "object": "list",
                    "data": [
                        {"id": m, "object": "model", "owned_by": "nvidia"}
                        for m in MODELS
                    ],
                }
            )
            return
        self._json({"error": {"message": "not found", "path": self.path}}, 404)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if self.path.rstrip("/").endswith("/chat/completions"):
            # Exactly the shape of a rejected NVIDIA key.
            self._json(
                {
                    "status": 403,
                    "title": "Forbidden",
                    "detail": "Authorization failed",
                },
                status=403,
            )
            return
        self._json({"error": {"message": "not found", "path": self.path}}, 404)


def start_provider():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), BrokenProvider)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def drive(binary, base_url, home, seconds):
    """Run the TUI in a PTY, type a key, submit it, then press Enter on the
    model picker. Returns the raw terminal output."""
    env = dict(os.environ)
    env["TERM"] = "xterm-256color"
    env["NVIDIA_BASE_URL"] = base_url
    env["HOME"] = home
    os.makedirs(home, exist_ok=True)
    env.pop("NVIDIA_API_KEY", None)

    argv = [binary, "--tui"]

    pid, fd = pty.fork()
    if pid == 0:
        os.execvpe(binary, argv, env)
        os._exit(127)

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 44, 150, 0, 0))

    # (seconds-from-start, bytes)
    script = [
        (3.0, b"nvapi-broken-key-123"),
        (6.0, b"\r"),   # submit key -> /v1/models succeeds -> MODEL SELECTION
        (10.0, b"\r"),  # select model -> MUST advance to TARGET ENTRY
    ]

    chunks = []
    buf = b""
    start = time.time()
    pending = list(script)

    while time.time() - start < seconds:
        elapsed = time.time() - start
        while pending and elapsed >= pending[0][0]:
            _, keys = pending.pop(0)
            try:
                os.write(fd, keys)
            except OSError:
                pass
            time.sleep(0.05)
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            chunks.append(chunk.decode("utf-8", "replace"))

    try:
        os.write(fd, b"\x11")  # Ctrl-Q quits
        time.sleep(0.3)
    except OSError:
        pass
    try:
        os.kill(pid, 15)
        os.waitpid(pid, 15)
    except OSError:
        pass

    return buf.decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="./target/release/night-crawler")
    ap.add_argument("--out", default=".scratch/tui_model_selection")
    ap.add_argument("--seconds", type=float, default=14.0)
    ap.add_argument("--keep", action="store_true",
                    help="keep the captured terminal output")
    args = ap.parse_args()

    if not os.path.exists(args.bin):
        print(f"FAIL: binary not found: {args.bin}", file=sys.stderr)
        print("      build it first: cargo build --release", file=sys.stderr)
        return 1

    os.makedirs(args.out, exist_ok=True)
    home = os.path.join(args.out, "home")
    srv, port = start_provider()
    try:
        raw = drive(args.bin, f"http://127.0.0.1:{port}/v1", home, args.seconds)
    finally:
        srv.shutdown()

    if args.keep:
        with open(os.path.join(args.out, "raw.txt"), "w", encoding="utf-8") as fh:
            fh.write(raw)

    seq, scr = screen_sequence(raw)
    final = scr.text()

    print("Screen sequence:")
    for title in seq:
        print(f"  {title or '(no title)'}")

    failures = []

    if "MODEL SELECTION" not in seq:
        failures.append("the model picker was never reached (cannot test the "
                        "selection transition)")
    else:
        i = seq.index("MODEL SELECTION")
        later = [t for t in seq[i + 1:] if t]
        if "TARGET ENTRY" not in later:
            failures.append(
                "Enter on the model picker did NOT advance to the next "
                f"section (screens after the picker: {later or 'none'})")
        else:
            print("\nPASS: Enter advanced the operator off the model picker "
                  "even though the provider rejects every chat completion.")

    if "403" not in final and "Forbidden" not in final:
        print("\nNOTE: the 403 was not visible in the final frame; the "
              "transition itself is what this check asserts.")

    if "MODEL SELECTION" in final:
        failures.append("the operator is still on the model picker at the end "
                        "of the run")

    if failures:
        print("\nFAIL:")
        for f in failures:
            print(f"  - {f}")
        print("\nFinal screen:")
        for line in final.splitlines():
            if line.strip():
                print("  " + line[:145])
        return 1

    print("\nFinal screen (footer):")
    for line in final.splitlines():
        if line.strip():
            print("  " + line[:145])
    return 0


if __name__ == "__main__":
    sys.exit(main())
