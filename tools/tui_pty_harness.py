#!/usr/bin/env python3
"""Drive the NightCrawler TUI through a pseudo-terminal and capture what it
renders.

The TUI is a full-screen ratatui application: it only does anything useful
inside a real terminal, so this harness allocates a PTY, feeds keystrokes
on a schedule and snapshots the rendered frames.

Usage:
    python3 tools/tui_pty_harness.py --out DIR [--seconds N] [--target T]
                                     [--ports SPEC] [--home DIR] [--bin PATH]

The default script exercises the full operator flow:

    API key entry -> model select -> target entry -> mode select -> scan
"""

import argparse
import fcntl
import json
import os
import pty
import re
import select
import struct
import termios
import time

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def strip(s):
    return ANSI.sub("", s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=".scratch/tui")
    ap.add_argument("--seconds", type=float, default=150.0)
    ap.add_argument("--target", default="127.0.0.1")
    ap.add_argument("--ports", default="8766")
    ap.add_argument("--home", default=None)
    ap.add_argument("--bin", default="./target/release/night-crawler")
    ap.add_argument("--api-key", default="nvapi-mock-key-123")
    ap.add_argument("--base-url", default="http://127.0.0.1:8765/v1")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)

    env = dict(os.environ)
    env["TERM"] = "xterm-256color"
    env["NVIDIA_BASE_URL"] = args.base_url
    env["HOME"] = args.home or os.path.abspath(os.path.join(args.out, "home"))
    os.makedirs(env["HOME"], exist_ok=True)
    env.pop("NVIDIA_API_KEY", None)

    argv = [args.bin, "-p", args.ports, "--tui"]

    pid, fd = pty.fork()
    if pid == 0:
        os.execvpe(args.bin, argv, env)
        os._exit(127)

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 44, 150, 0, 0))

    # (seconds-from-start, bytes)
    script = [
        (3.0, args.api_key.encode()),
        (6.0, b"\r"),        # submit API key -> model list -> ModelSelect
        (10.0, b"\r"),       # select model -> verify -> TargetEntry
        (13.0, b"\r"),       # target edit mode
        (14.0, args.target.encode()),
        (15.5, b"\r"),       # submit target -> ModeSelect
        (17.0, b"1"),        # recursive OODA engine
        (17.5, b"a"),        # select all red-team modules
        (18.5, b"\r"),       # start scan
    ]

    chunks = []
    buf = b""
    start = time.time()
    pending = list(script)
    last_emit = 0.0

    while time.time() - start < args.seconds:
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
            last_emit = time.time()
        elif time.time() - last_emit > 30:
            break

    try:
        os.write(fd, b"\x11")  # Ctrl-Q quits
        time.sleep(0.4)
    except OSError:
        pass
    try:
        os.kill(pid, 15)
        os.waitpid(pid, 0)
    except OSError:
        pass

    raw = buf.decode("utf-8", "replace")
    with open(os.path.join(args.out, "raw.txt"), "w", encoding="utf-8") as fh:
        fh.write(raw)
    with open(os.path.join(args.out, "frames.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n===FRAME===\n".join(strip(c) for c in chunks))

    # Pull out the visible text of the last frame so assertions are easy.
    text = strip(raw)
    with open(os.path.join(args.out, "text.txt"), "w", encoding="utf-8") as fh:
        fh.write(text)

    print(json.dumps({
        "chunks": len(chunks),
        "bytes": len(buf),
        "out": args.out,
    }))


if __name__ == "__main__":
    main()
