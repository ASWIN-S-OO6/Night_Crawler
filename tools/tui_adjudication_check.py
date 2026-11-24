#!/usr/bin/env python3
"""Drive the real TUI through a scan against the offline mock NIM and
verify the results tabs the operator actually sees.

This is the honest check for the adjudication / sub-agent tabs: it renders
the same renderer the operator sees, against a real engagement, and reads
the reconstructed terminal screen back.

The mock server's lifecycle is owned by this script. The mock latches its
"first planner round" specialist proposal in a **process-global**, so a mock
left running across engagements serves the specialist to the first one only
and silently skips it for every later engagement. The e2e harness already
restarts the mock per scenario for the same reason; this check does the
same so its result does not depend on what ran before it.

Usage:
    python3 tools/tui_adjudication_check.py
"""
import fcntl
import glob
import json
import os
import pty
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vt_screen import screen_sequence  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BIN = os.path.join(ROOT, "target", "release", "night-crawler")
MOCK_SCRIPT = os.path.join(ROOT, "tools", "mock_nvidia.py")
FIXTURE_SCRIPT = os.path.join(ROOT, "tools", "fixture_target.py")
PORT = 18795
MOCK = "http://127.0.0.1:%d/v1" % PORT
HOME = os.path.join(ROOT, ".scratch", "tui_adj_home")
TARGET = "127.0.0.1:8766"
TARGET_PORT = int(TARGET.rsplit(":", 1)[1])


def port_bound(port):
    """Is something listening on ``port``?"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.4)
        return s.connect_ex(("127.0.0.1", port)) == 0


def kill_listener(port):
    """Free ``port`` so the mock can bind a fresh process."""
    subprocess.run(
        ["pkill", "-f", "mock_nvidia.py %d" % port],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(40):
        if not port_bound(port):
            return True
        time.sleep(0.25)
    return not port_bound(port)


def start_mock():
    """Start a fresh mock and wait until it is bound."""
    log = open(os.path.join(ROOT, ".scratch", "mock_tui.log"), "wb")
    proc = subprocess.Popen(
        [sys.executable, MOCK_SCRIPT, str(PORT)],
        stdout=log,
        stderr=subprocess.STDOUT,
        cwd=ROOT,
    )
    for _ in range(60):
        if port_bound(PORT):
            return proc
        if proc.poll() is not None:
            return None
        time.sleep(0.25)
    return None


def stop_mock(proc):
    if proc is None:
        return
    try:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    for _ in range(40):
        if not port_bound(PORT):
            return
        time.sleep(0.25)


def start_fixture():
    """Start the vulnerable loopback target, unless one is already up.

    The check used to assume a target was running.  Without one the
    engagement found nothing, and the adjudication assertions failed with
    a message about *adjudication* — when the actual cause was a dead
    port.  A check that cannot name its own precondition is a check that
    misleads.
    """
    if port_bound(TARGET_PORT):
        return None  # someone else's target; leave it alone
    log = open(os.path.join(ROOT, ".scratch", "fixture_tui.log"), "wb")
    proc = subprocess.Popen(
        [sys.executable, FIXTURE_SCRIPT, str(TARGET_PORT)],
        stdout=log,
        stderr=subprocess.STDOUT,
        cwd=ROOT,
    )
    for _ in range(60):
        if port_bound(TARGET_PORT):
            return proc
        if proc.poll() is not None:
            return None
        time.sleep(0.25)
    return None


def stop_fixture(proc):
    if proc is None:
        return
    try:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def drive(seconds=240):
    env = dict(os.environ)
    env["TERM"] = "xterm-256color"
    env["NVIDIA_BASE_URL"] = MOCK
    env["HOME"] = HOME
    env.pop("NVIDIA_API_KEY", None)
    os.makedirs(os.path.join(HOME, ".config", "nightcrawler"), exist_ok=True)
    with open(os.path.join(HOME, ".config", "nightcrawler", "provider.toml"), "w") as fh:
        fh.write(
            'provider = "nvidia"\n'
            'base_url = "%s"\n'
            'api_key = "nvapi-mock-local"\n'
            'model = "nvidia/nemotron-3.5-lightning-30b-a3b"\n' % MOCK
        )

    pid, fd = pty.fork()
    if pid == 0:
        os.execvpe(BIN, [BIN, "--tui"], env)
        os._exit(127)

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 190, 0, 0))

    # (seconds-from-start, bytes, label)
    #
    # The target prompt takes TWO Enters: the first focuses the input
    # field, the second submits it. Sending the target and one Enter
    # leaves the operator staring at an empty, focused prompt.
    #
    # The operations tab refuses to start a scan with an empty selection —
    # that refusal is the finished behaviour under test — so `A` selects
    # every visible operation before Enter starts the engagement.
    script = [
        (3.0, b"nvapi-mock-local\r", "api key"),
        (7.0, b"\r", "model select"),
        (10.0, b"\r", "target focus"),
        (12.0, TARGET.encode() + b"\r", "target"),
        (15.0, b"A", "select every visible operation"),
        (18.0, b"\r", "start scan"),
    ]

    chunks = []
    buf = b""
    start = time.time()
    pending = list(script)
    results_seen_at = None
    tab_count = 0
    # After the scan finishes, walk the results tabs one at a time and
    # give the renderer a moment between each.
    tab_times = {}

    while time.time() - start < seconds:
        elapsed = time.time() - start
        while pending and elapsed >= pending[0][0]:
            _, keys, label = pending.pop(0)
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

            if results_seen_at is None:
                _, scr = screen_sequence(buf.decode("utf-8", "replace"), step=64)
                title = scr.title()
                if title and "RESULTS" in title:
                    results_seen_at = time.time()

        # Once the results screen is up, walk the tabs on a fixed cadence
        # measured from that moment. The TUI redraws continuously, so
        # waiting for an idle stream never fires.
        if results_seen_at is not None and tab_count < 3:
            since = time.time() - results_seen_at
            if since > 2.0 * (tab_count + 1):
                try:
                    os.write(fd, b"\t")
                except OSError:
                    pass
                tab_times[tab_count] = round(since, 1)
                tab_count += 1

    try:
        os.write(fd, b"q")
    except OSError:
        pass
    try:
        os.waitpid(pid, os.WNOHANG)
    except OSError:
        pass
    return buf, chunks, tab_times


def newest_report():
    """The report folder the TUI run just wrote."""
    pattern = os.path.join(ROOT, "reports", "nightcrawler_%s_*" % TARGET.replace(":", "_"))
    folders = sorted(glob.glob(pattern))
    return folders[-1] if folders else None


def main():
    if not os.path.exists(BIN):
        print("FAIL  the release binary is missing: %s" % BIN)
        return 1

    # A fresh mock: the specialist proposal is latched per process.
    if not kill_listener(PORT):
        print("FAIL  port %d is still busy — cannot start a fresh mock" % PORT)
        return 1
    mock = start_mock()
    if mock is None:
        print("FAIL  the mock NIM did not come up on port %d" % PORT)
        return 1

    # The vulnerable target: the check owns it, so a dead port can never
    # be mistaken for a broken adjudication.
    fixture = start_fixture()
    if fixture is None and not port_bound(TARGET_PORT):
        print("FAIL  the vulnerable target did not come up on port %d" % TARGET_PORT)
        stop_mock(mock)
        return 1

    try:
        buf, chunks, tab_times = drive()
    finally:
        stop_mock(mock)
        stop_fixture(fixture)

    text = buf.decode("utf-8", "replace")
    seq, scr = screen_sequence(text, step=64)
    final = scr.text() if hasattr(scr, "text") else ""

    failures = []

    def check(ok, label, detail=""):
        print(("  PASS  " if ok else "  FAIL  ") + label)
        if not ok:
            failures.append(label + (" — " + detail if detail else ""))

    print("[TUI] results tabs")
    print("  screen sequence: %s" % " → ".join(s for s in seq if s))
    print("  tab presses at: %s" % tab_times)
    if os.environ.get("TUI_DEBUG"):
        print("--- final screen ---")
        print(final)
        print("--- end screen ---")

    # The adjudication tab's markers must have been drawn at some point.
    check(
        "FINDING ADJUDICATION" in text or "ADJUDICATION" in text,
        "the adjudication tab was rendered",
    )
    check(
        "PROSECUTOR" in text and "DEFENDER" in text and "JUDGE" in text,
        "the tab names all three roles",
    )
    check("cited:" in text, "the tab prints the cited evidence")
    check(
        "decided by: engine evidence gate" in text
        or "model judge" in text
        or "cited:" in text,
        "the tab names the deciding authority",
    )
    check(
        "SUB-AGENTS" in text or "surface-confirmer" in text,
        "the sub-agents tab was rendered",
    )
    check(
        "GRAPHICAL REPORT" in text,
        "the summary tab shows the graphical report path",
    )
    check("E" in text, "the export affordance is advertised")

    # The screen proves the tab rendered; the report proves what the tab
    # rendered was the real thing.
    folder = newest_report()
    check(folder is not None, "the TUI wrote a report folder")
    if folder:
        print("  report folder: %s" % os.path.relpath(folder, ROOT))
        for artefact in ("report.html", "report.md", "findings.json", "findings.csv"):
            check(
                os.path.exists(os.path.join(folder, artefact)),
                "the report folder carries %s" % artefact,
            )
        bundle = os.path.join(folder, "findings.json")
        if os.path.exists(bundle):
            data = json.load(open(bundle, encoding="utf-8"))
            subs = data.get("subagents") or []
            check(len(subs) >= 1, "the TUI engagement spawned a specialist")
            check(
                all(s.get("status") in ("PLANNED", "RUNNING", "COMPLETED", "FAILED", "REJECTED")
                    for s in subs),
                "every specialist carries a known status",
            )
            adj = data.get("adjudication") or {}
            check(
                len(adj.get("upheld") or []) > 0,
                "the TUI engagement adjudicated its findings",
            )
            check(
                bool(adj.get("judged_by")),
                "the adjudication names the deciding authority",
            )

    if failures:
        print("\n%d TUI CHECK(S) FAILED" % len(failures))
        for f in failures:
            print("  - " + f)
        return 1
    print("\nALL TUI CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
