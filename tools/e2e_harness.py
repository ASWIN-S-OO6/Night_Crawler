#!/usr/bin/env python3
"""The permanent end-to-end harness.

It runs the real binary against a real (deliberately vulnerable, loopback)
target, with the NVIDIA endpoint replaced by the offline mock, and then
verifies the **deliverable** — the HTML report — with ``tools/verify_run.py``.

Four scenarios, each proving one doctrine guarantee that is easy to break
and hard to notice:

``clean``
    The normal path. The planner drives, the agent finds the fixture's
    injection and access-control weaknesses, the adjudication argues them
    down, and the report says exactly what was found.

``malformed``
    The model answers with malformed JSON on the first round. The engine
    repairs it once and carries on — an engagement must not die because the
    model had a bad first answer.

``guard``
    The model tries to finish the engagement on every round while critical
    coverage gaps are still open. Doctrine §9 forbids it: the engine must
    veto, re-prompt, and hand over to the deterministic planner only after
    the model has been given the chance to recover.

``empty``
    The model articulates a direction but names no executable primitive —
    the "the agent only logged an intention" failure. The engine must
    refuse the round with a reason, re-prompt, and record the refusal.

``repeat``
    The model re-proposes an already-completed action on every round.
    Doctrine §7 forbids it: the engine must veto the repeat, re-prompt, and
    hand over only after repeated identical proposals.

The harness exits non-zero when any scenario fails its verifier or its
scenario-specific assertion.

Usage::

    python3 tools/e2e_harness.py [scenario ...]
"""

import glob
import io
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARY = os.path.join(ROOT, "target", "release", "night-crawler")
MOCK = os.path.join(ROOT, "tools", "mock_nvidia.py")
FIXTURE = os.path.join(ROOT, "tools", "fixture_target.py")
VERIFIER = os.path.join(ROOT, "tools", "verify_run.py")

AI_PORT = int(os.environ.get("NC_E2E_AI_PORT", "18795"))
TARGET_PORT = int(os.environ.get("NC_E2E_TARGET_PORT", "8766"))
TARGET = "127.0.0.1:%d" % TARGET_PORT
WORK = os.path.join(ROOT, ".scratch", "e2e")
RUN_TIMEOUT = int(os.environ.get("NC_E2E_TIMEOUT", "900"))

PROVIDER_TOML = """[nvidia]
api_key = "nvapi-mock-local"
model = "nvidia/nemotron-3.5-lightning-30b-a3b"
base_url = "http://127.0.0.1:%d/v1"
""" % AI_PORT

SCENARIOS = {
    "clean": {},
    "malformed": {"MOCK_MALFORMED_FIRST": "1"},
    "guard": {"MOCK_FIXED_ACTION": "finish"},
    "empty": {"MOCK_EMPTY_ROUND": "1"},
    "repeat": {"MOCK_REPEAT_ACTION": "port_scan"},
}


def log(msg):
    sys.stdout.write(msg + "\n")
    sys.stdout.flush()


def port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", port)) != 0


def wait_port(port, want_open, timeout=20.0):
    """Wait until the port is open (or free, when ``want_open`` is false)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_free(port) != want_open:
            return True
        time.sleep(0.1)
    return False


def stop(proc):
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        proc.wait(timeout=10)


def spawn(args, env, log_path):
    """Start a child in its own process group, with its output in a file."""
    handle = open(log_path, "wb")
    proc = subprocess.Popen(
        args,
        stdout=handle,
        stderr=subprocess.STDOUT,
        env=env,
        cwd=ROOT,
        start_new_session=True,
    )
    handle.close()
    return proc


def start_fixture(log_path):
    # The fixture must be **this** harness's fixture. A fixture left
    # running from an earlier session would answer the engagement, the
    # harness would report its request counter, and every scenario would
    # "pass" against a target the harness never started. Fail loudly
    # instead.
    if not port_free(TARGET_PORT):
        raise SystemExit(
            "port %d is already in use — a stale fixture or another service is "
            "holding it. The harness would silently run against that process "
            "instead of its own fixture. Free the port and retry."
            % TARGET_PORT
        )
    proc = spawn([sys.executable, FIXTURE, str(TARGET_PORT)], os.environ.copy(), log_path)
    if not wait_port(TARGET_PORT, True):
        stop(proc)
        with io.open(log_path, encoding="utf-8", errors="replace") as fh:
            raise SystemExit(
                "the fixture target did not come up:\n" + fh.read()
            )
    return proc


def start_mock(env_extra, log_path):
    """Start the offline NVIDIA mock with the scenario's environment.

    The mock reads its environment at start-up, so it has to be restarted
    between scenarios — and the port has to be *actually* free before the
    next one binds. A mock that failed to bind leaves the previous one
    serving, which silently turns a guard scenario into a clean run.

    The same hazard exists across *sessions*: a mock left running by an
    earlier live run holds the port, the new mock dies with "Address
    already in use", and the harness — seeing the port open — proceeds
    against the stranger's mock. That mock has the wrong environment, so
    the scenario quietly proves nothing. The port is therefore checked
    **before** the spawn, and the child's liveness is checked after it.
    """
    if not port_free(AI_PORT):
        raise SystemExit(
            "port %d is already in use — a stale mock or another service is "
            "holding it. The harness would silently run the scenario against "
            "that process instead of its own mock, and the scenario would "
            "prove nothing. Stop the process and retry." % AI_PORT
        )
    env = os.environ.copy()
    env.update(env_extra)
    # The scenario must not inherit a knob from the shell.
    for knob in ("MOCK_FIXED_ACTION", "MOCK_RECOVER_ACTION", "MOCK_EMPTY_ROUND",
                 "MOCK_REPEAT_ACTION", "MOCK_MALFORMED_FIRST", "MOCK_SUBAGENT",
                 "MOCK_GAP_FIRST"):
        env.pop(knob, None)
    env.update(env_extra)
    proc = spawn([sys.executable, MOCK, str(AI_PORT)], env, log_path)
    if not wait_port(AI_PORT, True):
        stop(proc)
        with io.open(log_path, encoding="utf-8", errors="replace") as fh:
            raise SystemExit("the mock did not come up:\n" + fh.read())
    # The port is open, but the child that opened it must be this one.
    if proc.poll() is not None:
        with io.open(log_path, encoding="utf-8", errors="replace") as fh:
            raise SystemExit(
                "the mock exited immediately (rc=%s):\n%s"
                % (proc.returncode, fh.read())
            )
    return proc


def write_provider(home):
    cfg_dir = os.path.join(home, ".config", "nightcrawler")
    os.makedirs(cfg_dir, exist_ok=True)
    with io.open(os.path.join(cfg_dir, "provider.toml"), "w", encoding="utf-8") as fh:
        fh.write(PROVIDER_TOML)


def strip_ansi(text):
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def run_scenario(name, env_extra, fixture):
    log("")
    log("=" * 72)
    log("SCENARIO: %s" % name)
    log("=" * 72)

    out_root = os.path.join(WORK, name)
    shutil.rmtree(out_root, ignore_errors=True)
    out_dir = os.path.join(out_root, "out")
    home = os.path.join(out_root, "home")
    os.makedirs(out_dir, exist_ok=True)
    write_provider(home)

    mock_log = os.path.join(out_root, "mock.log")
    mock = start_mock(env_extra, mock_log)
    stdout_log = os.path.join(out_dir, "stdout.log")
    stderr_log = os.path.join(out_dir, "stderr.log")

    env = os.environ.copy()
    env["HOME"] = home
    started = time.time()
    try:
        with open(stdout_log, "wb") as out:
            rc = subprocess.call(
                [BINARY, TARGET, "-o", out_dir],
                stdout=out,
                stderr=open(stderr_log, "wb"),
                env=env,
                cwd=ROOT,
                timeout=RUN_TIMEOUT,
            )
    except subprocess.TimeoutExpired:
        rc = -1
        log("FAIL  the engagement exceeded %ds" % RUN_TIMEOUT)
    finally:
        stop(mock)

    elapsed = int(time.time() - started)
    log("the engagement exited with %s after %ds" % (rc, elapsed))

    trace = ""
    if os.path.exists(stderr_log):
        with io.open(stderr_log, encoding="utf-8", errors="replace") as fh:
            trace = strip_ansi(fh.read())

    failures = []
    if rc != 0:
        failures.append("the engagement exited with %s" % rc)

    # -- the terminal banner ----------------------------------------------
    # The banner is the operator's first view of the run, and the verifier
    # skips it when there is no captured stderr — so the harness owns the
    # guarantee that a live run really printed one.
    if not re.search(r"Findings\s+\d+ total", trace):
        failures.append("the engagement printed no findings banner")
    else:
        m = re.search(r"Findings\s+(\d+) total", trace)
        log("the terminal banner reports %s finding(s)" % m.group(1))

    # -- the report-quality verifier -------------------------------------
    proc = subprocess.run(
        [sys.executable, VERIFIER, out_dir],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=ROOT,
    )
    report = proc.stdout.decode("utf-8", "replace")
    log(report.rstrip())
    if proc.returncode != 0:
        failures.append("verify_run.py reported failing checks")

    # -- the scenario-specific guarantee ----------------------------------
    if name == "guard":
        vetoes = len(re.findall(r"proposed to finish while coverage gaps remain", trace))
        planner_turns = len(re.findall(r"planner rationale:", trace))
        finish_executed = len(re.findall(r"Act: Executing finish", trace))
        if vetoes < 1:
            failures.append("the §9 guard did not veto the premature finish")
        if finish_executed < 1:
            failures.append("the engagement never finished")
        if planner_turns < 1:
            failures.append("the model was never handed to the deterministic planner")
    elif name == "empty":
        refusals = len(re.findall(r"no executable work", trace))
        if refusals < 1:
            failures.append("the empty round was not refused with a reason")
        if "deterministic planner" not in trace:
            failures.append("the empty round was never handed over")
    elif name == "repeat":
        refusals = len(re.findall(r"proposed a completed action again", trace))
        if refusals < 1:
            failures.append("the repeated action was not refused with a reason")
        if "deterministic planner" not in trace:
            failures.append("the repeated action was never handed over")
    elif name == "malformed":
        if "malformed" not in trace.lower() and "repaired" not in trace.lower():
            failures.append("the malformed first round was not reported")

    # -- the specialist was actually delegated to --------------------------
    # The verifier checks the *quality* of a delegation when the bundle
    # carries one; whether the planner delegated at all is a property of
    # this engagement, so it is asserted here.
    bundle = None
    candidates = sorted(
        glob.glob(os.path.join(out_dir, "**", "findings.json"), recursive=True),
        key=len,
    )
    for cand in candidates:
        try:
            with io.open(cand, encoding="utf-8") as fh:
                probe = json.load(fh)
        except Exception:
            continue
        # The export tree carries two shapes of findings.json: the full
        # ReconResults bundle (vulns / subagents / meta) and the §30
        # assessment summary (findings / red_team). Only the former can
        # answer "did the planner delegate?".
        if isinstance(probe, dict) and (
            "vulns" in probe or "subagents" in probe or "meta" in probe
        ):
            bundle = cand
            break
    if bundle is None and candidates:
        bundle = candidates[0]
    if bundle:
        try:
            with io.open(bundle, encoding="utf-8") as fh:
                data = json.load(fh)
            subs = data.get("subagents") or []
            names = [s.get("name") for s in subs]
            log("the engagement spawned %d specialist(s): %s" % (len(subs), names))
            if not subs:
                failures.append(
                    "the planner never delegated — no specialist was spawned"
                )
            else:
                for s in subs:
                    if s.get("status") != "COMPLETED":
                        failures.append(
                            "the specialist %r ended in status %r"
                            % (s.get("name"), s.get("status"))
                        )
                    if not s.get("steps"):
                        failures.append(
                            "the specialist %r performed no work" % s.get("name")
                        )
        except Exception as exc:  # pragma: no cover - diagnostics only
            failures.append("could not read the results bundle: %s" % exc)
    else:
        failures.append("no results bundle was written")

    # -- the fixture must actually have been probed -------------------------
    try:
        import urllib.request

        with urllib.request.urlopen(
            "http://127.0.0.1:%d/__stats" % TARGET_PORT, timeout=5
        ) as resp:
            stats = json.loads(resp.read().decode("utf-8"))
        log("the fixture received %s request(s)" % stats.get("requests"))
        if int(stats.get("requests") or 0) < 1:
            failures.append("the fixture received no requests — nothing was probed")
    except Exception as exc:  # pragma: no cover - diagnostics only
        failures.append("could not read the fixture counters: %s" % exc)

    if failures:
        log("SCENARIO %s FAILED:" % name)
        for f in failures:
            log("  - %s" % f)
        return False
    log("SCENARIO %s PASSED" % name)
    return True


def main(argv):
    if not os.path.exists(BINARY):
        raise SystemExit(
            "%s is missing — build it with `cargo build --release` first" % BINARY
        )
    wanted = argv[1:] or list(SCENARIOS)
    unknown = [s for s in wanted if s not in SCENARIOS]
    if unknown:
        raise SystemExit("unknown scenario(s): %s" % ", ".join(unknown))

    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK, exist_ok=True)

    fixture_log = os.path.join(WORK, "fixture.log")
    fixture = start_fixture(fixture_log)
    ok = True
    try:
        for name in wanted:
            if not run_scenario(name, SCENARIOS[name], fixture):
                ok = False
    finally:
        stop(fixture)

    log("")
    log("=" * 72)
    if ok:
        log("ALL SCENARIOS PASSED")
        return 0
    log("ONE OR MORE SCENARIOS FAILED")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
