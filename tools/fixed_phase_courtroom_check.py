#!/usr/bin/env python3
"""Live proof that the prosecutor/defender/judge exchange runs on the
**fixed-phase** path too.

The OODA path's courtroom was proven live (`ooda2`, `cdn`: `decided_by:
model judge`). The fixed-phase pipeline had only ever been observed with
`decided_by: engine evidence gate` — which is the *correct* outcome when
no provider is configured, and indistinguishable from "the courtroom does
not work on that path" unless the path is exercised with a provider.

So: run the fixed-phase pipeline against the live fixture with the
provider configured, and assert that the adjudication was decided by the
**model judge** — not by the engine's deterministic gate.

The engine gate is not a failure: it is the fallback authority, and it is
the right answer when the model is unavailable or its citations do not
hold. But when a model *is* available and its citations hold, the record
must say the model judge ruled, or the report is misrepresenting who
decided.
"""
import glob
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

ROOT = "/home/neros/Documents/PROJECTS/PENTEST/Night Crawler"
OUT = "/tmp/opencode/nc_live/fixed_court"
FIXTURE_PORT = 8768
AI_PORT = 18797


def log(msg):
    print(msg, flush=True)


def wait_port(port, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.4):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def port_free(port):
    with socket.socket() as s:
        s.settimeout(0.4)
        return s.connect_ex(("127.0.0.1", port)) != 0


def pick_bundle(run_out):
    for cand in sorted(glob.glob(os.path.join(run_out, "**", "findings.json"),
                                 recursive=True), key=len):
        try:
            with io.open(cand, encoding="utf-8") as fh:
                probe = json.load(fh)
        except Exception:
            continue
        if isinstance(probe, dict) and ("vulns" in probe or "meta" in probe):
            return probe
    return None


def main():
    for p in (FIXTURE_PORT, AI_PORT):
        if not port_free(p):
            log("FAIL: port %d is already in use — a stale process is holding it" % p)
            return 1

    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    os.makedirs(OUT)

    fixture = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "tools/fixture_target.py"),
         str(FIXTURE_PORT)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    mock = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "tools/mock_nvidia.py"), str(AI_PORT)],
        stdout=open(os.path.join(OUT, "mock.log"), "w"),
        stderr=subprocess.STDOUT,
    )
    try:
        if not wait_port(FIXTURE_PORT):
            log("FAIL: the fixture did not start")
            return 1
        if not wait_port(AI_PORT):
            log("FAIL: the mock did not start")
            return 1

        provider = os.path.join(OUT, "provider.toml")
        with io.open(provider, "w", encoding="utf-8") as fh:
            fh.write('base_url = "http://127.0.0.1:%d/v1"\n' % AI_PORT)
            fh.write('api_key = "offline-test-key"\n')
            fh.write('model = "mock/nemotron"\n')

        run_out = os.path.join(OUT, "out")
        cmd = [
            os.path.join(ROOT, "target/release/night-crawler"),
            "127.0.0.1:%d" % FIXTURE_PORT,
            "--fixed-phases",
            "--provider-config", provider,
            "-o", run_out,
        ]
        log("running: %s" % " ".join(cmd))
        with open(os.path.join(OUT, "stderr.log"), "w") as errfh:
            proc = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE,
                                  stderr=errfh, timeout=1800)
        log("exit=%d" % proc.returncode)

        bundle = pick_bundle(run_out)
        if bundle is None:
            log("FAIL: no results bundle was written")
            return 1

        failures = []
        adj = bundle.get("adjudication")
        if not adj:
            failures.append("the fixed-phase path wrote no adjudication record at all")
        else:
            upheld = adj.get("upheld") or []
            rejected = adj.get("rejected") or []
            verdicts = upheld + rejected
            log("adjudication: %d upheld, %d rejected, judged_by=%r" % (
                len(upheld), len(rejected), adj.get("judged_by")))

            if not verdicts:
                failures.append("the adjudication record holds no verdicts")
            by_model = [v for v in verdicts if v.get("decided_by") == "model judge"]
            by_engine = [v for v in verdicts
                         if v.get("decided_by") == "engine evidence gate"]
            log("decided_by: model judge=%d, engine evidence gate=%d" % (
                len(by_model), len(by_engine)))

            if by_engine and not by_model:
                failures.append(
                    "every verdict fell to the engine evidence gate — the courtroom did not "
                    "rule on the fixed-phase path")

            # A model verdict must carry citations that hold.
            for v in by_model:
                evidence = v.get("evidence") or []
                if not evidence:
                    failures.append(
                        "a model verdict cites no evidence: %r" % (v.get("finding"),))
                if not v.get("rationale"):
                    failures.append(
                        "a model verdict carries no rationale: %r" % (v.get("finding"),))

        reports = glob.glob(os.path.join(run_out, "**", "report.html"), recursive=True)
        if not reports:
            failures.append("no report was written")
        else:
            html = io.open(reports[0], encoding="utf-8", errors="replace").read()
            if "Finding Adjudication" not in html:
                failures.append("the report has no adjudication section")
            if "model judge" not in html:
                failures.append("the report does not name the model judge as the decider")

        if failures:
            for f in failures:
                log("FAIL: %s" % f)
            return 1
        log("PASS: the fixed-phase path adjudicated with the model judge")
        return 0
    finally:
        for proc in (fixture, mock):
            try:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
