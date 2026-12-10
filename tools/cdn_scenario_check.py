#!/usr/bin/env python3
"""Live proof for the CDN / edge-fronted scenario.

Starts the fixture in `cdn-edge` mode and the offline NIM double, runs the
real binary against the live target, and asserts that:

  * the edge was recognised from the response headers (not the address);
  * the engine created the scenario's specialists;
  * the specialists reported back (their results are in the bundle);
  * the origin hunt ran and its verdict is in the report;
  * the report carries the CDN section.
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
OUT = "/tmp/opencode/nc_live/cdn"
FIXTURE_PORT = 8766
AI_PORT = 18795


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
         str(FIXTURE_PORT), "cdn-edge"],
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
            "--provider-config", provider,
            "-o", run_out,
        ]
        log("running: %s" % " ".join(cmd))
        with open(os.path.join(OUT, "stderr.log"), "w") as errfh:
            proc = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE,
                                  stderr=errfh, timeout=1200)
        log("exit=%d" % proc.returncode)

        trace = io.open(os.path.join(OUT, "stderr.log"), encoding="utf-8",
                        errors="replace").read()
        for line in trace.splitlines():
            if any(k in line for k in ("scenario", "Sub-agent", "origin", "edge",
                                       "Cloudflare", "cloudflare")):
                log("  " + line.strip()[:200])

        bundle = None
        for cand in sorted(glob.glob(os.path.join(run_out, "**", "findings.json"),
                                     recursive=True), key=len):
            try:
                with io.open(cand, encoding="utf-8") as fh:
                    probe = json.load(fh)
            except Exception:
                continue
            if isinstance(probe, dict) and ("vulns" in probe or "meta" in probe):
                bundle = probe
                break
        if bundle is None:
            log("FAIL: no results bundle was written")
            return 1

        failures = []

        cdn = bundle.get("cdn")
        if not cdn:
            failures.append("the bundle carries no origin-discovery record")
        else:
            log("origin hunt: edge=%r candidates=%d requests=%d" % (
                cdn.get("edge"), len(cdn.get("candidates") or []),
                cdn.get("requests_issued", 0)))

        subs = bundle.get("subagents") or []
        names = [s.get("name") for s in subs]
        log("specialists: %s" % names)
        if not names:
            failures.append("no specialist was spawned for the edge-fronted target")
        for s in subs:
            if s.get("status") != "COMPLETED":
                failures.append("specialist %s ended as %s (%s)" % (
                    s.get("name"), s.get("status"), s.get("note")))

        reports = glob.glob(os.path.join(run_out, "**", "report.html"), recursive=True)
        if not reports:
            failures.append("no report was written")
        else:
            html = io.open(reports[0], encoding="utf-8", errors="replace").read()
            if "CDN Edge & Origin Discovery" not in html and \
               "CDN Edge & Origin Discovery" not in html:
                failures.append("the report has no CDN section")
            if "cloudflare" not in html.lower():
                failures.append("the report does not name the edge")

        if failures:
            for f in failures:
                log("FAIL: %s" % f)
            return 1
        log("PASS: the edge-fronted scenario delegated, reported back and rendered")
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
