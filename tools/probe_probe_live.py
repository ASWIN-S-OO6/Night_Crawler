#!/usr/bin/env python3
"""Drive one OODA engagement that is pinned to the native surface probe.

The mock's gap-directed rotation prefers the highest-severity gap-closer,
and the NSE route outranks the native probe route, so a plain run never
exercises ``surface_probe:<mode>``. This script pins the model's first
choice to the native probe and lets the recovery action take the second
turn, which proves:

* the engine offers ``surface_probe:<mode>`` as an available primitive
  for an observed surface;
* the probe actually executes against the live fixture;
* the findings bundle carries the probe's observations.

It is a manual proof, not part of the harness: the harness's own
scenarios must not depend on a pinned model choice.
"""

import io
import json
import os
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

AI_PORT = int(os.environ.get("NC_PROBE_AI_PORT", "18795"))
TARGET_PORT = int(os.environ.get("NC_PROBE_TARGET_PORT", "8766"))
WORK = os.environ.get("NC_PROBE_WORK", "/tmp/opencode/nc_live/probe_run")

PROVIDER_TOML = """[nvidia]
api_key = "nvapi-mock-local"
model = "nvidia/nemotron-3.5-lightning-30b-a3b"
base_url = "http://127.0.0.1:%d/v1"
""" % AI_PORT


def port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.4)
        return s.connect_ex(("127.0.0.1", port)) != 0


def wait_port(port, want_open, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_free(port) != want_open:
            return True
        time.sleep(0.15)
    return False


def spawn(cmd, env, log_path):
    fh = open(log_path, "wb")
    return subprocess.Popen(cmd, env=env, stdout=fh, stderr=subprocess.STDOUT, cwd=ROOT), fh


def stop(proc, fh):
    try:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=10)
    except Exception:
        proc.kill()
    try:
        fh.close()
    except Exception:
        pass


def main():
    for port, what in ((AI_PORT, "mock"), (TARGET_PORT, "fixture")):
        if not port_free(port):
            print("port %d is already in use — a stale %s is holding it" % (port, what))
            return 2

    shutil.rmtree(WORK, ignore_errors=True)
    out_dir = os.path.join(WORK, "out")
    home = os.path.join(WORK, "home")
    os.makedirs(out_dir, exist_ok=True)
    cfg_dir = os.path.join(home, ".config", "nightcrawler")
    os.makedirs(cfg_dir, exist_ok=True)
    with io.open(os.path.join(cfg_dir, "provider.toml"), "w", encoding="utf-8") as fh:
        fh.write(PROVIDER_TOML)

    fixture, fixture_log = spawn(
        [sys.executable, FIXTURE, str(TARGET_PORT)], os.environ.copy(),
        os.path.join(WORK, "fixture.log"),
    )
    if not wait_port(TARGET_PORT, True):
        stop(fixture, fixture_log)
        print("the fixture did not come up")
        return 2

    env = os.environ.copy()
    env["MOCK_FIXED_ACTION"] = "surface_probe:http"
    env["MOCK_RECOVER_ACTION"] = "nse_scan:http"
    env["MOCK_GAP_FIRST"] = "1"
    mock, mock_log = spawn([sys.executable, MOCK, str(AI_PORT)], env,
                           os.path.join(WORK, "mock.log"))
    if not wait_port(AI_PORT, True):
        stop(mock, mock_log)
        stop(fixture, fixture_log)
        print("the mock did not come up")
        return 2

    run_env = os.environ.copy()
    run_env["HOME"] = home
    started = time.time()
    try:
        with io.open(os.path.join(WORK, "stdout.log"), "wb") as out:
            rc = subprocess.call(
                [BINARY, "127.0.0.1:%d" % TARGET_PORT, "-o", out_dir,
                 "--provider-config", os.path.join(cfg_dir, "provider.toml")],
                stdout=out,
                stderr=subprocess.STDOUT,
                env=run_env,
                cwd=ROOT,
                timeout=900,
            )
    finally:
        stop(mock, mock_log)
        stop(fixture, fixture_log)

    print("the engagement exited with %s after %ds" % (rc, int(time.time() - started)))

    bundles = []
    for root, _dirs, files in os.walk(out_dir):
        if "findings.json" in files:
            p = os.path.join(root, "findings.json")
            try:
                d = json.load(io.open(p, encoding="utf-8"))
            except Exception:
                continue
            if isinstance(d, dict) and "vulns" in d:
                bundles.append(p)
    if not bundles:
        print("no findings bundle was produced")
        return 1
    bundle = bundles[0]
    d = json.load(io.open(bundle, encoding="utf-8"))
    probes = d.get("service_probes") or {}
    nse = d.get("nse") or {}
    print("bundle:", bundle)
    print("service_probes.probes:", len(probes.get("probes") or []))
    for p in probes.get("probes") or []:
        print("   - %s mode=%s port=%s banner=%r" % (
            p.get("class"), p.get("mode"), p.get("port"), p.get("banner")))
        for obs in p.get("observations") or []:
            print("       obs:", obs)
        for w in p.get("weaknesses") or []:
            print("       weakness:", w.get("severity"), w.get("title"))
    print("service_probes.notes:", probes.get("notes"))
    print("nse categories:", [(r.get("category"), len(r.get("results") or []))
                              for r in nse.get("runs") or []])
    print("vulns:", len(d.get("vulns") or []))
    return 0 if rc == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
