#!/usr/bin/env python3
"""Cross-artefact consistency checker for a Night Crawler engagement.

Night Crawler produces several artefacts from one run: the terminal banner,
the self-contained HTML report, the JSON evidence bundle and the §30
persistent assessment state. The doctrine is explicit that they must not
disagree — a finding that exists only in the live feed is not a finding, and
the operator's deliverable must carry everything the assessment established.

This checker proves that property mechanically instead of by eye. It asserts:

  1. the banner's finding count == the findings register
  2. the banner's severity breakdown sums to the total
  3. the HTML findings table has one row per register entry
  4. the report's "issued N HTTP request(s)" == the egress host total
  5. the DNS section is present in the deliverable
  6. all sixteen §27.16 red-team sub-sections are rendered, none empty
  7. the coverage ledger exists and the report shows coverage/gaps
  8. the §30 persistent state is complete (scope/state/assets/hypotheses/
     findings/attack-paths)
  9. every register entry points at an evidence file that exists
 10. every inline <script> block parses

Usage:
    python3 tools/verify_run.py <run_dir>

<run_dir> is the directory passed to `night-crawler -o`. The checker looks
for `report.html` and the `assessments/` tree beneath it. Pass the directory
that contains `stderr.log` to include the terminal banner in the comparison.

Exit code is 0 when every check passes, 1 otherwise.
"""

import html as htmlmod
import io
import json
import os
import re
import subprocess
import sys

# The sixteen §27.16 red-team sub-sections, in doctrine order.
RED_TEAM_SECTIONS = [
    "Initial Access Opportunities",
    "Attack Hypotheses",
    "Validated Attack Paths",
    "Web and API Exploitation Assessment",
    "Identity and Privilege Analysis",
    "Linux Privilege Escalation",
    "Windows Privilege Escalation",
    "Active Directory Assessment",
    "Internal Network Assessment",
    "Cloud and Container Assessment",
    "Lateral Movement Assessment",
    "MITRE ATT&CK Mapping",
    "Defensive Detection Assessment",
    "Business Impact",
    "Evidence and Reproduction",
    "Remediation and Mitigation",
]


class Checker:
    def __init__(self):
        self.failures = 0

    def ok(self, msg):
        print("  PASS  " + msg)

    def fail(self, msg):
        self.failures += 1
        print("  FAIL  " + msg)

    def check(self, cond, ok_msg, fail_msg):
        if cond:
            self.ok(ok_msg)
        else:
            self.fail(fail_msg)
        return bool(cond)


def strip_ansi(s):
    return re.sub(r"\x1b\[[0-9;]*m", "", s)


def find_report(run):
    hits = []
    for root, _dirs, files in os.walk(run):
        for f in files:
            if f == "report.html":
                hits.append(os.path.join(root, f))
    return sorted(hits)[0] if hits else None


def find_file(run, name):
    for root, _dirs, files in os.walk(run):
        if name in files:
            return os.path.join(root, name)
    return None


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    run = sys.argv[1]
    c = Checker()

    html_path = find_report(run)
    if not html_path:
        print("FAIL: no report.html found under %s" % run)
        return 1
    html = io.open(html_path, encoding="utf-8").read()
    doc = htmlmod.unescape(html)
    report_dir = os.path.dirname(html_path)
    print("report : %s\n" % html_path)

    # -- banner ----------------------------------------------------------
    banner = {}
    stderr_path = os.path.join(run, "stderr.log")
    if os.path.exists(stderr_path):
        b = strip_ansi(io.open(stderr_path, encoding="utf-8", errors="replace").read())
        m = re.search(r"Findings\s+(\d+) total", b)
        if m:
            banner["findings"] = int(m.group(1))
        m = re.search(r"Observed\s+(\d+) signal", b)
        if m:
            banner["signals"] = int(m.group(1))
        m = re.search(
            r"● critical (\d+)\s+● high (\d+)\s+● medium (\d+)\s+● low (\d+)\s+● info (\d+)",
            b,
        )
        if m:
            banner["sev"] = [int(x) for x in m.groups()]

    # -- register --------------------------------------------------------
    raw = None
    for cand in (os.path.join(report_dir, "findings.json"), find_file(run, "findings.json")):
        if cand and os.path.exists(cand):
            raw = cand
            break
    reg_doc = json.load(io.open(raw, encoding="utf-8")) if raw else {}
    if isinstance(reg_doc, dict):
        reg_list = reg_doc.get("vulns", reg_doc.get("findings", []))
    else:
        reg_list = reg_doc or []
    n_register = len(reg_list)

    print("[1] banner vs findings register")
    if not banner:
        c.fail("no terminal banner found (stderr.log missing) — run the binary in a shell")
    else:
        c.check(
            banner.get("findings") == n_register,
            "banner findings (%d) == register (%d)" % (banner.get("findings"), n_register),
            "banner findings (%s) != register (%d)" % (banner.get("findings"), n_register),
        )
        sev_sum = sum(banner.get("sev", []))
        c.check(
            sev_sum == banner.get("findings"),
            "banner severity breakdown sums to the total (%d)" % sev_sum,
            "banner severity breakdown sums to %d, total says %s"
            % (sev_sum, banner.get("findings")),
        )

    # -- HTML findings table ---------------------------------------------
    print("\n[2] HTML findings table")
    m = re.search(r"<h2>[^<]*All Findings</h2>.*?<table[^>]*>(.*?)</table>", html, re.S)
    if not m:
        c.fail("no findings table found in the HTML report")
    else:
        rows = len(re.findall(r"<tr", m.group(1))) - 1  # minus the header row
        c.check(
            rows == n_register,
            "HTML findings table rows (%d) == register (%d)" % (rows, n_register),
            "HTML findings table rows (%d) != register (%d)" % (rows, n_register),
        )

    # -- request accounting ----------------------------------------------
    print("\n[3] request accounting")
    m = re.search(r"issued <b>(\d+) HTTP request", doc)
    issued = int(m.group(1)) if m else None
    host_rows = []
    m = re.search(
        r"(?:Egress breakdown[^<]*</h4>)?\s*<table[^>]*>\s*<thead><tr><th>Host</th>"
        r"<th>Requests issued</th></tr></thead><tbody>(.*?)</table>",
        doc,
        re.S,
    )
    if m:
        for row in re.findall(r"<tr>(.*?)</tr>", m.group(1), re.S):
            cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
            if len(cells) >= 2:
                try:
                    host_rows.append(
                        (
                            re.sub(r"<[^>]+>", "", cells[0]).strip(),
                            int(re.sub(r"<[^>]+>", "", cells[1]).strip()),
                        )
                    )
                except ValueError:
                    pass
    egress_total = sum(cnt for _h, cnt in host_rows)
    if issued is None:
        c.fail("report does not state the issued request count")
    elif egress_total == 0:
        c.fail("egress host table is empty — the governor recorded nothing")
    else:
        c.check(
            issued == egress_total,
            "issued requests (%d) == egress host total (%d)" % (issued, egress_total),
            "issued requests (%d) != egress host total (%d)" % (issued, egress_total),
        )

    # -- DNS -------------------------------------------------------------
    print("\n[4] DNS section")
    c.check(
        "DNS Reconnaissance & Zone Transfer" in doc,
        "DNS section present",
        "DNS section missing from the HTML report",
    )

    # -- unexercised surfaces must not read as clean -----------------------
    # Doctrine §15: "an absent finding is never a clean surface". The
    # credential-map sections have no backing discovery module in this build,
    # so they must be labelled NOT EXERCISED rather than showing an empty
    # graph that reads as "nothing found".
    print("\n[4b] unexercised surfaces are not rendered as clean")
    c.check(
        "Credential Map — NOT EXERCISED" in doc,
        "credential map labelled NOT EXERCISED",
        "credential map does not declare itself unexercised",
    )
    c.check(
        "Credential Reuse Heatmap — NOT EXERCISED" in doc,
        "credential reuse heatmap labelled NOT EXERCISED",
        "credential reuse heatmap does not declare itself unexercised",
    )
    c.check(
        "No credentials discovered" not in doc,
        "no misleading 'No credentials discovered' empty state",
        "report claims 'No credentials discovered' although no credential "
        "module ran — that is an implicit clean result",
    )

    # -- §27.16 sub-sections ---------------------------------------------
    print("\n[5] §27.16 red-team sub-sections")
    missing = [t for t in RED_TEAM_SECTIONS if t not in doc]
    c.check(
        not missing,
        "all %d sub-sections rendered" % len(RED_TEAM_SECTIONS),
        "missing sub-sections: %s" % ", ".join(missing),
    )
    empties = []
    for m in re.finditer(r"<h3>(.*?)</h3>(.*?)(?=<h[23]>|$)", doc, re.S):
        title = re.sub(r"<[^>]+>", "", m.group(1)).strip()
        body = re.sub(r"<[^>]+>", " ", m.group(2)).strip()
        if not body:
            empties.append(title)
    c.check(
        not empties,
        "every h3 has content",
        "sub-sections with empty bodies: %s" % ", ".join(empties[:6]),
    )

    # -- coverage --------------------------------------------------------
    print("\n[6] coverage ledger / gaps")
    c.check(
        "coverage" in doc.lower(),
        "coverage section present",
        "coverage/gap section missing from the HTML report",
    )
    ledger = find_file(run, "coverage_ledger.md")
    c.check(
        ledger is not None,
        "coverage ledger written: %s" % (os.path.relpath(ledger, run) if ledger else "-"),
        "coverage_ledger.md missing from the assessment state",
    )

    # -- §30 persistent state --------------------------------------------
    print("\n[7] §30 persistent assessment state")
    state = find_file(run, "state.md")
    if state:
        st = io.open(state, encoding="utf-8").read()
        for needle in ("Current Phase", "Next Recommended Action"):
            c.check(
                needle.lower() in st.lower(),
                "state.md contains %s" % needle,
                "state.md missing %s" % needle,
            )
    else:
        c.fail("state.md missing")
    for name in ("scope.md", "assets.json", "hypotheses.json", "findings.json", "attack-paths.json"):
        c.check(
            find_file(run, name) is not None,
            "%s present" % name,
            "%s missing" % name,
        )

    # -- evidence pointers ------------------------------------------------
    print("\n[8] evidence references")
    assess_dir = os.path.dirname(state) if state else None
    a_reg = []
    if assess_dir:
        p = os.path.join(assess_dir, "findings.json")
        if os.path.exists(p):
            a = json.load(io.open(p, encoding="utf-8"))
            a_reg = a.get("findings", []) if isinstance(a, dict) else (a or [])
    c.check(
        len(a_reg) == n_register,
        "assessment register matches the report register (%d)" % n_register,
        "assessment register (%d) != report register (%d)" % (len(a_reg), n_register),
    )
    if a_reg:
        missing_ev = []
        for f in a_reg:
            ef = f.get("evidence_file")
            if not ef:
                missing_ev.append("<none for %r>" % f.get("title"))
                continue
            if not os.path.exists(os.path.join(assess_dir or "", "evidence", ef)):
                missing_ev.append(ef)
        c.check(
            not missing_ev,
            "all %d findings reference an existing evidence file" % len(a_reg),
            "evidence files missing: %s" % ", ".join(missing_ev[:5]),
        )
    else:
        c.fail("assessment register is empty — nothing to verify")

    # -- inline JavaScript ------------------------------------------------
    print("\n[9] inline JavaScript")
    scripts = re.findall(r"<script(?![^>]*src=)[^>]*>(.*?)</script>", html, re.S)
    bad = []
    tmpdir = "/tmp/opencode"
    os.makedirs(tmpdir, exist_ok=True)
    for i, sc in enumerate(scripts):
        tmp = os.path.join(tmpdir, "nc_verify_script_%d.js" % i)
        io.open(tmp, "w", encoding="utf-8").write(sc)
        r = subprocess.run(["node", "--check", tmp], capture_output=True, text=True)
        if r.returncode != 0:
            bad.append((i, r.stderr.strip().splitlines()[:3]))
    c.check(
        not bad,
        "all %d inline script block(s) parse" % len(scripts),
        "inline script(s) failed node --check: %s" % bad[:2],
    )

    print("\n%s" % ("ALL CHECKS PASSED" if c.failures == 0 else "%d CHECK(S) FAILED" % c.failures))
    return 1 if c.failures else 0


if __name__ == "__main__":
    sys.exit(main())
