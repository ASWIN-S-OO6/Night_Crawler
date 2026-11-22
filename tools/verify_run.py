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
 11. every OODA turn carries exactly ONE rationale, and the executed
     action is the action the persisted decision log records
 12. the report folder carries the whole artefact set (HTML + MD + JSON +
     CSV)
 13. the finding adjudication is present, complete, and agrees with the
     register (upheld + rejected == every candidate; every rejection
     carries a reason; the judge's citations come from the register)
 14. the specialist sub-agents are recorded, their vocabulary was
     respected, and their work is attributed
 15. every attack-path step is an *existence proof* (expose / validate /
     corroborate) and none of them proposes payload delivery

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
    """Locate the **canonical** report folder's `report.html`.

    A run produces two copies of the report: the canonical one in
    `nightcrawler_<target>_<timestamp>/` and a copy inside the §30
    assessment tree (`assessments/<id>/reports/`). The canonical folder is
    the one the operator is handed — it carries the whole artefact set —
    so the artefact checks must run against it. The walk is the fallback
    for a run that only has the assessment tree.
    """
    try:
        entries = sorted(os.listdir(run))
    except OSError:
        entries = []
    for name in entries:
        if name.startswith("nightcrawler_"):
            candidate = os.path.join(run, name, "report.html")
            if os.path.exists(candidate):
                return candidate
    hits = []
    for root, _dirs, files in os.walk(run):
        for f in files:
            if f == "report.html":
                hits.append(os.path.join(root, f))
    return sorted(hits)[0] if hits else None


def find_stderr(run):
    """Locate the terminal log.

    The banner lives on stderr. Operators redirect it wherever they like,
    so the log is looked for in the run directory first and in its parent
    second (the common `> out/… 2> logs/stderr.log` layout ends up beside
    the output directory rather than inside it).
    """
    for candidate in (
        os.path.join(run, "stderr.log"),
        os.path.join(os.path.dirname(os.path.abspath(run)), "stderr.log"),
    ):
        if os.path.exists(candidate):
            return candidate
    return os.path.join(run, "stderr.log")


def find_file(run, name):
    for root, _dirs, files in os.walk(run):
        if name in files:
            return os.path.join(root, name)
    return None


def evidence_blob(finding):
    """Everything the engine recorded about a finding, lowercased.

    The judge's citations are verified against the finding's own evidence,
    title, description and affected asset — the same haystack the Rust
    `judge_citations_hold` builds. The checker mirrors it so a citation
    that the engine would have rejected cannot pass here either.
    """
    if not isinstance(finding, dict):
        return ""
    evidence = finding.get("evidence")
    if isinstance(evidence, list):
        evidence = "\n".join(str(e) for e in evidence)
    parts = [
        str(finding.get("title") or ""),
        str(evidence or ""),
        str(finding.get("description") or ""),
        str(finding.get("affected") or ""),
    ]
    return "\n".join(parts).lower()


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
    stderr_path = find_stderr(run)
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

    # -- report folder contents -------------------------------------------
    # The export is a *folder*, not a loose file: the graphical HTML
    # deliverable, the text report, the JSON evidence bundle and the CSV
    # spreadsheet all belong to the same engagement and must travel
    # together. A missing member means the operator cannot hand over the
    # artefact they actually wanted.
    print("\n[1b] report folder artefacts")
    for name, why in (
        ("report.html", "the shareable graphical deliverable"),
        ("report.md", "the text report"),
        ("findings.json", "the machine-readable evidence bundle"),
        ("findings.csv", "the findings spreadsheet"),
    ):
        p = os.path.join(report_dir, name)
        c.check(
            os.path.exists(p) and os.path.getsize(p) > 0,
            "%s present — %s" % (name, why),
            "%s missing or empty in the report folder — %s" % (name, why),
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

    # -- decision trace ----------------------------------------------------
    # The defect this exists for: the model stated one direction and the
    # engine dispatched a different action, so the trace said "directory
    # enumeration" while `subdomain_enum` ran. Two properties make that
    # impossible to miss:
    #
    #   1. every OODA turn carries exactly ONE rationale line, so the
    #      operator sees one account of the turn, not two;
    #   2. the action the trace says was executed is the action the
    #      persisted decision log records.
    print("\n[10] OODA decision trace")
    trace = ""
    if os.path.exists(stderr_path):
        trace = strip_ansi(io.open(stderr_path, encoding="utf-8", errors="replace").read())
    turns = []
    pending = []
    for line in trace.splitlines():
        m = re.search(r"⚡ Act: Executing (\S+) \(depth (\d+)\)", line)
        if m:
            turns.append((m.group(1), pending))
            pending = []
        else:
            pending.append(line)
    if not turns:
        c.ok("no OODA turns in the trace (fixed-phase run) — trace check skipped")
    else:
        bad_turns = []
        for action, block in turns:
            rationale_lines = [
                ln
                for ln in block
                if "↳ AI rationale:" in ln
                or "↳ planner rationale:" in ln
                or "🎯 " in ln
            ]
            if len(rationale_lines) != 1:
                bad_turns.append((action, len(rationale_lines)))
        c.check(
            not bad_turns,
            "every turn carries exactly one rationale (%d turn(s))" % len(turns),
            "turn(s) with a wrong number of rationale lines: %s" % bad_turns[:5],
        )
        decisions = []
        if isinstance(reg_doc, dict):
            decisions = reg_doc.get("ai_decisions", []) or []
        persisted = [d.get("decision", "") for d in decisions if isinstance(d, dict)]
        executed = [a for a, _ in turns]
        c.check(
            persisted == executed,
            "executed actions match the persisted decision log (%d)" % len(executed),
            "executed actions %s != persisted decisions %s"
            % (executed[:6], persisted[:6]),
        )
        # A model-driven run must not be *silently* replaced by the planner.
        #
        # Doctrine §18.3 distinguishes a veto (the model is re-prompted) from
        # a handover (the engine takes the next move). A handover is legal —
        # §18.4 requires it to be announced — so the invariant is not "the
        # planner never ran" but "every planner turn was preceded by an
        # explicit announcement". A run where the planner silently took over
        # is a misrepresentation of who drove the engagement.
        planner_turns = sum(
            1
            for _a, block in turns
            if any("↳ planner rationale:" in ln for ln in block)
        )
        announced = "handing the next move to the deterministic planner" in trace
        if planner_turns == 0:
            c.check(
                True,
                "every turn was model-driven (0 planner turn(s))",
                "",
            )
        else:
            c.check(
                announced,
                "the %d planner turn(s) were announced as a handover"
                % planner_turns,
                "%d turn(s) were taken by the deterministic planner without an "
                "announced handover" % planner_turns,
            )

    # -- finding adjudication ---------------------------------------------
    # Doctrine §13.5 makes the adversarial gate a requirement: a candidate
    # stays a hypothesis until it has been argued down. The three roles'
    # exchange has to be visible in the deliverable, and the register must
    # agree with it — every finding the report lists was upheld, every
    # finding that was thrown out is recorded with the reason, and the
    # judge's citations come from evidence the engagement actually holds.
    print("\n[11] finding adjudication")
    adj = reg_doc.get("adjudication") if isinstance(reg_doc, dict) else None
    rejected = (reg_doc.get("rejected_findings") or []) if isinstance(reg_doc, dict) else []
    if adj is None:
        c.fail(
            "no adjudication record in the results bundle — the findings were "
            "never argued down"
        )
    else:
        upheld = adj.get("upheld") or []
        rejected_in_adj = adj.get("rejected") or []
        c.check(
            len(upheld) + len(rejected_in_adj) > 0,
            "the adjudication recorded %d verdict(s)"
            % (len(upheld) + len(rejected_in_adj)),
            "the adjudication recorded no verdicts at all",
        )
        c.check(
            len(upheld) == n_register,
            "every surviving finding was upheld (%d upheld == %d in the register)"
            % (len(upheld), n_register),
            "%d finding(s) in the register but %d upheld judgement(s)"
            % (n_register, len(upheld)),
        )
        c.check(
            len(rejected_in_adj) == len(rejected),
            "the rejected list agrees with the bundle (%d)" % len(rejected),
            "the adjudication rejected %d but the bundle lists %d"
            % (len(rejected_in_adj), len(rejected)),
        )
        no_reason = [
            r.get("title", "?")
            for r in rejected_in_adj
            if not (r.get("reason") or "").strip()
        ]
        c.check(
            not no_reason,
            "every rejected finding carries a reason",
            "rejected finding(s) without a reason: %s" % no_reason[:4],
        )
        # A judge that cites evidence the register does not hold has had its
        # verdict taken back by the deterministic gate. If such a judgement
        # is still sitting in the bundle as "upheld", the gate is not
        # working.
        #
        # The match is by title, then by *which* register entry with that
        # title actually holds the citation. Two different probes can
        # legitimately produce findings with the same title ("Broken
        # Access Control — missing authentication on object endpoint" from
        # a specialist and from the main suite, say), and checking the
        # citation against only the first of them flagged a perfectly good
        # judgement as fabricated.
        title_haystacks = {}
        for f in reg_list:
            if isinstance(f, dict):
                title_haystacks.setdefault(f.get("title") or "", []).append(
                    evidence_blob(f)
                )
        bad_citations = []
        for j in upheld:
            ev = j.get("evidence") or []
            if not ev:
                # Decided by the deterministic gate — no citation required.
                continue
            haystacks = title_haystacks.get(j.get("finding") or "", [])
            if not any(
                any((e or "").strip().lower() in h for e in ev) for h in haystacks
            ):
                bad_citations.append(j.get("finding"))
        c.check(
            not bad_citations,
            "every upheld judgement cites evidence the register holds",
            "judgement(s) cited evidence the register does not hold: %s"
            % bad_citations[:4],
        )
        c.check(
            bool((adj.get("judged_by") or "").strip()),
            "the adjudication names the deciding authority",
            "the adjudication does not say who decided the verdicts",
        )
        c.check(
            "Finding Adjudication" in doc,
            "the adjudication section is in the HTML report",
            "the adjudication section is missing from the HTML report",
        )

    # -- specialist sub-agents --------------------------------------------
    # The planner may create a bounded specialist for a fundamentally
    # different question. Its vocabulary is a hard boundary, its work is
    # attributed, and its verdict is visible in the report.
    print("\n[12] specialist sub-agents")
    subs = (reg_doc.get("subagents") or []) if isinstance(reg_doc, dict) else []
    if not subs:
        c.fail("no sub-agent record in the results bundle")
    else:
        names = [s.get("name", "?") for s in subs]
        c.check(
            len(set(names)) == len(names),
            "every sub-agent has a distinct name (%s)" % ", ".join(names),
            "duplicate sub-agent name(s): %s" % names,
        )
        known_status = ("PLANNED", "RUNNING", "COMPLETED", "FAILED", "REJECTED")
        bad_status = [
            s.get("name") for s in subs if s.get("status") not in known_status
        ]
        c.check(
            not bad_status,
            "every sub-agent carries a known status",
            "sub-agent(s) with an unknown status: %s" % bad_status[:4],
        )
        outside = []
        for s in subs:
            granted = s.get("actions_allowed") or []
            for st in s.get("steps") or []:
                if granted and st.get("action") not in granted:
                    outside.append(
                        "%s/%s" % (s.get("name"), st.get("action"))
                    )
        c.check(
            not outside,
            "no sub-agent ran an action outside its granted vocabulary",
            "sub-agent(s) ran an action outside their vocabulary: %s" % outside[:4],
        )
        claimed = []
        for s in subs:
            claimed.extend(s.get("findings") or [])
        unknown_claims = [
            t for t in claimed if t not in {f.get("title") for f in reg_list if isinstance(f, dict)}
        ]
        c.check(
            not unknown_claims,
            "every finding a specialist claims is in the register",
            "specialist claim(s) not in the register: %s" % unknown_claims[:4],
        )
        # The attribution key is the evidence, not the title: two probes can
        # produce the same title, and attributing by title alone would name
        # a specialist that never established the finding.
        mismatched = []
        for s in subs:
            for cl in s.get("claimed") or []:
                matches = [
                    f
                    for f in reg_list
                    if isinstance(f, dict)
                    and f.get("title") == cl.get("title")
                    and (f.get("evidence") or "") == (cl.get("evidence") or "")
                ]
                if not matches:
                    mismatched.append(
                        "%s/%s" % (s.get("name"), cl.get("title"))
                    )
        c.check(
            not mismatched,
            "every specialist claim matches a register entry by title AND evidence",
            "specialist claim(s) with no matching register entry: %s"
            % mismatched[:4],
        )
        c.check(
            "Sub-Agents" in doc,
            "the sub-agent section is in the HTML report",
            "the sub-agent section is missing from the HTML report",
        )
        for s in subs:
            if s.get("status") in ("COMPLETED", "FAILED") and s.get("name"):
                c.check(
                    s.get("name") in doc,
                    "sub-agent '%s' is named in the HTML report" % s.get("name"),
                    "sub-agent '%s' is missing from the HTML report" % s.get("name"),
                )

    # -- attack paths are existence proofs --------------------------------
    # An attack path proves that a vulnerability EXISTS. It is not an
    # exploitation recipe: payload delivery belongs to the separate
    # recommendations section, which is advice rather than proof.
    print("\n[13] attack paths are existence proofs")
    paths = (reg_doc.get("attack_paths") or []) if isinstance(reg_doc, dict) else []
    if not paths:
        c.fail("no attack paths in the results bundle")
    else:
        allowed_kinds = ("expose", "validate", "corroborate")
        bad_kind = []
        missing_sev = []
        for p in paths:
            for st in p.get("steps") or []:
                kind = (st.get("kind") or "").strip().lower()
                if kind not in allowed_kinds:
                    bad_kind.append("%s/%s" % (p.get("name"), kind or "(none)"))
                if not (st.get("severity") or "").strip():
                    missing_sev.append("%s/%s" % (p.get("name"), st.get("title")))
        c.check(
            not bad_kind,
            "every attack-path step is an existence proof (expose/validate/corroborate)",
            "attack-path step(s) outside the existence-proof vocabulary: %s" % bad_kind[:5],
        )
        c.check(
            not missing_sev,
            "every attack-path step carries a severity",
            "attack-path step(s) without a severity: %s" % missing_sev[:5],
        )
        markers = (
            "hydra",
            "psexec",
            "password spray",
            "password-spray",
            "brute-force",
            "brute force",
            "msfvenom",
            "meterpreter",
            "reverse shell",
            "reverse-shell",
            "webshell",
            "shell.php",
        )
        offenders = []
        for p in paths:
            for st in p.get("steps") or []:
                blob = " ".join(
                    [
                        str(st.get("title") or ""),
                        str(st.get("tool") or ""),
                        str(st.get("command") or ""),
                    ]
                ).lower()
                for marker in markers:
                    if marker in blob:
                        offenders.append("%s: %s" % (p.get("name"), marker))
                        break
        c.check(
            not offenders,
            "no attack-path step proposes payload delivery",
            "attack-path step(s) read as exploitation: %s" % offenders[:5],
        )
        c.check(
            "Vulnerability Existence Proofs" in doc,
            "the report labels the attack paths as existence proofs",
            "the report does not label the attack paths as existence proofs",
        )

    print("\n%s" % ("ALL CHECKS PASSED" if c.failures == 0 else "%d CHECK(S) FAILED" % c.failures))
    return 1 if c.failures else 0


if __name__ == "__main__":
    sys.exit(main())
