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
  16. the report does not lie about who drove the engagement (AI-driven runs
     never claim the agent was offline)
  17. hardening notes are quarantined — present in their own section, absent
     from the findings register and the findings table
  18. kill-chain stages carry honest statuses (no unreached stage is
     labelled "pending")
  19. the API endpoint table is collapsed on (method, path, type) with no
     repeated routes
  20. scope refusals are grouped by host and the detail list is capped
  21. every finding's exploitation guidance carries its "not executed" rail
     and an explicit proof basis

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
import shutil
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


def json_value_after(html, marker):
    """Parse the JSON value that follows `marker` in a document.

    The chart payloads are emitted as `const NAME = <json>;` inside a
    `<script>` block, and the dashboard's own state as
    `window.NC_DASHBOARD = <json>;`. A regular expression cannot find
    the end of such a value — a finding's title can contain `];` — so
    this scans forward while tracking bracket depth and string state,
    which is what the Rust test helper does.
    """
    idx = html.find(marker)
    if idx < 0:
        return None
    i = idx + len(marker)
    while i < len(html) and html[i].isspace():
        i += 1
    if i >= len(html) or html[i] not in "[{":
        return None
    opener = html[i]
    closer = "]" if opener == "[" else "}"
    depth = 0
    in_string = False
    escaped = False
    while i < len(html):
        ch = html[i]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == opener:
                depth += 1
            elif ch == closer:
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(html[idx + len(marker) : i + 1])
                    except ValueError:
                        return None
        i += 1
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


def citation_holds(citation, haystack):
    """Whether one citation is supported by the finding's own evidence.

    This mirrors the Rust authority `adjudication::judge_citations_hold`
    exactly:

      * a citation that appears verbatim in the haystack holds;
      * otherwise a citation of 24+ characters holds when at least half of
        its words of 5+ characters appear in the haystack — the roles
        paraphrase the evidence rather than reproducing it byte-for-byte;
      * an empty citation never holds.

    The two implementations must agree. A verifier that is stricter than
    the engine flags legitimate judgements as fabricated, and a verifier
    that is looser than the engine lets a fabricated citation through.
    """
    c = (citation or "").strip().lower()
    if not c:
        return False
    if c in haystack:
        return True
    if len(c) >= 24:
        words = [w for w in c.split() if len(w) >= 5]
        if words:
            hits = sum(1 for w in words if w in haystack)
            return hits * 2 >= len(words)
    return False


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

    # The results-schema version the bundle was written with.
    #
    # A bundle written by an older engine cannot satisfy checks about
    # features that engine did not have — demanding a specialist record
    # from a run that predates delegation would fail a *correct* archive.
    # The schema version makes the distinction explicit and machine-
    # checkable instead of leaving it to guesswork.
    _meta = reg_doc.get("meta") if isinstance(reg_doc, dict) else {}
    schema_version = 0
    if isinstance(_meta, dict):
        try:
            schema_version = int(_meta.get("schema_version") or 0)
        except (TypeError, ValueError):
            schema_version = 0
    # The first schema that carried the sub-agent and attack-path records.
    SCHEMA_WITH_SPECIALISTS = 2
    legacy_bundle = schema_version < SCHEMA_WITH_SPECIALISTS

    print("[1] banner vs findings register")
    if not os.path.exists(stderr_path):
        # The banner is a *terminal* artefact. A report folder produced by
        # a re-render (`--render-from`) has no live engagement behind it,
        # and an operator who did not capture stderr has nothing to check.
        # The check is skipped rather than failed — but it is skipped
        # loudly, and the end-to-end harness always captures stderr and
        # asserts the banner separately, so the live path stays covered.
        c.ok(
            "no captured terminal output — the banner check needs the live "
            "run's stderr log (skipped, not failed)"
        )
    elif not banner:
        c.fail(
            "the terminal log exists but carries no findings banner — the run "
            "did not complete"
        )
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
        # An empty register is a legitimate outcome: doctrine §13.5 says
        # "zero confirmed findings is a valid outcome". Failing the run
        # because the target had nothing to find would make the checker
        # demand findings from an engagement that honestly found none.
        #
        # What still has to hold is the *shape*: the assessment register
        # and the report register have to agree, and both have to be
        # empty — which is the check above.
        c.ok(
            "the assessment register is empty — the engagement found nothing "
            "to verify (a valid outcome, doctrine §13.5)"
        )

    # -- inline JavaScript ------------------------------------------------
    print("\n[9] inline JavaScript")
    scripts = re.findall(r"<script(?![^>]*src=)[^>]*>(.*?)</script>", html, re.S)
    bad = []
    tmpdir = "/tmp/opencode"
    os.makedirs(tmpdir, exist_ok=True)
    # `node --check` is the strongest available syntax check, but node is an
    # optional tool: on a host without it the check must SKIP, not abort the
    # whole verification run. A missing validator is not a broken report.
    node = shutil.which("node")
    if node is None:
        c.ok(
            "node is not installed — the %d inline script block(s) were not "
            "syntax-checked (skipped, not failed)" % len(scripts)
        )
    else:
        for i, sc in enumerate(scripts):
            tmp = os.path.join(tmpdir, "nc_verify_script_%d.js" % i)
            io.open(tmp, "w", encoding="utf-8").write(sc)
            r = subprocess.run([node, "--check", tmp], capture_output=True, text=True)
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
                or "↳ engine rationale:" in ln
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
        if n_register == 0:
            # Nothing was found, so nothing had to be argued down. The
            # exchange is only required when there are candidates.
            c.ok(
                "no adjudication record — there were no candidates to argue "
                "down (the register is empty)"
            )
        else:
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
        #
        # The rule itself mirrors the engine: **every** citation must hold.
        # A verdict that cites one real fragment and one fabricated one is
        # still partly fabricated, and the engine takes it back.
        #
        # The invariant is about the **decision**, not about the model's raw
        # output. An overruled verdict still carries the model's
        # (unverifiable) citations in the record — the operator is entitled
        # to see what was claimed — so the citations alone cannot decide
        # whether the report is honest. What must hold is: every upheld
        # judgement either cites evidence the register holds (and the model
        # decided), or is labelled as decided by the engine's evidence gate
        # (and the report says so).
        title_haystacks = {}
        for f in reg_list:
            if isinstance(f, dict):
                title_haystacks.setdefault(f.get("title") or "", []).append(
                    evidence_blob(f)
                )

        def decider_of(j):
            """Who decided this judgement, mirroring the Rust authority.

            A bundle written before the ``decided_by`` field existed is
            derived from what the engine actually wrote into the rationale
            — the citation gate's own wording is "so the engine's own
            evidence gate decided the verdict instead".
            """
            stored = (j.get("decided_by") or "").strip()
            if stored:
                return stored
            ev = j.get("evidence") or []
            rationale = j.get("rationale") or ""
            if not ev or "engine's own evidence gate decided" in rationale:
                return "engine evidence gate"
            return "model judge"

        bad_citations = []
        mislabelled = []
        for j in upheld:
            ev = j.get("evidence") or []
            decider = decider_of(j)
            if decider == "engine evidence gate":
                # The engine decided. The report must say so, and the
                # model's citations must be shown as overruled rather than
                # as the basis of the verdict.
                if "engine evidence gate" not in doc:
                    mislabelled.append(j.get("finding"))
                continue
            if not ev:
                # Decided by the deterministic gate — no citation required.
                continue
            haystacks = title_haystacks.get(j.get("finding") or "", [])
            if not any(
                all(citation_holds(e, h) for e in ev) for h in haystacks
            ):
                bad_citations.append(j.get("finding"))
        c.check(
            not bad_citations,
            "every model-decided judgement cites evidence the register holds",
            "judgement(s) cited evidence the register does not hold: %s"
            % bad_citations[:4],
        )
        c.check(
            not mislabelled,
            "every engine-decided judgement is labelled as such in the report",
            "judgement(s) the engine decided are not labelled as engine-decided: %s"
            % mislabelled[:4],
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
    #
    # A run that delegated nothing is a legitimate outcome: the planner
    # spawns a specialist when a question is fundamentally different from
    # the main route, not on every engagement. So the check is conditional
    # on the bundle carrying specialists — the *quality* of the delegation
    # is checked when there is delegation, and the absence of it is not a
    # defect.
    #
    # Whether the planner *did* delegate is a property of a particular
    # engagement, not of the deliverable, so the end-to-end harness asserts
    # it per scenario.
    print("\n[12] specialist sub-agents")
    subs = (reg_doc.get("subagents") or []) if isinstance(reg_doc, dict) else []
    if not subs:
        if legacy_bundle:
            c.ok(
                "no sub-agent record — the bundle predates the sub-agent "
                "feature (schema v%d), so there is nothing to check"
                % schema_version
            )
        else:
            c.ok(
                "no sub-agent was spawned — the planner delegated nothing "
                "this engagement (a legitimate outcome)"
            )
        c.check(
            "Sub-Agents" in doc or "sub-agent" in doc.lower(),
            "the sub-agent section is present in the report",
            "the sub-agent section is missing from the HTML report",
        )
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
        #
        # The evidence arm has to survive the **root-cause collapse**: the
        # engine merges findings that share a root cause into one entry and
        # concatenates their evidence, so the evidence the specialist
        # recorded is still *inside* the survivor but no longer byte-
        # identical to it. The rule is therefore the one the engine uses —
        # the title must match exactly, and the claim's evidence must be
        # the survivor's evidence or be contained in it, with the survivor
        # strictly longer.
        def claim_matches(cl, f):
            if not isinstance(f, dict):
                return False
            if (cl.get("title") or "") != (f.get("title") or ""):
                return False
            claim = (cl.get("evidence") or "").strip()
            have = (f.get("evidence") or "").strip()
            if not claim:
                return False
            if claim == have:
                return True
            return (
                len(claim) >= 24
                and len(have) > len(claim)
                and claim in have
            )

        mismatched = []
        for s in subs:
            for cl in s.get("claimed") or []:
                matches = [
                    f
                    for f in reg_list
                    if claim_matches(cl, f)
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
        if n_register == 0:
            # No findings means there is no condition to chain. A run with
            # an empty register and an empty path list is consistent.
            c.ok(
                "no attack paths — there were no findings to chain into an "
                "existence-proof path (the register is empty)"
            )
        elif legacy_bundle:
            # The bundle predates attack-path generation: the engine that
            # wrote it could not build an existence-proof chain, so there
            # is nothing in it to check. The renderer cannot invent the
            # chains the run never produced.
            c.ok(
                "no attack paths — the bundle predates attack-path generation "
                "(schema v%d), so there is nothing to check" % schema_version
            )
        else:
            c.fail(
                "no attack paths in the results bundle — %d finding(s) were "
                "recorded but no existence-proof chain was produced" % n_register
            )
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

    # -- the report must not lie about who drove the engagement ------------
    # The defect this exists for: an AI-driven run rendered a summary that
    # said the agent was offline, because the summary keyed off the
    # model's *prose summary* (which may legitimately be absent) instead of
    # off the decision log (which is the record of who acted).
    print("\n[14] driver provenance in the report")
    decisions = (reg_doc.get("ai_decisions") or []) if isinstance(reg_doc, dict) else []
    ai_dec = sum(
        1
        for d in decisions
        if isinstance(d, dict) and str(d.get("stage") or "").startswith("recursive-")
    )
    planner_dec = sum(
        1
        for d in decisions
        if isinstance(d, dict) and str(d.get("stage") or "").startswith("deterministic-")
    )
    lowered = doc.lower()
    if ai_dec > 0:
        c.check(
            "agent was offline" not in lowered
            and "ai agent was offline" not in lowered,
            "an AI-driven run does not claim the agent was offline",
            "the report claims the agent was offline although %d model decision(s) "
            "were recorded" % ai_dec,
        )
        c.check(
            "the model did not drive this engagement" not in lowered,
            "an AI-driven run does not claim the model did not drive",
            "the report says the model did not drive the engagement although %d "
            "model decision(s) were recorded" % ai_dec,
        )
    if ai_dec > 0 and planner_dec == 0:
        c.check(
            "AI-DRIVEN" in doc,
            "the executive summary carries the AI-DRIVEN badge",
            "the executive summary does not state that the run was AI-driven",
        )
    elif ai_dec > 0 and planner_dec > 0:
        c.check(
            "MIXED" in doc,
            "the executive summary carries the MIXED badge",
            "a run driven by both the model and the planner does not say so",
        )
    elif ai_dec == 0 and planner_dec > 0:
        c.check(
            "PLANNER-ONLY" in doc
            and "the model did not drive this engagement" in lowered,
            "a planner-only run announces that the model did not drive",
            "a planner-only run does not announce the degradation",
        )
    if decisions:
        c.check(
            "AI Agent Decisions" in doc,
            "the decision list is in the report",
            "the AI Agent Decisions section is missing from the report",
        )

    # -- hardening notes must not be findings ------------------------------
    # Doctrine §13.6: a low-yield misconfiguration (permissive CORS without
    # credentials) is a real observation but not a standalone finding. The
    # report keeps it — in its own section — but it must never reach the
    # findings table, the risk score or the remediation tracker.
    print("\n[15] hardening notes are quarantined")
    rt = (reg_doc.get("redteam") or {}) if isinstance(reg_doc, dict) else {}
    rt_tests = []
    for bucket in ("sqli", "xss", "access_control", "enumeration", "injection"):
        rt_tests.extend(rt.get(bucket) or [])
    notes = [
        t for t in rt_tests if isinstance(t, dict) and t.get("category") == "Hardening Note"
    ]
    note_titles = {("%s — %s" % (t.get("category"), t.get("technique"))) for t in notes}
    leaked = [
        f.get("title")
        for f in reg_list
        if isinstance(f, dict) and f.get("title") in note_titles
    ]
    c.check(
        not leaked,
        "no hardening note reached the findings register",
        "hardening note(s) in the findings register: %s" % leaked[:4],
    )
    m = re.search(
        r"<h2>[^<]*All Findings</h2>.*?<table[^>]*>(.*?)</table>", html, re.S
    )
    table_html = m.group(1) if m else ""
    table_leak = [t for t in note_titles if t and htmlmod.escape(t) in table_html]
    c.check(
        not table_leak,
        "no hardening note appears in the findings table",
        "hardening note(s) in the findings table: %s" % table_leak[:4],
    )
    c.check(
        "Hardening Notes" in doc,
        "the Hardening Notes section is present",
        "the Hardening Notes section is missing from the report",
    )
    # The risk-score headline must count the same findings the table lists.
    crit = sum(
        1
        for f in reg_list
        if isinstance(f, dict)
        and str(f.get("severity") or "").upper().replace("_", "") in ("CRITICAL", "CRITICAL")
    )
    m = re.search(r"CRITICAL FINDINGS</div>\s*</div>", doc)
    m2 = re.search(r">(\d+)</div>\s*<div class=\"muted\"[^>]*>CRITICAL FINDINGS", doc)
    if m2:
        c.check(
            int(m2.group(1)) == crit,
            "the headline critical count (%d) matches the register" % crit,
            "the headline critical count (%s) != the register (%d)"
            % (m2.group(1), crit),
        )

    # -- kill-chain statuses -----------------------------------------------
    # A stage the engagement never entered is "not reached", not "pending":
    # "pending" implies the work is queued and will happen, which is a
    # claim about a future the engagement never made.
    print("\n[16] kill-chain statuses")
    m = re.search(r"const killChainPhases\s*=\s*(\[.*?\]);", html, re.S)
    if not m:
        c.fail("the kill-chain phase data is not embedded in the report")
    else:
        try:
            phases = json.loads(m.group(1))
        except ValueError as exc:
            phases = []
            c.fail("the kill-chain phase data is not valid JSON: %s" % exc)
        allowed = ("completed", "active", "not-reached", "pending")
        bad_status = [
            p.get("id") for p in phases if p.get("status") not in allowed
        ]
        c.check(
            not bad_status,
            "every kill-chain stage carries a known status (%d stage(s))" % len(phases),
            "kill-chain stage(s) with an unknown status: %s" % bad_status[:4],
        )
        c.check(
            not any(p.get("status") == "pending" for p in phases),
            "no unreached stage is labelled 'pending'",
            "kill-chain stage(s) labelled 'pending': %s"
            % [p.get("id") for p in phases if p.get("status") == "pending"],
        )
        c.check(
            any(p.get("status") == "not-reached" for p in phases)
            or len(phases) == 0,
            "unreached stages are labelled 'not reached'",
            "no stage is marked 'not-reached' even though the run did not "
            "reach every kill-chain stage",
        )

    # -- API endpoint table is collapsed ------------------------------------
    print("\n[17] API endpoint table is de-duplicated")
    m = re.search(
        r"<h2>[^<]*API Endpoints Discovered</h2>(.*?)<h2", html, re.S
    )
    if not m:
        if reg_doc.get("api_endpoints"):
            c.fail("API endpoints were discovered but the API section is missing")
        else:
            c.ok("no API endpoints discovered — table check skipped")
    else:
        m2 = re.search(r"<table[^>]*>(.*?)</table>", m.group(1), re.S)
        routes = []
        if m2:
            for row in re.findall(r"<tr>(.*?)</tr>", m2.group(1), re.S):
                cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
                if len(cells) >= 3:
                    key = tuple(
                        re.sub(r"<[^>]+>", "", cc).strip() for cc in cells[:3]
                    )
                    routes.append(key)
        dupes = {}
        for k in routes:
            dupes[k] = dupes.get(k, 0) + 1
        repeated = [k for k, n in dupes.items() if n > 1]
        c.check(
            not repeated,
            "the API table lists %d distinct route(s) with no repeats" % len(routes),
            "the API table repeats %d route(s): %s"
            % (len(repeated), repeated[:3]),
        )
        raw = len(reg_doc.get("api_endpoints") or [])
        if raw:
            c.check(
                len(routes) <= raw,
                "the collapsed table is no larger than the raw discovery set (%d <= %d)"
                % (len(routes), raw),
                "the collapsed table (%d rows) is larger than the raw discovery "
                "set (%d rows)" % (len(routes), raw),
            )

    # -- scope refusals are capped ------------------------------------------
    print("\n[18] scope refusals are grouped and capped")
    denials = reg_doc.get("scope_denials") or []
    if not denials:
        c.ok("no scope refusals recorded")
    else:
        c.check(
            len(denials) >= 0 and "Scope enforcement — refused requests" in doc,
            "the refused requests are reported (%d refusal(s))" % len(denials),
            "scope refusals were recorded but are not reported in the HTML",
        )
        m = re.search(
            r"Scope enforcement — refused requests</h4>(.*?)(?=<h[34]>|$)", doc, re.S
        )
        if m:
            items = re.findall(r"<li[^>]*>(.*?)</li>", m.group(1), re.S)
            c.check(
                len(items) <= 10,
                "the refusal detail list is capped at 10 entries (%d shown)"
                % len(items),
                "the refusal detail list shows %d entries — it is not capped"
                % len(items),
            )
            c.check(
                "Refused host" in m.group(1),
                "the refusals are grouped by host",
                "the refusals are not grouped by host",
            )

    # -- exploitation guidance is never a record of exploitation ------------
    print("\n[19] exploitation guidance carries its safety rail")
    m = re.search(r"const NC_FINDING_DETAILS\s*=\s*(\[.*?\]);", html, re.S)
    if not m:
        if n_register == 0:
            c.ok(
                "no drill-down payload — there are no findings to drill into "
                "(the register is empty)"
            )
        else:
            c.fail("the finding drill-down payload is not embedded in the report")
    else:
        try:
            details = json.loads(m.group(1))
        except ValueError as exc:
            details = []
            c.fail("the finding drill-down payload is not valid JSON: %s" % exc)
        c.check(
            len(details) == n_register,
            "every register entry has a drill-down (%d)" % len(details),
            "%d register entr(y/ies) but %d drill-down payload(s)"
            % (n_register, len(details)),
        )
        no_guidance = [
            d.get("title")
            for d in details
            if not (d.get("exploitation") or {}).get("steps")
        ]
        c.check(
            not no_guidance,
            "every finding carries exploitation guidance",
            "finding(s) with no exploitation guidance: %s" % no_guidance[:4],
        )
        bad_rail = [
            d.get("title")
            for d in details
            if "not executed" not in (d.get("exploitation") or {}).get("safety", "").lower()
        ]
        c.check(
            not bad_rail,
            "every guidance block states it was not executed",
            "guidance block(s) without the 'not executed' rail: %s" % bad_rail[:4],
        )
        c.check(
            "NOT executed against the target" in html,
            "the drill-down carries the 'NOT executed against the target' rail",
            "the drill-down does not carry the 'NOT executed against the target' rail",
        )
        allowed_basis = (
            "executed-live",
            "static-analysis-unexecuted",
            "unverified",
        )
        bad_basis = [
            "%s/%s" % (d.get("title"), d.get("proof_basis"))
            for d in details
            if d.get("proof_basis") not in allowed_basis
        ]
        c.check(
            not bad_basis,
            "every finding states its proof basis",
            "finding(s) with an unknown proof basis: %s" % bad_basis[:4],
        )
        # A CVE-derived finding is a static conclusion, never a live one.
        false_live = [
            d.get("title")
            for d in details
            if d.get("proof_basis") == "executed-live"
            and d.get("cve")
            and not d.get("technique")
        ]
        c.check(
            not false_live,
            "no CVE finding claims an executed-live proof without a probe",
            "CVE finding(s) claiming an executed-live proof: %s" % false_live[:4],
        )

    # -- the dashboard's cross-filter is wired to elements that exist ------
    #
    # The dashboard's behaviour is entirely in JavaScript, and the build
    # host has no JavaScript engine — so a selector that matches nothing
    # ships silently and the operator opens a report whose filters look
    # real and do nothing. These checks assert the *contract* the script
    # relies on: every container it queries exists, every id it filters
    # on resolves against the dashboard payload, and every section carries
    # the summary the reader is meant to read it with.
    print("\n[20] dashboard cross-filter wiring")
    m = re.search(r"window\.NC_DASHBOARD\s*=\s*", html)
    dashboard = json_value_after(html, "window.NC_DASHBOARD =") if m else None
    if not dashboard:
        c.fail("the dashboard payload (window.NC_DASHBOARD) is not embedded in the report")
        dashboard = {}

    for container in (
        "findings-table",
        "vuln-heatmap",
        "vuln-timeline",
        "network-topology",
        "attack-paths-interactive",
    ):
        c.check(
            ('id="%s"' % container) in html,
            "the dashboard container #%s exists" % container,
            "the dashboard container #%s does not exist — the cross-filter "
            "would silently do nothing" % container,
        )

    if dashboard:
        payload_findings = dashboard.get("findings", [])
        known = set(f.get("id") for f in payload_findings)
        c.check(
            len(payload_findings) == n_register,
            "the dashboard payload carries every register finding (%d)" % len(payload_findings),
            "the dashboard payload carries %d finding(s) but the register has %d"
            % (len(payload_findings), n_register),
        )
        # Every id the page attributes to a finding must resolve against
        # the payload; a dangling id filters nothing.
        dangling = []
        for attr in re.findall(r'data-fid="([^"]*)"', html):
            if attr and attr not in known:
                dangling.append(attr)
        for attr in re.findall(r'data-fids="([^"]*)"', html):
            for one in [x.strip() for x in attr.split(",") if x.strip()]:
                if one not in known:
                    dangling.append(one)
        c.check(
            not dangling,
            "every finding id on the page resolves against the dashboard payload",
            "the page carries finding id(s) the payload does not know: %s"
            % sorted(set(dangling))[:6],
        )
        # The chart payloads are rendered by D3 from embedded JSON, so
        # their links are checked here rather than in the static markup.
        for marker in (
            "vulnHeatmapData = ",
            "vulnTimelineData = ",
            "interactiveAttackPaths = ",
        ):
            items = json_value_after(html, marker)
            if items is None:
                c.fail("the %s payload is not embedded in the report" % marker.strip(" ="))
                continue
            bad = []
            for item in items:
                ids = []
                if item.get("fid"):
                    ids.append(item["fid"])
                ids.extend(item.get("fids") or [])
                for one in ids:
                    if one not in known:
                        bad.append(one)
            c.check(
                not bad,
                "the %s payload links only to known findings" % marker.strip(" ="),
                "the %s payload links to unknown finding id(s): %s"
                % (marker.strip(" ="), sorted(set(bad))[:6]),
            )

    # Every section carries a "what this means" summary, and the sidebar
    # has one link per section — an unlinked section is invisible to a
    # reader navigating the document section by section.
    sections = re.findall(r'data-sec-key="([^"]*)"', html)
    unfilled = html.count("NC_SUMMARY:")
    c.check(
        unfilled == 0,
        "every section carries a rendered summary",
        "%d section summary placeholder(s) were left unfilled" % unfilled,
    )
    nav_links = re.findall(r'class="nc-nav-link"[^>]*href="#nc-sec-', html)
    c.check(
        len(nav_links) >= len(set(sections)) and len(set(sections)) > 0,
        "the sidebar links every section (%d link(s) for %d section(s))"
        % (len(nav_links), len(set(sections))),
        "the sidebar has %d link(s) for %d section(s) — a section is "
        "unreachable from the navigation" % (len(nav_links), len(set(sections))),
    )

    print("\n%s" % ("ALL CHECKS PASSED" if c.failures == 0 else "%d CHECK(S) FAILED" % c.failures))
    return 1 if c.failures else 0

if __name__ == "__main__":
    sys.exit(main())
