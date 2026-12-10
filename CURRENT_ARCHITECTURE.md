# Current Architecture

## Scope and Authority

This document describes the current terminal application in this repository. Source code is authoritative; a display label, prompt, report string, or recommended command is not treated as proof that a capability is integrated.

A capability is called **implemented** only when a corresponding module exists and contains an executable code path. Planned work is listed in `IMPLEMENTATION_ROADMAP.md` rather than presented as current functionality.

## Runtime Shape

Night Crawler is a terminal application with two scan engines and two terminal presentations:

```text
operator
  │
  ▼
src/main.rs
  ├── fixed pipeline ─────────► src/orchestrator.rs
  ├── recursive engine ──────► src/modules/recursive_agent.rs
  ├── plain terminal status ──► phase updates and final summary
  └── interactive console ────► src/tui/app.rs
```

- The default fixed pipeline follows a deterministic sequence of reconnaissance and validation stages.
- `--recursive` selects the evidence-driven observe/orient/decide/act engine.
- A target without `--tui` produces plain terminal progress and a final summary.
- `--tui`, or invoking the binary without a target, starts the interactive terminal operator console.
- The application does not expose a long-running network service interface.

## Command-Line Surface

| Option | Effect |
|---|---|
| `<target>` | IP address or domain to assess |
| `--ports <spec>` | Optional port specification; otherwise the engine chooses a strategy |
| `-c, --concurrency <n>` | TCP connect concurrency; default `400` |
| `--recursive` | Selects the recursive engine instead of the fixed pipeline |
| `--fixed-phases` | Opts out of the OODA agent and runs the fixed phase pipeline |
| `--no-ai` | Disables model access and uses deterministic behavior |
| `--no-pivot` | Prevents an IP target from expanding into domain-based phases |
| `--module <name>` | Selects a red-team suite: `full`, `sqli`, `xss`, `access_control`, `enumeration`, or `injection`; repeatable |
| `--subdomains-list <file>` | Custom subdomain wordlist |
| `--dirs-list <file>` | Custom directory wordlist |
| `--snmp-communities <file>` | Custom SNMP community list |
| `--ad-bind-dn <DN>` | Active Directory bind DN; anonymous by default |
| `--ad-password <PASS>` | AD bind password; `NIGHT_CRAWLER_AD_PASSWORD` takes precedence |
| `--ad-insecure-tls` | Do not verify the LDAPS certificate |
| `--ad-port <port>` | Override the discovered LDAP/GC port (`636` preferred, then `389`, then `3268`) |
| `-o, --output <dir>` | Output root; default `./reports` |
| `--api-key`, `--model`, `--base-url` | Model connection settings |
| `--provider-config <file>` | Provider settings from a configuration file |
| `--config <file>` | Explicit application configuration |
| `--list-models` | Lists models available to the configured provider and exits |
| `--render-from <FINDINGS_JSON>` | Re-renders a full report set from an archived results bundle without contacting the target |
| `--tui` | Starts the interactive terminal operator console |
| `--verbose` | Enables verbose diagnostics |

With no explicit `--module`, the fixed pipeline selects the full red-team operation set when it discovers a web surface. The recursive engine can also invoke selected red-team suites.

## Source Map

| Path | Responsibility |
|---|---|
| `src/main.rs` | CLI parsing, provider resolution, engine selection, terminal progress, final summary |
| `src/orchestrator.rs` | Fixed reconnaissance pipeline, red-team execution, hypotheses, attack paths, report orchestration |
| `src/modules/recursive_agent.rs` | Recursive OODA engine, action dispatch, deterministic planner, evidence-based reporting |
| `src/state.rs` | Thread-safe live state, phase display, findings/signals feed, report-path tracking |
| `src/modules/` | Reconnaissance and protocol modules |
| `src/modules/ad.rs` | Native Active Directory enumeration: paged LDAP, directory inventory, ACL analysis, least-privilege paths |
| `src/adsec.rs` | Windows security-descriptor / ACL / ACE decoder and dangerous-right classification |
| `src/modules/privesc.rs` | LinPEAS-style local privilege-escalation surface read from the running host |
| `src/modules/redteam/` | Shared red-team discovery and five risk suites |
| `src/ai.rs` | Model client, model discovery, token accounting, turn budget |
| `src/agent.rs` | Model prompts, structured decisions, deterministic attack paths and recommendations |
| `src/doctrine.rs` | Prompt doctrine, code-owned untrusted-output rules, nonce-based framing |
| `src/scope.rs` | Operator-derived scope policy and redirect enforcement |
| `src/egress.rs` | Per-host pacing, concurrency, jitter, backoff, and traffic accounting |
| `src/coverage.rs` | Surface/risk coverage ledger and explicit gap semantics |
| `src/assessment.rs` | Persistent assessment state and evidence artifacts |
| `src/planner.rs` | Planner intent binding, plan store, completed-action reconciliation, goal-proof verification |
| `src/subagent.rs` | Specialist sub-agent specification, bounds, and acceptance rules |
| `src/adjudication.rs` | Prosecutor/defender/judge exchange, deterministic confidence gate, citation check |
| `src/report.rs` | Standard report artifacts and assessment persistence trigger |
| `src/report_view.rs` | The single authority on what is a finding: defensible set, hardening notes, proof basis, exploitation guidance |
| `src/report_html.rs` | Self-contained graphical report generation |
| `src/report_dashboard.rs` | Interactive dashboard: canonical finding list, shared filter state, cross-filter script, section navigation and per-section readings |
| `src/surface.rs` | Observed-surface model: service classification, per-service routes, attacker-value ordering, target profiles, edge detection |
| `src/scenario.rs` | Scenario definitions: the target profiles, the specialists each profile needs, the directions they are given |
| `src/modules/service_probe.rs` | The 22 native protocol probes — read-only, single-shot, bounded response and timeouts |
| `src/modules/nse.rs` | The NSE script-family primitive: script enumeration, the safety deny-list, XML extraction, verdict rules |
| `src/modules/cdn.rs` | The edge origin hunt: candidate collection, one governed probe per candidate, the unfiltered-route verdict |
| `src/types.rs` | Shared assessment data structures, results-schema version, findings de-duplication |
| `src/config.rs` | Application, provider, dorking, and scan configuration |
| `src/util.rs` | Target parsing, registrable-domain logic, safe path names, timestamps |
| `tests/dashboard_js.rs` | Runtime proof: the shipped dashboard script executed against the rendered report in a real JS engine |
| `tests/support/dashboard_dom_shim.js` | Minimal DOM for that proof — parses the real HTML, implements only the APIs the dashboard uses |
| `tests/support/chart_dom.js` | Stand-in for the D3 render step; its contract is asserted against the renderer's source |

## Fixed Pipeline

The fixed pipeline in `src/orchestrator.rs` performs these stages:

1. **Target resolution** — parse the target, resolve its address and names, and establish target metadata.
2. **Liveness and enrichment** — use `src/modules/ping.rs`, then enrich TTL, route, and geolocation data through `src/modules/hostinfo.rs` and `src/modules/geo.rs`.
3. **Port strategy and scan** — use `src/modules/nmap.rs` when the external scanner is available; otherwise fall back to the internal TCP scanner in `src/modules/portscan.rs`.
4. **Service and version detection** — collect banners and HTTP/TLS metadata through `src/modules/banner.rs` and `src/modules/tls_capture.rs`.
5. **Vulnerability fingerprinting and CVE mapping** — fingerprint observed products in `src/modules/vulns.rs`, then query the implemented CVE sources through `src/modules/cve.rs`.
6. **Planning** — use the model when connected to select relevant follow-up work; otherwise apply deterministic defaults.
7. **DNS reconnaissance** — collect records and attempt zone transfer through `src/modules/dnsrecon.rs`.
8. **Subdomain discovery** — combine certificate-transparency results and optional dictionary enumeration in `src/modules/subdomain.rs`.
9. **Web and directory discovery** — build HTTP bases and probe paths through `src/modules/banner.rs` and `src/modules/subdir.rs`.
10. **API discovery** — collect endpoint metadata through `src/modules/api_discovery.rs`.
11. **Built-in web checks** — run the internal HTTP probes in `src/modules/webscan.rs`.
12. **Red-team validation** — run the selected suites in `src/modules/redteam/` against the discovered web surface.
13. **Protocol enumeration** — use `src/modules/snmp.rs`, `src/modules/ldap.rs`, `src/modules/netbios.rs`, and `src/modules/smb.rs` as applicable.
13b. **Active Directory enumeration** — `src/modules/ad.rs` reads the directory over LDAPv3 (paged, bounded): the domain identity, the domain controllers, the OUs, the users, the groups, the computers, the trusts, the password policy, and the `nTSecurityDescriptor` of each candidate object. `src/adsec.rs` decodes the descriptors, and the module turns the dangerous grants into least-privilege escalation paths.
13c. **Local privilege-escalation surface** — `src/modules/privesc.rs` reads the running host's real permissions: sudo NOPASSWD, sudoers writability, the SUID/SGID inventory, writable cron and systemd targets, writable PATH directories, writable sensitive files, the Docker socket, user namespaces, and credential-store exposure.
14. **Registration and OSINT** — use `src/modules/whois.rs` and `src/modules/dork.rs`.
15. **Follow-up and pivot analysis** — chain additional actions from combined evidence and construct the entity graph.
16. **Hypotheses and attack paths** — generate hypotheses in `src/modules/hypotheses.rs` and record evidence-based paths.
17. **Assessment analysis and reports** — write standard reports, then persist assessment state.

`src/state.rs` pre-registers 26 display phases. These are progress slots, not a capability contract: some historical labels name external services that the current code does not execute.

## Recursive Engine

`src/modules/recursive_agent.rs` implements an evidence-driven loop:

```text
observe evidence
  → orient against coverage gaps
  → decide with the model or deterministic planner
  → execute a code-owned action
  → record evidence, actions, findings, and coverage
  → repeat until completion or a hard limit
```

### Hard Limits

| Limit | Value |
|---|---|
| Maximum recursion depth | `10` |
| Maximum scan duration | `3600` seconds |
| Consecutive AI failures before permanent deterministic degradation | `2` |
| Recursive wrap-up margin | `3` turns |

The default model budget in `src/ai.rs` is 40 turns, 400,000 prompt tokens, and 120,000 completion tokens. The budget ledger enters a consolidation phase before exhaustion so the agent records a terminal reason instead of ending mid-action.

### Decision Fallback

The deterministic planner is not a temporary retry. After repeated model failures or malformed responses, the recursive engine permanently switches to evidence-driven action selection. The same fallback is used when no model client is available, including `--recursive --no-ai`.

### The Vocabulary Is The Observed Surface

The available-action list is built from the **surface model** — the services
the scan actually found, classified from their banners and their products
first and their port numbers last. Each surface carries its routes, and each
route carries a severity and a rationale, so the model is choosing
*questions* rather than function names. The per-surface primitives are
minted from that model (`surface_probe:redis@6379`, `nse_scan:smb@445`),
which means they do not exist until the target has them.

The binding resolves in a fixed order — named primitive → legacy spelling →
keyword scoring → observed surface — and reads the surface model **live**,
so a direction can always be resolved against the surfaces the scan has
actually found.

The list is ordered by the target's **profile** (`src/surface.rs::profile_for`),
not by the catalogue: the per-surface actions come first, then the general
primitives in the profile's priority order, and `finish` is always last.

### The Scenario Decides The Team

Before the model decides anything, the engine derives the target's profile
and spawns the specialists that profile needs (`src/scenario.rs`). The
delegation is **engine-owned** and runs in the main OODA loop, after the
observation and before the model's decision — so it survives a provider
outage or a degraded model. Each specialist gets a named objective, a
granted vocabulary expanded against the live surface model, and a step
budget; a specialist that proposes an action the main loop already
completed is re-prompted without spending a step.

The edge case is the sharpest version: a target whose responses carry a
CDN/WAF header has an **origin hunt** (`src/modules/cdn.rs`) and an
alternate-port bypass, and both are **high-severity coverage gaps** until
one of them establishes a route to the application.

## Red-Team Architecture

### Discovery

`src/modules/redteam/discovery.rs` is shared discovery infrastructure, not a risk suite. Its read-only discovery pass issues GET requests and harvests:

- links and forms;
- query and form parameter names;
- endpoint-like strings from JavaScript;
- OpenAPI paths and parameters;
- GraphQL endpoints and introspection data;
- object-like endpoint templates.

### Risk Suites

| Suite | Module | Validation approach |
|---|---|---|
| SQL injection | `src/modules/redteam/sqli.rs` | Error, boolean, union, and conditionally enabled time-based differential probes |
| Cross-site scripting | `src/modules/redteam/xss.rs` | Reflected and enabled stored-marker differential probes |
| Access control | `src/modules/redteam/access_control.rs` | Object substitution and path-normalization differential probes |
| Enumeration | `src/modules/redteam/enumeration.rs` | Authentication and metadata response differentials |
| Server-side injection | `src/modules/redteam/injection.rs` | Template, loopback-only SSRF, command, header, and redirect differentials |

The suites compare candidate behavior with an unmodified baseline. A candidate is not promoted merely because a response contains a suspicious string.

### Request Choke Point

Every red-team HTTP request passes through `RedTeamContext::send()` or `send_with_headers()` in `src/modules/redteam/mod.rs`:

```text
request budget → scope check → egress pace/permit → dial
```

| Counter | Meaning |
|---|---|
| `ctx.requests` | Requests admitted by the global budget; never exceeds the configured cap |
| `ctx.dialed` | Requests admitted and actually put on the wire |
| `egress_hosts()` | Per-host traffic seen by the egress governor; the counters sum to `dialed` |

The default full-suite budget is 450 requests. Focused suites use lower caps. Each request has a timeout, and the governor applies per-host pacing and concurrency limits.

### Scope Enforcement

`src/scope.rs` derives the policy from the operator's target:

- a domain target authorizes its registrable domain and subdomains;
- an IP target authorizes that literal and, when pivoting is enabled, the host's own resolved name;
- a discovered host cannot widen the policy;
- each redirect hop is rechecked;
- at most three redirect hops are followed;
- refused requests are retained as enforcement evidence.

The fixed and recursive engines wire this policy into their red-team contexts. It is not a universal gate around every reconnaissance module.

## Evidence and State Model

### Findings Register and Live Feed

| Store | Meaning |
|---|---|
| `ReconResults::vulns` | Authoritative register of validated findings used by reports and terminal counts |
| `AppState::findings` | Live narrative containing both vulnerabilities and observations |

`src/state.rs` tags live entries as `FindingKind::Vulnerability` or `FindingKind::Signal`. Signals are not counted as findings. A successful zone transfer is promoted into the register by `orchestrator::axfr_vuln()` as a Critical, `CONFIRMED` finding.

### Coverage Ledger

`src/coverage.rs` records one outcome for each normalized surface/risk-class pair.

| Outcome | Meaning | Closes the pair? |
|---|---|---|
| `Reported` | A finding was produced | Yes |
| `NoIssueFound` | The test ran and no difference from baseline was observed | Yes |
| `RuledOut` | The surface was ruled out with a reason | Yes |
| `NotApplicable` | The risk class does not apply, with a reason | Yes |
| `NeedsFollowUp` | The test was inconclusive | No |
| `NotExercised` | No test ran against an applicable surface | No |

`CoverageOutcome::closes_pair()` is the closure authority. The last two outcomes remain visible gaps in the assessment state, evidence ledger, and report.

## Reports and Persistent Assessment State

### Standard Report Artifacts

`src/report.rs` writes a timestamped directory under the selected output root:

| Artifact | Contents |
|---|---|
| `findings.json` | Complete serialized assessment results |
| `findings.csv` | The findings register as a spreadsheet |
| `link_analysis.mmd` | Mermaid entity graph |
| `link_analysis.json` | Structured entity graph |
| `report.md` | Markdown assessment report |
| `report.html` | Self-contained graphical report |

After writing the HTML report, `src/report.rs` calls `SharedState::set_report_path()`, so terminal presentations can identify the generated report.

### The Report Is a View Over the Evidence

The renderer does not decide what a finding is. `src/report_view.rs` is the
single authority: it separates the **defensible findings** (the register
that survived adjudication), the **hardening notes** (real observations
that doctrine §13.6 says are not standalone findings) and the
**substantive observations** (validated but non-promotable probes). Every
section of the HTML — the findings table, the risk score, the remediation
tracker, the ATT&CK map and the executive summary — renders the defensible
set and nothing else.

The dashboard in `src/report_dashboard.rs` follows the same rule. It owns
**one** canonical finding list, derived from `report_view::defensible_findings()`,
and **one** filter state. The findings table's own toolbar writes into that
state rather than filtering independently, so the reader never has to
reconcile two filters over one table. Every other view — the heatmap, the
timeline, the network topology and the attack-path cards — carries
`data-fid` / `data-fids` and is filtered by the same predicate. The sidebar
is derived from the document that was actually produced, and each section
carries a "what this means" reading computed from the engagement's own
evidence.

The dashboard's behaviour is **executed**, not merely inspected.
`tests/dashboard_js.rs` renders the real report, parses the real HTML,
installs the payload the page ships, and evaluates the shipped
`report_dashboard::DASHBOARD_JS` in Boa — a pure-Rust JavaScript engine
that is a `[dev-dependencies]` entry, so it is never compiled into the
shipped binary. `tests/support/dashboard_dom_shim.js` is the DOM (it
parses the real HTML and implements only the APIs the dashboard uses, with
browser semantics); `tests/support/chart_dom.js` stands in for the D3
render step, and a test asserts that stand-in against the renderer's own
source so it cannot silently go stale.

Each finding carries an explicit **proof basis** (`executed-live`,
`static-analysis-unexecuted`, `unverified`) and an **exploitation
guidance** block. The guidance is operator guidance only: it states that it
was not executed against the target, names the preconditions, and travels
with the confidence caveat. Clicking a finding opens a modal drill-down
(Evidence · Reproduction · How to exploit · Remediation · ATT&CK ·
Adjudication) so the sortable table keeps its state.

The proof basis is derived from what the engagement **read**, not from the
family a finding belongs to. A directory escalation path is `executed-live`
because the security descriptor bytes came out of the directory's own
`nTSecurityDescriptor`; a local escalation fact is `executed-live` because
the file's mode came out of the running host's filesystem. Both are
recognised by the **stable machine-generated identifier** the module
assigned, so a reworded title cannot demote them to "unverified" — and the
same identifier drives the guidance family, so a Linux filesystem fact can
never receive `curl` commands.

### Identity Sections

The HTML report carries two identity-specific sections in addition to the
register:

| Section | Contents |
|---|---|
| `🏛️ Active Directory Enumeration` | Directory identity, DC/OU/user/group/computer counts, the domain-controller list, the least-privilege escalation-path table, the group-nesting table, the Kerberoast/AS-REP/delegation candidate lists, the password-policy table, the trusts table, and the coverage notes |
| `🪜 Local Privilege Escalation Surface` | Host, platform and privilege level, every check that ran, the escalation-path table, and the coverage notes |

Both state plainly that **no exploitation was performed**.

### Re-Rendering Without Touching the Target

`--render-from <FINDINGS_JSON>` reconstructs the results from an archived
bundle and calls the same `report::write_reports()` entry point the live
path uses. It is a pure function of the archived evidence: no target is
contacted, and the output tree is the same one a live run produces.

### Persistent Assessment Directory

The same report operation persists an assessment under the output root's `assessments/` directory:

```text
reports/assessments/<assessment-id>/
├── scope.md
├── state.md
├── assets.json
├── hypotheses.json
├── findings.json
├── attack-paths.json
├── evidence/
│   ├── <finding>.md
│   └── coverage_ledger.md
└── reports/
    ├── report.md
    ├── report.html
    └── findings.json
```

`src/assessment.rs` writes this state after each run. `state.md` includes completed phases, important findings, pending hypotheses, coverage gaps, the last action, and a next recommended action. The current code does not provide a command that reads this state and automatically resumes an assessment.

## Current Boundaries

- Scope enforcement covers red-team HTTP requests, not every network operation performed by reconnaissance modules.
- The red-team HTTP client accepts invalid TLS certificates to assess misconfigured targets; this is not certificate validation.
- External process execution is not sandboxed and has no operator approval queue.
- Persistent assessment files are plain text and JSON; there is no engine-managed encryption, access control, retention policy, or secure deletion.
- Display-phase names do not establish external service integrations.
- Model availability and third-party API availability remain runtime dependencies when those features are selected.
- The Active Directory module **reads** the directory; it does not exercise the paths it finds. No replication is requested, no Kerberos ticket is requested, and no recovered credential is used. The local privilege-escalation module reads the host Night Crawler is running on — it is a local-surface assessment, not a remote assessment of the scanned target.
