# Capability Matrix

## Status Definitions

| Status | Definition |
|---|---|
| Implemented | The named module exists and contains an executable path for the capability |
| Partial | The module exists, but the implementation is narrower than the capability name suggests |
| Not implemented | No corresponding implementation module exists |

A CLI option, display label, prompt instruction, report string, or generated command recommendation does not by itself make a capability implemented.

## Host and Network Reconnaissance

| Capability | Module | Status | Implementation notes |
|---|---|---|---|
| Host liveness | `src/modules/ping.rs` | Implemented | System ping with TCP-connect fallback |
| TTL-based operating-system guess | `src/modules/hostinfo.rs` | Implemented | TTL heuristic stored in target metadata |
| Internal TCP port scan | `src/modules/portscan.rs` | Implemented | Concurrent TCP connect scanner |
| Optional external port and service scan | `src/modules/nmap.rs` | Implemented | Executes the external scanner when present; built-in fallback otherwise |
| Banner and product detection | `src/modules/banner.rs` | Implemented | Protocol banners and product/version parsing |
| HTTP metadata collection | `src/modules/banner.rs` | Implemented | Status, headers, title, server, and related metadata |
| TLS certificate capture and SAN extraction | `src/modules/tls_capture.rs` | Implemented | Native TLS certificate parsing |
| DNS record reconnaissance | `src/modules/dnsrecon.rs` | Implemented | Resolver-backed records, PTR, wildcard, and address lookup |
| DNS zone-transfer attempt | `src/modules/dnsrecon.rs` | Implemented | Native TCP query and response parsing |
| Certificate-transparency subdomain discovery | `src/modules/subdomain.rs` | Implemented | Certificate-log query plus DNS resolution |
| Dictionary subdomain discovery | `src/modules/subdomain.rs` | Implemented | Optional wordlist with wildcard control |
| Web base discovery | `src/modules/subdir.rs` | Implemented | Builds HTTP bases from open web ports |
| Directory and path discovery | `src/modules/subdir.rs` | Implemented | Optional wordlist-driven HTTP probes |
| API endpoint discovery | `src/modules/api_discovery.rs` | Implemented | OpenAPI, GraphQL, gRPC, and common framework paths |
| Built-in web behavior checks | `src/modules/webscan.rs` | Partial | Internal HTTP probes; not an external scanner process |
| SNMP enumeration | `src/modules/snmp.rs` | Implemented | Protocol enumeration with configured communities |
| LDAP enumeration | `src/modules/ldap.rs` | Implemented | `ldap3` client with anonymous/bind attempts |
| NetBIOS name query | `src/modules/netbios.rs` | Implemented | Native NBNS query |
| SMB share and account enumeration | `src/modules/smb.rs` | Implemented | Native SMB2 via the pure-Rust `smb` crate: admin-share detection, anonymous→guest fallback, bounded share and entry reads. No external binary |
| Domain and IP registration lookup | `src/modules/whois.rs` | Implemented | RDAP first with TCP/43 fallback |
| OSINT dorking | `src/modules/dork.rs` | Implemented | Programmable search, alternate search API, and HTML-search fallback |
| IP geolocation | `src/modules/geo.rs` | Implemented | Multiple external geolocation providers |
| Route tracing and hop enrichment | `src/modules/hostinfo.rs`, `src/modules/geo.rs` | Implemented | Optional system route tracer plus geolocation enrichment |
| Version-based vulnerability fingerprinting | `src/modules/vulns.rs` | Implemented | Local product and configuration matching |
| CVE enrichment | `src/modules/cve.rs` | Implemented | NVD with CIRCL fallback; version matches are not confirmed findings |
| Observed-surface model | `src/surface.rs` | Implemented | Services classified from banner and product first, port last; each surface carries its routes with a severity and a rationale |
| Target profiles and action ordering | `src/surface.rs` | Implemented | The available-action list is ordered by the target's profile, not by the catalogue; `finish` is always last |
| Native service probes | `src/modules/service_probe.rs` | Implemented | 22 protocol modes (ssh, ftp, telnet, rdp, vnc, smtp, pop3, imap, mysql, postgres, redis, memcached, mongodb, elasticsearch, docker, kubernetes, jenkins, git, http/https, winrm, mqtt, nfs, tftp, radius). Read-only, single-shot, 64 KiB response cap, 8 s connect timeout. A failed probe becomes a note, never a clean result |
| NSE script families | `src/modules/nse.rs` | Implemented | The engine enumerates the scripts itself, applies its own deny-list (`intrusive`, `exploit`, `dos`, `broadcast`, `auth`, and any name containing `brute`), and passes an explicit list. Service detection is required, or the port rules silently skip every script. The refused scripts are recorded |
| Edge (CDN/WAF) detection | `src/surface.rs` | Implemented | Recognised from response headers only — `cf-ray`, `cf-cache-status`, `x-akamai`, `x-fastly`, `x-amz-cf`, `x-azure-ref`, `x-goog-`, `x-sucuri`, `x-iinfo`. A CDN network address is not evidence of an edge |
| Edge origin discovery | `src/modules/cdn.rs` | Implemented | Candidates from the target's own DNS, mail exchangers, certificate names and resolved addresses; the edge's own addresses are filtered out; each candidate is probed once through the governed request path; a response without the edge's headers is an unfiltered route |
| Edge coverage gaps | `src/modules/recursive_agent.rs` | Implemented | The origin hunt and the alternate-port bypass are high-severity gaps until one succeeds — a medium gap would let the engagement finish with the application's surface entirely unknown |

## Identity and Privilege Escalation

| Capability | Module | Status | Implementation notes |
|---|---|---|---|
| Active Directory enumeration | `src/modules/ad.rs` | Implemented | Native LDAPv3 with paging: RootDSE, domain/forest/NetBIOS identity, domain controllers, OUs, users, groups, computers, trusts, password policy. Read-only; bounded request and object budgets |
| Windows security-descriptor parsing | `src/adsec.rs` | Implemented | SD/ACL/ACE decoder: access masks, object-specific ACEs, extended-right GUIDs, property-specific GUIDs, dangerous-right classification |
| DCSync right detection | `src/adsec.rs`, `src/modules/ad.rs` | Implemented | Replication rights are read from the **domain object's own** descriptor. A control-access ACE carrying a `READ_CONTROL`-style mask and no `GENERIC_ALL` bit is recognised; grants to principals supposed to hold the right are filtered out as noise |
| Dangerous-ACL least-privilege paths | `src/modules/ad.rs` | Implemented | `GenericAll`, `WriteDACL`, `WriteOwner`, `WriteMemberOf`, `WritePassword`, `WriteServicePrincipalName`, `AllExtendedRights` and unqualified write grants resolved by object class |
| Group-nesting escalation paths | `src/modules/ad.rs` | Implemented | Nested membership chains that reach a privileged group, with the chain recorded as evidence |
| Kerberoast / AS-REP / delegation candidates | `src/modules/ad.rs` | Implemented | SPN inventory, accounts without pre-authentication, unconstrained and constrained delegation, RBCD. Candidates only — no ticket was requested or cracked |
| Least-privilege escalation-path register entries | `src/types.rs`, `src/report_view.rs` | Implemented | Every confirmed path becomes a register finding with a stable machine-generated identifier, an ATT&CK technique, a CWE and a remediation |
| Local privilege-escalation surface | `src/modules/privesc.rs` | Implemented | LinPEAS-style local read of the running host: sudo NOPASSWD, sudoers writability, SUID/SGID inventory, writable cron and systemd targets, writable PATH directories, writable sensitive files, Docker socket, user namespaces, credential-store exposure. Pure Rust — no external binary. File capabilities are skipped with an explicit note |
| Identity report sections | `src/report_html.rs` | Implemented | `🏛️ Active Directory Enumeration` and `🪜 Local Privilege Escalation Surface`, each stating that no exploitation was performed |
| Identity exploitation guidance | `src/report_view.rs` | Implemented | Per-family operator guidance (`ldapsearch`, `Get-AD*`, `find`, `sysctl`, …) with the mandatory "NOT executed against the target" rail |

## Red-Team Validation

| Capability | Module | Status | Implementation notes |
|---|---|---|---|
| Read-only red-team discovery | `src/modules/redteam/discovery.rs` | Implemented | GET-only harvesting from HTML, forms, JavaScript, OpenAPI, and GraphQL |
| SQL injection validation | `src/modules/redteam/sqli.rs` | Implemented | Error, boolean, union, and conditional time-based differentials |
| Cross-site scripting validation | `src/modules/redteam/xss.rs` | Implemented | Reflected and enabled stored-marker differentials |
| Access-control validation | `src/modules/redteam/access_control.rs` | Implemented | Object substitution and path-normalization differentials |
| Enumeration validation | `src/modules/redteam/enumeration.rs` | Implemented | Authentication and metadata response differentials |
| Server-side injection validation | `src/modules/redteam/injection.rs` | Implemented | Template, loopback SSRF, command, header, and redirect differentials |
| Suite selection | `src/modules/redteam/mod.rs` | Implemented | `full`, `sqli`, `xss`, `access_control`, `enumeration`, and `injection` |
| Global red-team request budget | `src/modules/redteam/mod.rs` | Implemented | Atomic admitted-request cap shared by suites |
| Dial-time scope enforcement for red-team HTTP | `src/scope.rs` | Implemented | Operator-derived roots and per-hop redirect checks |
| Per-host egress pacing and accounting | `src/egress.rs` | Implemented | Token bucket, jitter, concurrency caps, backoff, and host counters |

`src/modules/redteam/discovery.rs` supplies shared discovery infrastructure. It is not itself a risk-class suite.

## Agent, Evidence, and Decision Capabilities

| Capability | Module | Status | Implementation notes |
|---|---|---|---|
| Fixed-phase orchestration | `src/orchestrator.rs` | Implemented | Deterministic stage order with model-assisted planning |
| Recursive observe/orient/decide/act loop | `src/modules/recursive_agent.rs` | Implemented | Bounded depth and duration |
| Deterministic recursive planner | `src/modules/recursive_agent.rs` | Implemented | Permanent fallback after repeated model failure |
| Model client and model discovery | `src/ai.rs` | Implemented | Provider configuration, model selection, and structured completion |
| Token and turn accounting | `src/ai.rs` | Implemented | Prompt/completion token caps and turn cap |
| Wrap-up and consolidation | `src/ai.rs`, `src/modules/recursive_agent.rs` | Implemented | Wrap-up margin prevents abrupt budget exhaustion |
| Prompt doctrine | `src/doctrine.rs` | Implemented | Code-owned tails are appended to model prompts |
| Untrusted evidence framing | `src/doctrine.rs` | Implemented | Nonce-tagged boundary used by both model-facing paths |
| Coverage ledger | `src/coverage.rs` | Implemented | Explicit outcome and gap semantics per surface/risk pair |
| Attack-hypothesis generation | `src/modules/hypotheses.rs` | Implemented | Evidence-derived hypotheses with confirmation status |
| Evidence-based attack paths | `src/agent.rs`, `src/modules/recursive_agent.rs` | Implemented | Model-assisted with deterministic fallback; steps are existence proofs |
| Exploitation recommendations | `src/agent.rs`, `src/modules/recursive_agent.rs` | Implemented | Recommendations only; no arbitrary command execution |
| Planner intent binding | `src/planner.rs` | Implemented | The model authors a direction; the engine binds it to an executable primitive |
| Plan store and completed-action reconciliation | `src/planner.rs` | Implemented | Doctrine §7 repeats are vetoed; the plan survives between rounds |
| Goal-proof verification | `src/planner.rs` | Implemented | A goal claim is matched against the findings register, not believed |
| Specialist sub-agents | `src/subagent.rs`, `src/modules/recursive_agent.rs` | Implemented | Bounded vocabulary, bounded steps, `finish` never granted |
| Scenario-driven delegation | `src/scenario.rs`, `src/modules/recursive_agent.rs` | Implemented | The target's profile decides the team; the delegation is engine-owned and runs in the main loop, so it survives provider loss |
| Per-surface primitive binding | `src/planner.rs` | Implemented | The binding order is named primitive → legacy spelling → keyword scoring → observed surface; the surface model is read live and only executable routes are bound |
| Actionable binding refusals | `src/modules/recursive_agent.rs` | Implemented | A named primitive the engine cannot run is refused, never substituted; an ambiguous refusal names the candidates the engine actually offers |
| Finding adjudication | `src/adjudication.rs` | Implemented | Prosecutor → defender → judge, with a deterministic ceiling and a citation gate |
| Recorded adjudication authority | `src/adjudication.rs` | Implemented | `decided_by` records model judge versus engine evidence gate |
| Findings register | `src/types.rs`, `src/state.rs` | Implemented | `ReconResults::vulns` is authoritative |
| Live findings and observations feed | `src/state.rs` | Implemented | `FindingKind` separates vulnerabilities from signals |
| Successful zone-transfer finding promotion | `src/orchestrator.rs` | Implemented | Critical, confirmed register entry |

## Reporting and Persistence

| Capability | Module | Status | Implementation notes |
|---|---|---|---|
| Standard report directory | `src/report.rs` | Implemented | Timestamped directory under the selected output root |
| Raw results JSON | `src/report.rs` | Implemented | `findings.json` |
| Markdown report | `src/report.rs` | Implemented | `report.md` |
| Graphical report | `src/report_html.rs` | Implemented | Self-contained `report.html` |
| Findings spreadsheet | `src/report.rs` | Implemented | `findings.csv` |
| Mermaid entity graph | `src/report.rs` | Implemented | `link_analysis.mmd` |
| Structured entity graph | `src/report.rs` | Implemented | `link_analysis.json` |
| Report-path tracking | `src/report.rs`, `src/state.rs` | Implemented | Actual HTML path stored after generation |
| Single finding-authority view model | `src/report_view.rs` | Implemented | Defensible findings, hardening notes, proof basis, exploitation guidance |
| Interactive finding drill-down | `src/report_html.rs` | Implemented | Modal with Evidence, Reproduction, How to exploit, Remediation, ATT&CK, Adjudication |
| Exploitation-guidance safety rail | `src/report_view.rs` | Implemented | Every guidance block states it was NOT executed against the target |
| Cross-filtering report dashboard | `src/report_dashboard.rs` | Implemented | One shared filter state across the findings table, heatmap, timeline, topology and attack-path views; collapsible sections with scroll-spy navigation and per-section readings |
| Dashboard runtime proof | `tests/dashboard_js.rs` | Implemented | The shipped dashboard script is executed against the rendered HTML in a real JS engine (Boa, dev-dependency only); the engine is never compiled into the shipped binary |
| Archived-engagement re-render | `src/main.rs`, `src/report.rs` | Implemented | `--render-from` rebuilds the artefact set without contacting the target |
| Edge and origin report section | `src/report_html.rs` | Implemented | `CDN Edge & Origin Discovery` — the edge's identity, the candidate table, the unfiltered-route verdict, and the out-of-scope addresses deliberately not contacted |
| Surface-probe and NSE report section | `src/report_html.rs` | Implemented | `Observed Service Probes & NSE Script Families` — every native probe, every script the policy refused, every script output, and the explicit statement that an empty result is a coverage gap rather than a clean surface |
| Persistent scope document | `src/assessment.rs` | Implemented | `scope.md` |
| Persistent engagement state | `src/assessment.rs` | Implemented | `state.md` |
| Persistent asset inventory | `src/assessment.rs` | Implemented | `assets.json` |
| Persistent hypothesis register | `src/assessment.rs` | Implemented | `hypotheses.json` |
| Persistent findings register | `src/assessment.rs` | Implemented | `findings.json` |
| Persistent attack-path register | `src/assessment.rs` | Implemented | `attack-paths.json` |
| Per-finding evidence files | `src/assessment.rs` | Implemented | Files under `evidence/` |
| Persistent coverage ledger | `src/assessment.rs`, `src/coverage.rs` | Implemented | `evidence/coverage_ledger.md` |
| Copied assessment reports | `src/assessment.rs` | Implemented | Markdown, HTML, and JSON under the assessment's `reports/` directory |

## Terminal and AI Interfaces

| Capability | Module | Status | Implementation notes |
|---|---|---|---|
| Command-line interface | `src/main.rs` | Implemented | Fixed and recursive engine selection |
| Plain terminal phase progress and final summary | `src/main.rs`, `src/state.rs` | Implemented | Register-based finding counts and separate observation count |
| Interactive terminal operator console | `src/tui/app.rs` | Implemented | Target setup, live state, and report-path display |
| Model model listing | `src/ai.rs`, `src/main.rs` | Implemented | `--list-models` |
| Structured model decisions | `src/ai.rs`, `src/agent.rs` | Implemented | Parsed model output; no arbitrary tool invocation |
| Deterministic behavior without a model | `src/orchestrator.rs`, `src/modules/recursive_agent.rs` | Implemented | `--no-ai` and permanent recursive degradation |

## Not Implemented

No implementation module exists for the capabilities below.

| Capability | Status | Current boundary |
|---|---|---|
| Automatic assessment resume | Not implemented | Persistent state exists, but no resume command reconstructs an in-progress run |
| Global scope enforcement for every recon network operation | Not implemented | The code-enforced gate covers red-team HTTP contexts |
| Direct KEV feed | Not implemented | CVE module uses NVD and CIRCL |
| Direct EPSS feed | Not implemented | No EPSS client or score mapping |
| Direct exploit-reference feed | Not implemented | No direct database client |
| External active web-scanner process | Not integrated | `src/modules/webscan.rs` uses internal Rust HTTP probes |
| Hidden configuration discovery | Not implemented | No corresponding module |
| JavaScript deep-analysis engine | Not implemented | Discovery extracts endpoint-like strings; no dedicated deep-analysis module |
| Secret-pattern discovery module | Not implemented | No corresponding module |
| Credential discovery | Not implemented | No corresponding module; the report's Credential Map and Credential Reuse Heatmap therefore render as **NOT EXERCISED** rather than as an empty (misleadingly clean) result |
| Recursive subdomain enumeration | Not implemented | Current discovery combines a certificate query and one dictionary pass |
| Recursive directory discovery | Not implemented | Current directory discovery is not a depth-expanding crawler |
| Credential attack module | Not implemented | No spraying, stuffing, or password-testing path |
| Lateral-movement or post-exploitation module | Not implemented | Outside the current engine |
| Cloud or container assessment module | Not implemented | No corresponding module |
| Active Directory attack-path **execution** module | Not implemented | The directory is enumerated and the weakest links are proven; no ticket is requested, no hash is cracked, no credential is used to pivot. Doctrine forbids uncontrolled credential attacks |
| Operator approval queue | Not implemented | No durable request/decision workflow |
| Tool manifest and health-check registry | Not implemented | Optional tools are detected by individual modules |
| Automatic tool installation | Not implemented | No install, checksum, or rollback workflow |
| Encrypted artifact storage | Not implemented | Reports and assessment files are plain text/JSON |
| Artifact retention and secure deletion | Not implemented | No engine-managed lifecycle policy |

## Runtime Boundaries

- The fixed and recursive engines do not expose identical action sets or ordering; this matrix identifies implemented modules, not identical behavior.
- `--module` selects red-team suites; it does not select every reconnaissance module.
- A successful zone transfer is a confirmed finding. A version/CVE match remains enrichment until supported by reproducible evidence.
- A coverage entry with `NeedsFollowUp` or `NotExercised` is an unresolved gap, not a clean result.
- Display names are not integration evidence.
- The Active Directory and local privilege-escalation modules **read** their facts; they do not exploit them. A DCSync right is reported as a granted right on the domain object's descriptor — the engagement did not request a replication, and a Kerberoastable account is reported as a candidate — no ticket was requested and no hash was cracked.
- The local privilege-escalation checks describe the **running host**, which is the machine Night Crawler itself is on. They are a local-surface assessment, not a remote assessment of the scanned target.
- The edge origin hunt is bounded by the scope policy like every other request path: a candidate outside the operator's perimeter is recorded as **out of scope** and deliberately not contacted. It probes each candidate **once** and does not attempt to bypass an edge that is answering - it looks for a route that does not go through it.
- The NSE script families are a **safety policy**, not a convenience. The `intrusive`, `exploit`, `dos`, `broadcast` and `auth` categories are refused - `auth` because it contains brute-force scripts - and so is any script whose name contains `brute`. The refused scripts are recorded so the operator can see what was not run.
