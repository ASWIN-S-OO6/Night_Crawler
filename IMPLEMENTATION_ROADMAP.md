# Implementation Roadmap

## Status Method

Status is based on current source, not on historical plans or display strings.

| Status | Meaning |
|---|---|
| Implemented | A corresponding source module exists and contains an executable path |
| Partial | A module exists, but its behavior is narrower than the historical description |
| Planned | No implementation module exists; work has not started |
| Limitation | Current behavior is intentional or constrained and needs an explicit product decision |

## Verified Baseline

The following capabilities are present in the current source.

| Capability | Source evidence | Status |
|---|---|---|
| Fixed and recursive terminal scan engines | `src/main.rs`, `src/orchestrator.rs`, `src/modules/recursive_agent.rs` | Implemented |
| Interactive terminal operator console | `src/tui/app.rs` | Implemented |
| Persistent assessment artifacts | `src/assessment.rs` | Implemented |
| Standard Markdown, HTML, JSON, and graph reports | `src/report.rs`, `src/report_html.rs` | Implemented |
| Report-path tracking | `src/report.rs`, `src/state.rs` | Implemented |
| Deterministic recursive fallback | `src/modules/recursive_agent.rs` | Implemented |
| AI token and turn budget with wrap-up | `src/ai.rs`, `src/modules/recursive_agent.rs` | Implemented |
| Red-team request budget and egress governor | `src/modules/redteam/mod.rs`, `src/egress.rs` | Implemented |
| Operator-derived scope policy for red-team HTTP requests | `src/scope.rs` | Implemented |
| Redirect-hop scope enforcement | `src/scope.rs` | Implemented |
| Untrusted evidence framing in both model-facing paths | `src/doctrine.rs`, `src/agent.rs`, `src/modules/recursive_agent.rs` | Implemented |
| Coverage ledger with explicit unresolved outcomes | `src/coverage.rs` | Implemented |
| Findings register separated from live observations | `src/state.rs`, `src/main.rs` | Implemented |
| Successful AXFR promotion to a confirmed finding | `src/orchestrator.rs` | Implemented |
| SQL injection differential suite | `src/modules/redteam/sqli.rs` | Implemented |
| XSS differential suite | `src/modules/redteam/xss.rs` | Implemented |
| Access-control differential suite | `src/modules/redteam/access_control.rs` | Implemented |
| Enumeration differential suite | `src/modules/redteam/enumeration.rs` | Implemented |
| Server-side injection differential suite | `src/modules/redteam/injection.rs` | Implemented |
| Attack-hypothesis generation | `src/modules/hypotheses.rs` | Implemented |
| NVD and CIRCL CVE mapping | `src/modules/cve.rs` | Implemented |
| Planner intent binding and plan store | `src/planner.rs` | Implemented |
| Completed-action reconciliation and goal-proof verification | `src/planner.rs` | Implemented |
| Specialist sub-agents with bounded vocabulary | `src/subagent.rs`, `src/modules/recursive_agent.rs` | Implemented |
| Prosecutor/defender/judge finding adjudication with a citation gate | `src/adjudication.rs` | Implemented |
| Single finding-authority report view model | `src/report_view.rs` | Implemented |
| Interactive finding drill-down with exploitation guidance | `src/report_html.rs` | Implemented |
| Archived-engagement report re-render | `src/main.rs`, `src/report.rs` | Implemented |
| Native Active Directory enumeration | `src/modules/ad.rs` | Implemented |
| Windows security-descriptor / ACL decoding | `src/adsec.rs` | Implemented |
| Directory least-privilege escalation paths | `src/modules/ad.rs`, `src/types.rs` | Implemented |
| Native SMB2 share enumeration | `src/modules/smb.rs` | Implemented |
| LinPEAS-style local privilege-escalation surface | `src/modules/privesc.rs` | Implemented |
| Optional external scanner, ping, route, and SMB-tool execution | `src/modules/nmap.rs`, `src/modules/ping.rs`, `src/modules/hostinfo.rs` | Implemented |
| Observed-surface model and target profiles | `src/surface.rs` | Implemented |
| Native read-only service probes | `src/modules/service_probe.rs` | Implemented |
| NSE script families as a first-class primitive | `src/modules/nse.rs` | Implemented |
| Edge detection and origin discovery | `src/surface.rs`, `src/modules/cdn.rs` | Implemented |
| Scenario-driven specialist delegation | `src/scenario.rs`, `src/modules/recursive_agent.rs` | Implemented |
| Live-surface intent binding | `src/planner.rs` | Implemented |
| Shared adjudication exchange (both engine paths) | `src/adjudication.rs`, `src/orchestrator.rs` | Implemented |

## Observed Release-Test Baseline

The release test suite was observed with `cargo test --profile test-release`:

| Test group | Count |
|---|---:|
| Library unit tests | 439 |
| Integration tests | 43 |
| Binary tests | 0 |
| Documentation tests | 0 |
| **Total** | **482** |

Integration-test breakdown:

| Test file | Tests |
|---|---:|
| `tests/axfr.rs` | 2 |
| `tests/codecs.rs` | 4 |
| `tests/dashboard_js.rs` | 10 |
| `tests/identity_integration.rs` | 6 |
| `tests/redteam_integration.rs` | 21 |
| **Total** | **43** |

> **Use `--profile test-release`, not `--release`.** The release profile's fat
> LTO is applied to the test harness as well, and on a small host (4 GB) the
> single link is OOM-killed with a bare `SIGKILL` and no diagnostic. The
> `test-release` profile keeps release optimisation and drops fat LTO; the
> shipped binary is still built with `cargo build --release`.

Beyond the Rust suite, `tools/e2e_harness.py` runs the **real binary**
against a **real vulnerable loopback target** and asserts five doctrine
guarantees end to end, and `tools/verify_run.py` checks the
cross-artefact consistency of the produced deliverable.

The historical `26/26` expectation is obsolete.

## Priority 0 — Safety and Continuity

### 1. Apply Scope Enforcement to Every Target-Facing Network Operation

**Current state:** `src/scope.rs` is enforced in fixed and recursive red-team contexts. Other reconnaissance modules use their own clients and protocol paths.

**Work:**

- route target-facing HTTP requests through a common dial-time gate;
- define separate policy for third-party intelligence APIs;
- apply equivalent destination checks to non-HTTP protocols where practical;
- add regression tests proving that discovered hosts cannot widen the policy.

**Acceptance criteria:**

- every target-facing outbound operation has an explicit scope decision;
- out-of-scope redirects and links are refused and recorded;
- third-party API use is distinguishable from target traffic.

### 2. Add a Configurable TLS Verification Policy

**Current state:** `src/modules/redteam/mod.rs` accepts invalid certificates.

**Work:**

- make certificate validation the default;
- add an explicit operator opt-in for intentionally invalid or intercepted targets;
- record the selected policy in assessment scope and report metadata;
- test valid, invalid, expired, and redirected certificate cases.

**Acceptance criteria:** invalid certificates are rejected unless the operator explicitly selects the assessment mode that permits them.

### 3. Implement Assessment Resume

**Current state:** `src/assessment.rs` persists scope, state, assets, hypotheses, findings, paths, and evidence. `state.md` names a next action, but no command restores an in-progress assessment.

**Work:**

- define an assessment identifier and state version;
- validate persisted artifacts before loading them;
- reconstruct engine state and completed-action history;
- avoid repeating actions unless explicitly requested;
- support both resume and start-new-assessments behavior.

**Acceptance criteria:** an operator can resume a persisted assessment, and the resumed run neither loses evidence nor silently repeats completed work.

### 4. Add an Operator Approval Boundary

**Current state:** no durable approval queue exists.

**Work:**

- define actions that require approval;
- record request, decision, actor, scope, and expiry;
- prevent unapproved execution in code;
- expose pending approvals in the terminal console;
- preserve approval evidence in the assessment directory.

**Acceptance criteria:** privileged validation cannot run without an explicit, scoped, recorded decision.

## Priority 1 — Evidence and Integration Depth

### 5. Protect Assessment Artifacts

**Work:**

- define sensitive-field classification and redaction;
- add optional encrypted archives or encrypted-at-rest output;
- add retention and secure-deletion controls;
- avoid copying provider credentials or unnecessary raw secrets into reports;
- document filesystem permission expectations.

**Acceptance criteria:** an operator can select a protection and retention policy, and report generation applies it consistently.

### 6. Introduce a Tool Capability Registry

**Current state:** optional tools are detected ad hoc; there is no version, permission, health-check, or fallback manifest.

**Work:**

- define tool manifests for the external processes already used;
- record minimum and tested versions;
- add startup health checks;
- define safe fallback behavior for each tool;
- keep installation outside the engine unless a separately approved workflow is added.

**Acceptance criteria:** every executed external process has a manifest, a health result, a timeout, and a documented fallback.

### 7. Expand Attack-Surface Discovery

No implementation module currently exists for the following candidates:

| Candidate | Intended result |
|---|---|
| Credential discovery | Locate exposed credentials and materialise the report's Credential Map and Credential Reuse Heatmap, which currently render as **not exercised** because no module backs them |
| Hidden configuration discovery | Locate exposed configuration files and connection strings |
| JavaScript deep analysis | Recover routes, parameters, source maps, and framework-specific endpoints |
| Real-origin discovery | Identify the origin address behind common hosting or CDN fronting |
| Secret-pattern discovery | Identify exposed keys and tokens without retaining unnecessary secrets |
| Recursive subdomain expansion | Expand beyond a single certificate/dictionary pass |
| Recursive directory expansion | Follow newly discovered links to greater configured depth |

Each candidate needs a dedicated module, bounded request accounting, coverage entries, and tests before it can be marked implemented.

Until a credential-discovery module exists, the report's Credential Map and
Credential Reuse Heatmap sections are labelled **NOT EXERCISED** rather than
showing an empty graph. A report section that says "no credentials found"
when nothing was searched is exactly the kind of implicit clean bill of health
doctrine §15 forbids.

### 8. Add Additional Vulnerability Intelligence Deliberately

The current CVE module implements NVD and CIRCL only. Direct KEV, EPSS, and exploit-reference feeds are not implemented.

For each source, define:

- authentication and rate-limit behavior;
- caching and offline behavior;
- whether a record is evidence or enrichment;
- confidence and failure semantics;
- tests that prevent a database match from becoming a confirmed finding.

### 9. Extend the Assessment Model

**Work:**

- add structured test records independent of findings;
- retain blocked-path reasons and attempted actions;
- distinguish unexercised, inconclusive, ruled-out, and not-applicable outcomes in all views;
- add evidence references from hypotheses and attack paths to concrete files;
- support export in a stable, versioned schema.

## Priority 2 — Validation and Performance

### 10. Expand End-to-End Coverage

- Add deterministic fixtures for DNS, HTTP, TLS, LDAP, SNMP, and SMB failure modes.
- Add an end-to-end assessment fixture that exercises fixed and recursive engines without external services.
- Add scope-bypass, redirect, model-output, and coverage-gap regression tests.
- Add optional tests against a controlled vulnerable lab.

**Partially delivered.** `tools/fixture_target.py` provides a loopback
vulnerable target (SQL-injection oracle, IDOR endpoint, XSS sink, CRLF
sink, SSTI evaluator, account-enumeration difference, and a negative
control), and `tools/e2e_harness.py` runs the **real binary** against it
with the NVIDIA endpoint replaced by the offline mock. Five scenarios
(`clean`, `malformed`, `guard`, `empty`, `repeat`) each assert one
doctrine guarantee end to end. `tools/verify_run.py` checks the
cross-artefact consistency of the deliverable — banner against register,
register against HTML, and the report-honesty rules — with its findings-
presupposing checks made conditional on the data so an honest empty
engagement is not a failure.

**Remaining:** fixtures for the non-HTTP protocols other than LDAP (DNS, TLS, SNMP, SMB failure modes), and the optional controlled-vulnerable-lab test.

**Partially delivered — identity protocols.** `tests/ldap_responder.py` is a
**real BER-encoded LDAPv3 server** (not a mock of the module): it serves the
RootDSE, the domain object, users/groups/computers/OUs, a trust, the
password policy, and `nTSecurityDescriptor` bytes carrying a real
control-access DCSync ACE, a real `memberOf` write ACE, a
`READ_CONTROL`-only negative control and a `GenericAll` grant to a
principal that is supposed to hold it. `tests/identity_integration.rs`
asserts the negative controls against it, so the classic DCSync false
positive cannot return unnoticed.

### 11. Establish Performance Baselines

- Measure duration and peak memory for fixed and recursive assessments.
- Measure request rate under each egress profile.
- Verify that host concurrency caps bound live downloads, not only header reads.
- Profile long wordlist and large-host runs.
- Define default limits that protect the target without producing unexplained gaps.

### 12. Add Continuous Validation

- Run unit and integration tests on every change.
- Run the release test profile before release.
- Add dependency advisory and license checks.
- Add formatting, linting, and static-analysis gates.
- Track which red-team suites and coverage outcomes are exercised in CI.

## Deferred or Unsupported Candidates

The following are not current capabilities and have no implementation module:

| Candidate | Status | Reason |
|---|---|---|
| Credential spraying or password attacks | Not implemented | Safety boundary; requires a separately approved design |
| Lateral movement or post-exploitation | Not implemented | Outside the current reconnaissance and bounded-validation engine |
| Cloud or container exploitation | Not implemented | No corresponding module |
| Active Directory **attack-path execution** | Not implemented | The directory is enumerated and the weakest links are proven to exist (`src/modules/ad.rs`); no replication is requested, no Kerberos ticket is requested, no hash is cracked, and no credential is used to pivot. Doctrine §1 forbids uncontrolled credential attacks |
| Active Directory **enumeration** | Implemented | `src/modules/ad.rs` — paged LDAP, directory inventory, security-descriptor analysis, least-privilege paths |
| Local privilege-escalation surface enumeration | Implemented | `src/modules/privesc.rs` — reads the running host's real permissions |
| Arbitrary model-selected command execution | Not implemented | Action dispatch is code-owned |
| Automatic external-tool installation | Not implemented | No approval or integrity workflow |
| Automatic assessment resume | Not implemented | Persistence exists, but resume behavior does not |
| Direct KEV, EPSS, and exploit-reference integrations | Not implemented | Only NVD and CIRCL are implemented |
| External active web-scanner process | Not integrated | Web checks are internal Rust probes |

## Roadmap Exit Criteria

A release candidate should satisfy all of the following:

- the release test suite passes with the observed count recorded at the time of the run;
- fixed and recursive engines produce the same authoritative findings register as the report;
- unresolved coverage remains visible in the state and report;
- no target-facing operation bypasses its documented scope policy;
- provider secrets and sensitive target data follow the selected artifact policy;
- every executed external process has a verified manifest and fallback;
- persistent assessment state can be resumed safely or is clearly documented as archival only.
