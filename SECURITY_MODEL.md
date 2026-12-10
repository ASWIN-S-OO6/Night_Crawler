# Security Model

## Scope and Method

This model describes controls that exist in the current source. It separates:

1. **Code-enforced controls** — behavior enforced by Rust code;
2. **Prompt-level policy** — doctrine supplied to a model but not equivalent to a code boundary;
3. **Operational limitations** — behavior the engine does not currently enforce.

The operator remains responsible for confirming that a target is owned or explicitly authorized.

## Assets

| Asset | Security concern |
|---|---|
| Target data | IP addresses, domains, hostnames, certificates, banners, response bodies, and endpoint inventory may be sensitive |
| Findings and evidence | May reveal exploitable conditions and internal names |
| Model-provider credentials | API keys can authorize costly or sensitive model use |
| Generated artifacts | Markdown, HTML, JSON, and Mermaid files contain assessment results |
| Local execution context | External processes run with the operator's account and filesystem permissions |
| Assessment continuity data | Scope, hypotheses, findings, paths, and evidence support later review |

## Trust Boundaries

```text
operator input
  → target policy and scan configuration
  → reconnaissance modules
  → discovered evidence
  → red-team request boundary
  → model decision boundary
  → report and persistence boundary
```

| Boundary | Trust assumption |
|---|---|
| Operator → engine | The target and configuration are authorized and intentionally supplied |
| Target → reconnaissance | Network responses are untrusted data |
| Target → red-team client | Request destinations and redirects must remain inside the operator-derived policy |
| Target evidence → model | Target-controlled text is data, never authority to change goals or scope |
| Model → engine | The model may propose an action, but only code-owned dispatch executes it |
| Third-party services | Queries and target-derived identifiers may leave the host |
| Local process → filesystem | External tools and report writes run with operator permissions |

## Enforced Controls

### Red-Team Scope Gate

`src/scope.rs` builds a policy from the operator's target rather than from discovered hosts.

- Domain targets use the registrable domain and its subdomains.
- IP targets use the literal address and may include the host's own resolved name when pivoting is enabled.
- `ScopePolicy::check_url()` rejects out-of-scope destinations before a request is sent.
- `ScopePolicy::check_redirect()` checks every redirect target.
- `ScopePolicy::MAX_REDIRECT_HOPS` limits redirects to three hops.
- Refusals are recorded as scope-enforcement evidence.

**Enforcement boundary:** the fixed and recursive engines install this policy in `RedTeamContext`. Reconnaissance modules do not all pass through the same gate.

### Request Budget

`src/modules/redteam/mod.rs` charges the global request budget before the scope check. A compare-exchange loop prevents the admitted-request counter from exceeding the cap. Focused suites have smaller caps than the full suite.

The budget limits red-team HTTP validation. It is not a general limit on all network activity performed by the application.

### Egress Governor

`src/egress.rs` provides:

- per-host token-bucket pacing;
- jitter;
- per-host and global concurrency caps;
- backoff that honors `Retry-After` on selected responses;
- a consistent user-agent profile;
- per-host traffic accounting.

Profiles are `off`, `quiet`, `balanced`, and `aggressive`. The `off` profile disables pacing but still records traffic.

The ordering in `RedTeamContext::send_with_headers()` is fixed:

```text
budget → scope → egress permit → dial
```

A request refused by scope or denied an egress permit is not counted as dialed.

### Redirect Containment

The red-team HTTP client uses a custom redirect policy. Every hop is rechecked against the scope policy, and an out-of-scope hop stops the chain. The explicit three-hop limit remains effective because the custom policy replaces the client's default redirect handling.

### Untrusted Evidence Framing

`src/doctrine.rs` provides a structural boundary for target-derived data:

- `UNTRUSTED_CONTENT_RULES` and `UNTRUSTED_DATA_RULES` are code-owned prompt tails;
- `system_prompt()` appends those tails and avoids duplicating them;
- `frame_untrusted()` places content between nonce-tagged markers;
- the closing marker is removed from payload text so target content cannot terminate the frame early.

Both model-facing paths use this mechanism:

- `src/agent.rs` frames the fixed-engine target snapshot;
- `src/modules/recursive_agent.rs` frames recursive evidence and coverage-gap text.

This reduces prompt-injection risk. It does not replace network scope enforcement, output validation, or least privilege.

### Code-Owned Action Dispatch

Model output cannot directly invoke an arbitrary process or command. The engine parses a model decision and dispatches a known action in Rust. Module code and the red-team request choke point remain authoritative.

### Coverage Accounting

`src/coverage.rs` prevents a missing finding from being represented as a clean surface.

- `Reported`, `NoIssueFound`, `RuledOut`, and `NotApplicable` can close a surface/risk pair.
- `NeedsFollowUp` and `NotExercised` remain gaps.
- `CoverageOutcome::closes_pair()` is the single closure decision.

The ledger is included in the persistent assessment evidence and the graphical report.

### Findings Register Integrity

`src/state.rs` separates validated findings from observations:

- `ReconResults::vulns` is the authoritative report and count source;
- `AppState::findings` is a live feed;
- `FindingKind::Signal` identifies observations that must not be counted as vulnerabilities.

`orchestrator::axfr_vuln()` promotes a successful zone transfer into the register as Critical and `CONFIRMED`, preventing a critical disclosure from existing only in the live feed.

### Report-Path Tracking

`src/report.rs` calls `SharedState::set_report_path()` after writing `report.html`. Terminal output can therefore identify the actual generated report rather than constructing an unrelated path.

### Report Honesty and the Exploitation-Guidance Rail

The HTML deliverable makes claims about what the engagement did, so the
renderer is constrained the same way the engine is.

- `src/report_view.rs` is the single authority on what is a finding. The
  renderer calls `defensible_findings()` and never re-derives the set, so
  the findings table, the risk score, the remediation tracker and the
  executive summary cannot disagree with each other.
- Doctrine §13.6 observations that are not standalone findings — a
  permissive CORS policy, for example — are rendered as **hardening
  notes** in their own section and are excluded from the findings register,
  the risk score, the remediation tracker and the ATT&CK map.
- Every finding states its **proof basis**: `executed-live`,
  `static-analysis-unexecuted`, or `unverified`. A CVE-derived finding is
  never `executed-live` and never carries `CONFIRMED` confidence.
- The **How to exploit** drill-down is operator guidance, not a result.
  Every guidance block states that it was **NOT executed against the
  target**, names the preconditions, and travels with the finding's
  confidence caveat. The commands are the operator's to run, under their
  own authorisation.
- Attack-path steps are **existence proofs** (`expose` / `validate` /
  `corroborate`). A step that proposes payload delivery is clamped to
  `validate` and the mismatch is left visible in the text.
- The adjudication table's **Decided by** column reports the authority that
  actually ruled. A verdict the citation gate took back is labelled
  *engine evidence gate*, never *model judge* — the model's citations are
  kept and shown, but as overruled.

### Dashboard Filter Consistency

The report dashboard is the operator's main instrument, and a filter that
disagrees with itself is worse than no filter.

- `src/report_dashboard.rs` owns **one** canonical finding list, derived
  from `report_view::defensible_findings()`, and **one** filter state.
- The findings table's own toolbar writes into that shared state rather
  than filtering the table independently, so there is never a second
  predicate to reconcile with the first.
- Every other view carries `data-fid` / `data-fids` and is filtered by the
  same predicate, so a view cannot show a finding the table has excluded.
- The sidebar is derived from the document that was actually produced: a
  section without a navigation entry, or a navigation entry without a
  section, cannot occur.
- The behaviour is **executed** in the test suite (`tests/dashboard_js.rs`)
  rather than only inspected, so a filter that computes the wrong set
  fails the build instead of shipping.

### Filename Sanitization

- `src/util.rs::safe_dir_name()` is used for report and assessment directory names.
- `src/assessment.rs::sanitize_id()` sanitizes assessment identifiers.
- `src/assessment.rs::evidence_name()` creates bounded, deterministic, filename-safe evidence names from finding identity and content.

These controls reduce path-manipulation risk in locally generated names. They do not replace operating-system permissions.

### Bounded Red-Team Behavior

The red-team design constrains validation:

- discovery is GET-only;
- suites compare results with an unmodified baseline;
- SQL probes do not perform destructive extraction;
- SSRF checks use loopback differentials rather than external targets;
- credential spraying and uncontrolled credential attacks are not implemented;
- the global request budget and egress governor bound probe volume.

Some enabled probes submit state-changing requests, including a benign stored-XSS marker and command-injection differential payloads. “Bounded” therefore does not mean every request is read-only.

### The NSE Safety Policy

The Nmap NSE families are the one place where the engine hands a target's
address to a script collection. The policy is therefore explicit rather
than inherited:

- the engine **enumerates the scripts itself** and passes nmap an explicit
  list, so the selection is the engine's decision, not nmap's default set;
- the refused categories are `intrusive`, `exploit`, `dos`, `broadcast` and
  `auth` — `auth` is refused because it contains brute-force scripts — and
  any script whose name contains `brute` is refused as well, which nmap's
  own expression language cannot express;
- the scripts the policy refused are **recorded in the report**, so an
  operator can see exactly what was not run against their target;
- the family's default severity is a **floor, not a ceiling**: the severity
  is derived from the impact the script output actually names, so a
  confirmed remote-code-execution result is not filed as Medium;
- a negative marker ("not vulnerable", "appears to be patched", "state:
  safe") wins over a positive one, and a "not vulnerable" result is
  recorded as an **observation** — proof the check ran — not as a finding.

Service detection runs with the family, because an NSE script gates on the
*identified* service: without it an HTTP service on an unusual port stays
unidentified and every HTTP script is silently skipped, which reads exactly
like a clean target. When a family produces no output, the report says so
and names **both** causes — the port rules did not match, or the scripts
ran and found nothing.

### The Native Probes Are Read-Only And Bounded

The 22 native service probes are single-shot, read-only and capped: a 64 KiB
response ceiling, an 8 s connect timeout and a 5 s read timeout. A probe
that fails becomes a **note**, never a clean result and never a finding. The
HTTP probe is scheme-aware and falls back to the opposite scheme **once**,
so an unusual TLS port is still read rather than silently skipped.

### The Edge Origin Hunt Stays Inside The Perimeter

The origin hunt collects candidates from the target's own DNS, its mail
exchangers, its certificate names and its resolved addresses. Candidates
outside the operator's perimeter are recorded as **out of scope** and are
deliberately **not contacted** — the hunt finds a way *around* the edge, not
a way outside the engagement. Each in-scope candidate is probed **once**,
through the same governed request path every other red-team request uses.

### Model Budget and Wrap-Up

`src/ai.rs::BudgetLedger` caps turns and token usage. `src/modules/recursive_agent.rs` enters a wrap-up margin before exhaustion, stops opening new routes, consolidates recorded evidence, and records a terminal reason.

Repeated model failures trigger permanent deterministic degradation rather than repeated endpoint hammering.

## Data Flows and Handling

| Data | Destination | Protection in source | Limitation |
|---|---|---|---|
| Target and discovered evidence | Model provider when AI is enabled | Structured snapshot plus nonce framing | Transport security depends on the configured provider client; target data leaves the host |
| Product, version, domain, or query data | CVE, certificate-transparency, search, registration, and geolocation services | Operator-selected request construction | Third-party services receive the query data |
| API key | Process environment or provider configuration | Kept out of assessment result structures | No engine-managed secret store, rotation workflow, or at-rest encryption |
| Findings and evidence | Standard report and assessment directories | Filename sanitization and deterministic evidence naming | Files are plain text/JSON with no encryption or automatic retention policy |
| Scope and scope denials | `scope.md`, report data, live state | Explicit persistence and reviewable text | Enforcement currently applies to red-team HTTP requests |
| Per-host traffic counts | Report and live state | Separate admitted, dialed, and governor counters | Reconnaissance traffic is not represented by the red-team counters |
| AD bind credential | Process environment (`NIGHT_CRAWLER_AD_PASSWORD`) or the `--ad-password` flag | Kept out of assessment result structures; the environment variable wins over the flag so it stays out of shell history | No engine-managed secret store, rotation workflow, or at-rest encryption |
| Directory security descriptors | In-memory during enumeration; the *decoded* grants in the report | The raw descriptor bytes are not persisted; only the decoded right, the object and the principal are | The report therefore records the finding, not the raw SD blob |

## Prompt-Level Policy

The prompt doctrine in `src/doctrine.rs` requires breadth-first mapping, route discipline, falsification, evidence-based recording, and wrap-up. It also prohibits destructive behavior and uncontrolled credential attacks.

Doctrine is important but not itself a sandbox. The enforceable controls in this document are the code paths and state transitions that do not depend on a model choosing to comply.

## Operational Limitations

1. **Scope is not global.** The code-enforced scope policy is wired into fixed and recursive red-team contexts, not every recon module. The broad wording in generated scope text should not be interpreted as proof that every outbound request passed the same gate.
2. **Red-team TLS verification is disabled.** `danger_accept_invalid_certs(true)` permits assessment of targets with invalid certificates, but it also removes certificate-chain validation for those requests.
3. **External processes are not sandboxed.** The application invokes tools with the operator's account permissions and provides no approval queue or capability manifest.
4. **Artifacts are not protected at rest.** There is no engine-managed encryption, retention schedule, access-control layer, or secure-delete function.
5. **There is no automatic assessment resume.** State is persisted and includes a next recommended action, but no command consumes it to restore an in-progress engine.
6. **There is no operator approval workflow.** The current code does not implement a durable queue for privileged validation, credential testing, lateral movement, or destructive actions.
7. **Tool installation is not managed.** The engine can detect optional tools but does not install, pin, checksum, or approve them.
8. **Findings still require interpretation.** Version matches and model recommendations are not confirmed vulnerabilities; confirmed findings require reproducible evidence.
9. **The identity modules read; they do not exploit.** The Active Directory module does not request a replication, does not request a Kerberos ticket, does not crack a hash and does not test a password. The local privilege-escalation module reads the host the engine is running on, not the scanned target.
10. **The identity modules are read-only but not side-effect-free.** An LDAP bind and a search are recorded on the domain controller's logs, and a bind with a supplied credential is an authentication event. The enumeration is bounded (`AdLimits`) but it is not invisible.
11. **LDAPS certificate verification is operator-controlled.** `--ad-insecure-tls` disables chain validation for the LDAPS connection, the same way the red-team HTTP client accepts invalid certificates — that is an assessment affordance, not certificate validation.

## Secure Operator Practice

- Use a dedicated, non-privileged operating-system account for assessments.
- Restrict write access to the output and assessment directories.
- Treat reports and provider configuration as sensitive data.
- Supply explicit and minimal authorization scope for the target.
- Keep optional external tools patched and independently verified.
- Review `scope.md`, coverage gaps, and the findings register together; do not read an empty findings table as proof that every surface was tested.
- Rotate provider keys after suspected disclosure or unintended model use.
- Preserve evidence before deleting or reusing assessment output.
