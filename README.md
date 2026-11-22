# Night Crawler 🕷

**A fully autonomous adversary-simulation agent**, written in Rust.

Launch it, connect your NVIDIA NIM provider once, type a target — and stop
making decisions. Night Crawler's embedded agent (governed by the
`AGENTS.md` doctrine) drives the engagement the way an offensive-security
professional would: it chooses the port strategy, selects enumeration
modules, runs differential red-team probes, maintains a **coverage ledger**,
and writes a **self-contained graphical HTML assessment report** with attack
paths and concrete exploitation recommendations.

> Only use against systems you are authorized to test.

---

## Design constraints

Night Crawler is a **pure-CLI application**. There is no browser GUI, no
Tauri/webview shell, and no embedded HTTP server — the operator drives it from
a terminal, and the deliverable is a file on disk.

| Constraint | How it is enforced |
|---|---|
| No GUI / HTTP server | The `src/gui.rs` embedded server and the legacy `frontend/` (Svelte) and `src-tauri/` (Tauri) trees were removed. The only interfaces are the CLI, the ratatui TUI, and the HTML report file. |
| Offline-capable | One static binary. The HTML report embeds D3.js and Chart.js inline — no CDN, no network calls at view time. |
| Read-only | Every probe is bounded and non-destructive; the engine never sprays credentials and never pivots outside the authorised perimeter. |
| Evidence-driven | Nothing is reported without reproducible evidence; the coverage ledger records what was *not* tested. |

## Quick start

```bash
cargo build --release
./target/release/night-crawler                 # interactive TUI + setup wizard
./target/release/night-crawler 127.0.0.1       # flag-driven, no wizard
./target/release/night-crawler example.com --no-ai
```

- **First run**: provider key → model → target → engine & modules. The key and
  the selected model are **saved** to `~/.config/nightcrawler/provider.toml`.
- **Every later launch**: the model picker opens with your saved key. Press
  `R` to refresh the model list or `E` to re-enter the key.
- **The AI-driven OODA agent is the default**, in the CLI and in the TUI. The
  model observes the evidence, orients on the coverage gaps, and chooses the
  next action itself.
- **Tools-only**: `--no-ai` runs the deterministic evidence-driven planner with
  no model calls at all.
- **Fixed-phase pipeline**: `--fixed-phases` opts back into the legacy ordered
  module list (port scan → service detect → DNS → web → …). It does not adapt
  to evidence; it exists for reproducible module-by-module runs.

### Seeing the agent think

The CLI streams the agent's OODA trace live, so an engagement is legible as a
decision sequence rather than a list of commands:

```
  ▶ Web & Directory Discovery
  │ 👁 Observe: depth=0, findings=0, gaps=8
  │ 🧭 Orient: Analyzing evidence, identifying coverage gaps
  │   Gap [critical] sqli: Web surface present but SQL injection was never tested …
  │ 🤔 Decide: Requesting AI decision for next action
  │ 💰 BUDGET: turn 1/40 | prompt tokens 1/400000 (0%) | healthy
  │    ↳ AI rationale: Directory enumeration is still uncovered and unlocks the
  │      remaining web attack surface.
  │ ⚡ Act: Executing web_dir_enum (depth 1)
  │ ✔ turn 1 complete: web_dir_enum
```

Every turn names its **driver**. The final banner states it too:

```
  ║   Engine     OODA agent (model-driven)                 ║
  ║   Driver     AI-driven (6 decision(s))                 ║
```

If the NVIDIA endpoint is unreachable or returns `403`, the agent degrades to
the deterministic planner and **says so** — the banner turns red and reads
`Driver: deterministic planner only (10 decision(s)) — the model did NOT drive
this engagement`. The HTML report carries the same statement, so a run can
never be mistaken for a model-driven one when it was not.

```
┌ 🕷 NIGHT CRAWLER ─────────────────────────────────────┐
│ API KEY                                                │
│  > nvapi-xxxx…                                         │
│  ⠋ Connecting…                                         │
│ MODEL SELECTION · NVIDIA ONLY                          │
│  ▸ nvidia/nemotron-3.5-lightning-30b-a3b               │
│  Model selected: … — verifying in background…          │
│ TARGET                                                 │
│  > scanme.nmap.org                                     │
│ MODE SELECT · 1 recursive / 2 fixed                    │
│  Space toggle · A all · N none · Enter start           │
└────────────────────────────────────────────────────────┘
```

**Model selection never waits on the network.** `Enter` applies and saves the
model and moves straight on to the next step; the live chat ping continues in
the background, and if it fails it is reported as a **warning** on whichever
step you are on. A slow, throttled or unauthorised provider therefore can
never trap you on the picker.

## What Night Crawler does

| Stage | What happens |
|---|---|
| 1. Resolve | IP→domain via PTR + TLS cert SANs; domain→IP via DNS + ping |
| 2. Port strategy | **The model decides**: top / full 65535 / custom ranges, biased toward maximum coverage |
| 3. Port scan | Async TCP connect scan with live progress gauge |
| 4. Fingerprinting | Banner grabbing, product/version extraction, OS fingerprint from ICMP TTL, traceroute, geo/ASN/ISP lookup, PTR everywhere |
| 5. CVE mapping | product→CPE → NVD API 2.0 → client-side version-range verification → CVSS-ranked results, with CIRCL and Google CSE fallbacks |
| 6. Recon modules | DNS + **AXFR** zone transfer, subdomains (crt.sh + brute), web directories, **ZAP-style web scan**, SNMP walk, LDAP, NetBIOS/SMB, WHOIS, dorking, API discovery |
| 7. Red-team operations | Differential probes across five risk classes — `sqli`, `xss`, `access_control`, `enumeration`, `injection` — each compared against an unmodified baseline so a finding only fires when behaviour actually differed |
| 8. Hypothesis engine | Candidates are held as hypotheses with `CONFIRMED / LIKELY / POSSIBLE / UNCONFIRMED` confidence and an explicit verification status |
| 9. Coverage ledger | Every (surface × risk class) pair gets an explicit outcome; what was not tested is a recorded **gap**, not an implicit clean bill of health |
| 10. Specialist sub-agents | The planner may delegate a fundamentally different question to a bounded worker with its own granted vocabulary, step budget and attributed evidence |
| 11. Adjudication | Every candidate is argued down by a prosecutor, a defender and a judge. The judge owns the verdict, may only lower the confidence the evidence supports, and must cite evidence the engagement actually recorded |
| 12. Report | A self-contained graphical HTML report plus the §30 persistent assessment state |

## Safety rails (enforced in code, not by prompt)

These are architectural, not advisory:

- **Scope gate** (`src/scope.rs`) — the perimeter is built from the
  *operator's target*, never from discovered hosts. Every request is checked
  before a socket opens, and every redirect hop is re-checked, so one
  `Location:` header cannot walk the scanner off-target.
- **Egress governor** (`src/egress.rs`) — per-host token bucket, jitter,
  per-host and global concurrency caps, `Retry-After` backoff, and a stable
  user-agent profile. Profiles: `off`, `quiet`, `balanced` (default),
  `aggressive`.
- **Request budget** — a compare-exchange counter that can never exceed the
  operator's cap.
- **Single choke point** — every red-team HTTP request funnels through
  `RedTeamContext::send()`: `budget → scope check → egress pace/permit → dial`.
  No module can bypass the perimeter.

## Connecting the provider

### NVIDIA NIM (the agent)

Accepted at setup: raw `nvapi-…` key · TOML/JSON/env-style config file (see
`nvidia.example.toml`) · `NVIDIA_API_KEY` env.

The tool **finds a model that actually works with your key**: your config's
model is tried first; if it is EOL or unavailable it auto-selects the best
working chat model from your account, verified with a live chat ping.
Reasoning models (GLM/GPT-OSS `reasoning_content`) are handled natively.
Free-tier flakiness (404 function routing, hangs) is absorbed by retry
passes, and the exact provider error is surfaced when anything fails — the
scan then degrades to evidence-based defaults instead of dying.

### Google Programmable Search Engine (dorking + CVE mapping)

```bash
export GOOGLE_CSE_KEY="your-google-api-key"     # free: 100 queries/day
```

Without a key, dorking falls back to DuckDuckGo and online CVE mapping is
skipped (noted in the report).

## How the agent thinks — `AGENTS.md`

The doctrine is compiled into the binary via `include_str!` and injected into
every model call. The Rust constants in `src/doctrine.rs` are the code-owned
half and cannot be dropped by an operator edit.

- **Authorization & scope** — only the provided target, its subdomains, and
  same-registrable-domain pivots
- **Lifecycle** — scope → recon → enumeration → discovery → validation →
  evidence → report
- **Adversarial gate** — a candidate stays a hypothesis until it has been
  actively *disproven* along reachability, preconditions, downstream controls,
  scope, and simpler-explanation
- **Confidence levels** — CONFIRMED (behaviourally verified) / LIKELY
  (version-CVE match) / POSSIBLE (exposure) / UNCONFIRMED
- **Coverage discipline** — an absent finding is never a clean surface
- **Untrusted-output boundary** — target-controlled data is framed with a
  per-call nonce so injected instructions cannot terminate the data frame
- **Stop conditions** — finish when the evidence answers the objective

Every model round returns strict JSON in the **planner** contract: a
restatement of the goal, the directions it wants to pursue, and the
persistent plan it is keeping. The action catalogue is a *vocabulary* the
engine binds those directions to, not a menu the model picks from — a
direction that names a primitive the engine cannot run is re-prompted, never
silently substituted for another one.

The engine vetoes a decision that would repeat a completed action (doctrine
§7) and vetoes a premature `finish` while a CRITICAL/HIGH coverage gap is
still open (doctrine §9). A veto is **not** a handover: the model is
re-prompted with the rejection reason and picks a different route itself.
Only a model that keeps proposing completed actions hands the next move to
the deterministic planner.

## CLI reference

```
night-crawler [OPTIONS] [TARGET]

  <TARGET>            IP or domain (omit → interactive TUI + setup wizard)
  -p, --ports <PORTS> override the AI's port strategy ("top"|"full"|"1-1024,3306")
  -c, --concurrency <N>     TCP connect concurrency           [default: 400]
  -k, --api-key <KEY>       NVIDIA NIM key (or env NVIDIA_API_KEY)
  -m, --model <ID>          force a model (default: auto-select a verified one)
      --base-url <URL>           any OpenAI-compatible endpoint
      --provider-config <FILE>   provider TOML/JSON/env-style file
      --config <FILE>            explicit nightcrawler.toml path
      --list-models              list the account's models and exit
      --recursive                use the recursive OODA agent (this is the default)
      --fixed-phases             run the legacy ordered module pipeline instead
      --module <MODULE>          red-team operation(s): full, sqli, xss,
                                 access_control, enumeration, injection (repeatable)
      --no-ai                    tools-only, no model calls
      --no-pivot                 don't expand IP targets via PTR/cert pivots
      --subdomains-list <FILE>   custom subdomain wordlist
      --dirs-list <FILE>         custom directory wordlist
      --snmp-communities <FILE>  custom SNMP communities list
  -o, --output <DIR>       reports output directory          [default: ./reports]
  -t, --tui                launch the interactive operator console (TUI)
      --verbose            verbose debug logging
  -h, --help / -V, --version
```

## The deliverable

Every scan writes one folder per engagement — `./reports/nightcrawler_<target>_<timestamp>/`:

| File | Contents |
|---|---|
| **`report.html`** | Self-contained graphical dashboard: stat cards, severity donut, findings-by-area bars, severity-coloured finding cards with confidence + evidence, ports/services table, **DNS & zone-transfer verdict**, interactive SVG entity graph, attack-surface map, kill-chain graph, attack paths with copyable commands, vulnerability heatmap, credential map, network topology, timelines, the **§27.16 Red Team Assessment** (16 sub-sections), the **agent plan**, the **specialist sub-agents**, the **finding adjudication** (prosecutor · defender · judge, with the deciding authority and the cited evidence per finding), the findings table, a searchable raw-evidence explorer and the remediation tracker. Zero external dependencies — opens offline in any browser. |
| `report.md` | The same content as Markdown |
| `findings.json` | Complete machine-readable results (`ReconResults`) |
| `findings.csv` | The findings register as a spreadsheet (one row per finding) |
| `link_analysis.mmd` / `.json` | Mermaid graph + graph data |

The TUI's **E** key writes the same set through the same writer, and the
Summary tab shows where `report.html` landed — open it in a browser and
share it; the CSV and JSON are the archives that travel with it.

Alongside it, every run writes a resumable assessment state:

```
reports/assessments/<assessment-id>/
    scope.md            — what was authorised, and on what basis
    state.md            — where the engagement stands, and the next action
    assets.json         — the discovered attack surface
    hypotheses.json     — the hypothesis register
    findings.json       — the validated findings, each linked to its evidence
    attack-paths.json   — validated and theoretical attack paths
    evidence/           — one file per finding + the coverage ledger
    reports/            — the generated reports
```

## Project layout

```
Night Crawler/
├── AGENTS.md                 The operating doctrine (auth/scope, lifecycle,
│                             adversarial gate, confidence levels, coverage
│                             ledger, scope/egress, persistent state).
│                             Compiled into the binary via include_str!.
├── Cargo.toml                Crate manifest (tokio, ratatui, reqwest, hickory-dns,
│                             rustls, x509-parser, ldap3, serde, clap, …).
├── src/
│   ├── main.rs               Entry point: CLI parsing, runtime setup, wizard vs
│   │                         flag mode, provider resolution, scan launch, banner.
│   ├── lib.rs                Module tree.
│   ├── doctrine.rs           The ported ARTEX doctrine: core body + code-owned
│   │                         untrusted-content tails + nonce framing.
│   ├── scope.rs              The scope gate: registrable-domain perimeter,
│   │                         dial-time check, redirect re-check.
│   ├── egress.rs             The egress governor: token buckets, jitter,
│   │                         concurrency caps, backoff, UA profiles.
│   ├── coverage.rs           The coverage ledger: surface × risk class × outcome,
│   │                         gap semantics, the closes_pair() authority.
│   ├── assessment.rs         §30 persistent assessment state: scope.md, state.md,
│   │                         assets/hypotheses/findings/attack-paths JSON, evidence.
│   ├── config.rs             nightcrawler.toml + provider.toml loading, provider
│   │                         parsing, port-spec parsing, top-port list, CSE keys.
│   ├── state.rs              SharedState: the live phase list, the findings feed
│   │                         (findings vs signals), activity log, progress gauge.
│   ├── types.rs              All result structs + the severity/confidence enums.
│   ├── util.rs               Version parsing, registrable_domain(), host_in_scope(),
│   │                         safe_dir_name(), timestamps.
│   ├── ai.rs                 NVIDIA NIM client: /models listing, auto model
│   │                         selection, chat with backoff, Usage + BudgetLedger.
│   ├── planner.rs            The ARTEX-style planner: intents, the persistent
│   │                         plan, the action catalogue, intent binding, the
│   │                         goal-proof verifier.
│   ├── subagent.rs           Specialist workers: the spec, the run record, the
│   │                         granted-vocabulary acceptance rules, attribution.
│   ├── adjudication.rs       Prosecutor · defender · judge: the deterministic
│   │                         evidence gate, the citation check, the verdict.
│   ├── agent.rs              The decision engine: strict-JSON prompts for port
│   │                         strategy / module plan / follow-up tasks / report.
│   ├── orchestrator.rs       The pipeline: phase ordering, evidence gating, AI
│   │                         decisions, follow-up loop, AXFR promotion, reports.
│   ├── modules/
│   │   ├── recursive_agent.rs The OODA loop: budget ledger, terminal reasons,
│   │   │                     deterministic fallback planner, action history.
│   │   ├── hypotheses.rs      The hypothesis register and its verification states.
│   │   └── redteam/          The five differential operation suites:
│   │                         sqli, xss, access_control, enumeration, injection,
│   │                         plus discovery — all through the single choke point.
│   ├── graph.rs              Maltego-style entity graph + Mermaid export.
│   ├── report.rs             Markdown report builder + report-set writer.
│   ├── report_html.rs        The self-contained HTML dashboard generator.
│   ├── ui.rs / ui_setup.rs   The ratatui console and the onboarding wizard.
│   ├── tui/                  The interactive full-terminal operator console.
│   ├── assets/               Embedded wordlists + the inline D3.js/Chart.js used
│   │                         by the HTML report.
│   └── modules/              Recon modules: ping, portscan, banner, tls_capture,
│                             cve, vulns, dnsrecon, subdomain, subdir, snmp,
│                             netbios, smb, ldap, whois, dork, geo, hostinfo,
│                             nmap, webscan, api_discovery.
├── tests/
│   ├── redteam_integration.rs  17 integration tests, including the three
│   │                           scope/budget/egress invariants asserted against
│   │                           the fixture server's own request counter.
│   ├── codecs.rs               SNMP BER walk, NBNS, wrong-community.
│   ├── axfr.rs                 AXFR success + refused.
│   └── e2e_wizard.py           Full pty-driven lifecycle E2E (wizard → scan →
│                              saved provider → second run).
└── tools/
    ├── mock_nvidia.py          OpenAI-compatible mock NIM speaking the planner
    │                           contract, so the OODA path can be exercised
    │                           offline. It also answers the prosecutor,
    │                           defender and judge roles. MOCK_MALFORMED_FIRST=1
    │                           serves one truncated reply (recovery test);
    │                           MOCK_FIXED_ACTION=finish pins every round to a
    │                           premature finish (doctrine §9 guard test);
    │                           MOCK_SUBAGENT=off suppresses the specialist.
    │                           The specialist is proposed once per *process*,
    │                           so a harness that runs several engagements must
    │                           restart the mock between them.
    ├── vuln_test_server.py     Deliberately vulnerable fixture for end-to-end runs.
    ├── tui_pty_harness.py      Drives the TUI through a pty for smoke tests.
    ├── tui_model_selection_check.py
    │                           Regression check: Enter on the model picker must
    │                           advance the operator even when the provider
    │                           rejects every chat completion (HTTP 403).
    ├── tui_adjudication_check.py
    │                           Regression check: drives the real TUI through a
    │                           full engagement against the mock and verifies the
    │                           Adjudication / Sub-Agents / Summary tabs, the
    │                           report folder's artefacts, and that the run
    │                           really adjudicated its findings. Owns the mock's
    │                           lifecycle, so its result cannot depend on an
    │                           earlier engagement having consumed the mock's
    │                           one-shot specialist.
    ├── vt_screen.py            VT100 screen reconstructor used by the pty checks.
    └── verify_run.py           Cross-artefact consistency checker (banner vs
                                register vs HTML vs §30 state).
```

## Testing

```bash
cargo test --release                    # 244 unit + 23 integration tests
python3 tools/vuln_test_server.py 8766 & # start the vulnerable fixture
./target/release/night-crawler --recursive --no-ai -o .scratch/e2e -p 8766 --module full 127.0.0.1
python3 tools/verify_run.py .scratch/e2e
python3 tools/tui_model_selection_check.py   # TUI: model selection must advance
python3 tools/tui_adjudication_check.py      # TUI: adjudication + sub-agent tabs
```

The OODA agent is the default, so the planner path is exercised against the
offline mock NIM (no key, no egress):

```bash
python3 tools/mock_nvidia.py 18795 &     # mock NIM on :18795
python3 tools/vuln_test_server.py 8766 & # vulnerable fixture on :8766
mkdir -p .scratch/e2e_planner/out
./target/release/night-crawler 127.0.0.1:8766 -o .scratch/e2e_planner/out \
    > .scratch/e2e_planner/out/stdout.log 2> .scratch/e2e_planner/out/stderr.log
python3 tools/verify_run.py .scratch/e2e_planner/out
```

Keep the terminal log **inside** the run directory: `verify_run.py` reads the
banner from stderr, and a log left in the parent directory makes it pick up a
stale sibling run instead of the one under test.

`tools/verify_run.py` asserts that the terminal banner, the HTML deliverable,
the JSON evidence bundle and the §30 persistent state all tell the same
story — the same findings, the same request count, the same evidence files.
It also checks the report folder carries the whole artefact set
(`report.html` + `report.md` + `findings.json` + `findings.csv`) and that
every OODA turn carries exactly one rationale, with the executed action
matching the persisted decision log.

It additionally checks the two closing mechanisms:

- **Finding adjudication** — every surviving finding carries a verdict, the
  rejected list agrees with the bundle, every rejection carries a reason,
  and every upheld judgement cites evidence the register actually holds.
- **Specialist sub-agents** — every sub-agent has a distinct name and a
  known status, ran nothing outside its granted vocabulary, and every
  finding it claims matches a register entry by **title and evidence**.
- **Attack-path semantics** — every attack-path step is an existence proof
  (`expose` / `validate` / `corroborate`) with a severity, and no step
  proposes payload delivery.

`tools/tui_model_selection_check.py` drives the real TUI through a PTY against
a provider that lists models but rejects every chat completion with
`HTTP 403`, and asserts that `Enter` on the model picker still advances to
the next section (the failure is reported as a warning, never as a stall).

`tools/tui_adjudication_check.py` drives the real TUI through a **complete**
engagement against the offline mock NIM and reads the reconstructed terminal
screen back. It asserts that the Adjudication tab names all three roles,
prints the cited evidence and names the deciding authority; that the
Sub-Agents tab shows the specialist the planner spawned; that the Summary
tab shows where the graphical report landed; and — from the report bundle
itself, not from the screen — that the engagement really adjudicated its
findings and really spawned a specialist. It starts and stops its own mock,
so a previous engagement cannot consume the mock's one-shot specialist and
leave the check silently weaker.

## Legal

Night Crawler performs active network scanning. Running it against systems
you do not own or are not explicitly authorized to test is illegal.
