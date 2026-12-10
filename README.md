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

### Build requirements

| Requirement | Why |
|---|---|
| Rust (stable) | The whole product is Rust. |
| A C compiler (`gcc`/`clang`) | `ring` — the crypto backend behind rustls, which backs every HTTPS request — is a C library, and `cc-rs` compiles it at build time. This is a **hard** requirement, not an optional convenience. |

A host without gcc fails in a way that reads like a dependency bug rather
than a missing toolchain:

```
warning: ring@0.17.14: Compiler family detection failed ...
warning: ring@0.17.14: rust-lld: error: unknown argument '-ffunction-sections'
error: failed to run custom build command for `ring v0.17.14`
```

The second line is the giveaway: a **linker** was handed **compiler** flags.
It happens when one file named `cc` does two different jobs.

`tools/setup_c_toolchain.sh` fixes that on a host with no gcc, by giving the
two jobs two separate files and putting both outside `/tmp` so they survive
a reboot:

```
~/.cargo/bin/cc       the C compiler driver (zig cc)
~/.cargo/bin/cc-link  the linker driver for rustc (rust-lld)
~/.cargo/config.toml  points rustc's linker at cc-link
```

```bash
tools/setup_c_toolchain.sh --zig /path/to/zig.tar.xz
cargo build --release          # works with no environment setup
```

The script is idempotent and does nothing if a real gcc/clang is already
installed. The shipped binary links against the **system** glibc only
(`ldd target/release/night-crawler` shows `libc.so.6`, `libgcc_s.so.1`,
`libm.so.6`) — no bundled libc, no musl.

The **test** suite additionally pulls in [Boa](https://github.com/boa-dev/boa),
a pure-Rust JavaScript engine, as a `[dev-dependencies]` entry — used to
prove the HTML report's dashboard behaviour by executing it. It is pure
Rust, needs no system package and no root, and it is **never** compiled
into the shipped binary: the release build links the same three system
libraries it always did.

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
| 4b. Observed surfaces | Every service the scan found is classified from its **banner first**, its routes are derived (native read, NSE family, protocol-specific checks), and the target's **profile** decides what is asked first — a file-share target reaches its shares before the web scanner, an edge-fronted target hunts the origin before it maps the application |
| 4c. Edge detection | A response carrying `cf-ray`, `cf-cache-status`, `x-akamai`, `x-fastly`, `x-amz-cf`, `x-azure-ref`, `x-goog-`, `x-sucuri` or `x-iinfo` identifies a CDN/WAF edge. A CDN **network address** does not — only the headers do |
| 4d. Origin hunt | The target's own DNS, mail exchangers, certificate names and resolved addresses become origin candidates; each is probed **once** through the governed request path; a candidate whose response carries no edge headers is an **unfiltered route** to the application |
| 5. CVE mapping | product→CPE → NVD API 2.0 → client-side version-range verification → CVSS-ranked results, with CIRCL and Google CSE fallbacks |
| 6. Recon modules | DNS + **AXFR** zone transfer, subdomains (crt.sh + brute), web directories, **ZAP-style web scan**, SNMP walk, LDAP, NetBIOS/SMB, WHOIS, dorking, API discovery |
| 6a. Native service probes | 22 protocol probes (SSH, FTP, SMTP, MySQL, PostgreSQL, Redis, Memcached, MongoDB, Elasticsearch, Docker, Kubernetes, Jenkins, Git, MQTT, NFS, TFTP, RADIUS, WinRM, …) — each read-only, single-shot, with a 64 KiB response cap and an 8 s connect timeout |
| 6b. NSE script families | The planner selects a script family **per observed surface**. The engine enumerates the scripts itself (`nmap --script-help`), applies its own deny-list (`intrusive`, `exploit`, `dos`, `broadcast`, `auth`, and anything named `brute`), and passes an explicit list — and records the scripts the policy refused |
| 6b. Identity & local privilege | **Native** Active Directory enumeration (paged LDAP, security descriptors, DCSync rights, group-nesting paths, Kerberoast/AS-REP/delegation candidates, password policy, least-privilege paths) and a **LinPEAS-style** local privilege-escalation surface read from the running host's real permissions — no external binaries |
| 7. Red-team operations | Differential probes across five risk classes — `sqli`, `xss`, `access_control`, `enumeration`, `injection` — each compared against an unmodified baseline so a finding only fires when behaviour actually differed |
| 8. Hypothesis engine | Candidates are held as hypotheses with `CONFIRMED / LIKELY / POSSIBLE / UNCONFIRMED` confidence and an explicit verification status |
| 9. Coverage ledger | Every (surface × risk class) pair gets an explicit outcome; what was not tested is a recorded **gap**, not an implicit clean bill of health |
| 10. Specialist sub-agents | The planner may delegate a fundamentally different question to a bounded worker with its own granted vocabulary, step budget and attributed evidence |
| 10b. Scenario-driven delegation | The **target's profile** decides the team before the model says anything. An edge-fronted target gets an origin hunter, an edge mapper and an origin surface prober; a file-share target gets a different team. The delegation runs in the main OODA loop, so it survives a provider outage |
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

And the vocabulary is **larger than the catalogue**. The primitives
`surface_probe:redis@6379` and `nse_scan:smb@445` do not exist until the
scan finds a Redis on 6379 and an SMB service on 445 — they are minted from
the observed surface, with the question they answer, their severity and
their rationale, and they are shown to the model that way. A direction that
names a service the catalogue never imagined is therefore reachable, by
construction.

The binding resolves in a fixed order: **the primitive the model named** →
a legacy spelling of one the engine does offer → **keyword scoring** over
the catalogue → the **observed surface** the direction's prose describes.
That last layer is what lets the planner route to an SMB file share, a
Redis listener or a container runtime. It only considers classes the
engagement actually observed and only routes that are executable now, and
it reads the surface model **live** — a stale cache meant the engine could
advertise a route and then refuse it, which is exactly the "the AI's
decisions are ignored" symptom.

The **scenario** decides the team. A web target, a file-share target and an
edge-fronted target need different questions asked first, so the engine
derives the target's profile from the observed surfaces and builds the
specialists for it — engine-owned, in the main loop, so the delegation
survives a model outage. For an edge-fronted target that means an origin
hunter, an edge mapper and an origin surface prober, and the origin hunt is
a **high-severity coverage gap**: until one route around the edge succeeds,
the application's surface is entirely unknown.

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
      --ad-bind-dn <DN>          Active Directory bind DN (anonymous by default)
      --ad-password <PASS>       AD bind password (env NIGHT_CRAWLER_AD_PASSWORD wins)
      --ad-insecure-tls          do not verify the LDAPS certificate
      --ad-port <PORT>           override the LDAP/GC port (e.g. 636, 3268)
  -o, --output <DIR>       reports output directory          [default: ./reports]
  -t, --tui                launch the interactive operator console (TUI)
      --render-from <FINDINGS_JSON>   re-render an archived engagement's report
                                      set without touching the target
      --verbose            verbose debug logging
  -h, --help / -V, --version
```

## The deliverable

Every scan writes one folder per engagement — `./reports/nightcrawler_<target>_<timestamp>/`:

| File | Contents |
|---|---|
| **`report.html`** | Self-contained graphical dashboard: stat cards, severity donut, findings-by-area bars, severity-coloured finding cards with confidence + evidence, ports/services table, **DNS & zone-transfer verdict**, **🏛️ Active Directory Enumeration** (domain identity, DCs, OUs, users/groups/computers, least-privilege escalation paths, group nesting, Kerberoast/AS-REP/delegation candidates, password policy, trusts), **🪜 Local Privilege Escalation Surface** (host/platform, every check that ran, every escalation path), the **CDN Edge & Origin Discovery** verdict (the edge's identity, the origin candidates, which one answered without the edge's headers — and the out-of-scope addresses deliberately not contacted), the **Observed Service Probes & NSE Script Families** (every native probe, every script the policy refused, every script output), interactive SVG entity graph, attack-surface map, kill-chain graph, attack paths with copyable commands, vulnerability heatmap, credential map, network topology, timelines, the **§27.16 Red Team Assessment** (16 sub-sections), the **agent plan**, the **specialist sub-agents**, the **finding adjudication** (prosecutor · defender · judge, with the deciding authority and the cited evidence per finding), the findings table, a searchable raw-evidence explorer and the remediation tracker. Zero external dependencies — opens offline in any browser. |
| `report.md` | The same content as Markdown |
| `findings.json` | Complete machine-readable results (`ReconResults`) |
| `findings.csv` | The findings register as a spreadsheet (one row per finding) |
| `link_analysis.mmd` / `.json` | Mermaid graph + graph data |

The TUI's **E** key writes the same set through the same writer, and the
Summary tab shows where `report.html` landed — open it in a browser and
share it; the CSV and JSON are the archives that travel with it.

### Reading the report

The report is built to be **read once, top to bottom**, and to make exactly
one claim per thing it says.

- **Click any finding title** to open an interactive drill-down: **Evidence ·
  Reproduction · How to exploit · Remediation · ATT&CK · Adjudication**, with
  copy buttons and the evidence that established the finding.
- **"How to exploit" is guidance, never a result.** Every guidance block
  states *"NOT executed against the target"* — those commands are yours to
  run, in your own terminal, under your own authorisation.
- **Every finding states its proof basis** — `executed-live` (a differential
  probe ran and the target behaved differently), `static-analysis-unexecuted`
  (a version-verified advisory match) or `unverified`. A CVE match is never
  presented as a trigger that happened.
- **Hardening notes live in their own section.** A permissive CORS wildcard
  is a real observation, but doctrine §13.6 says it is not a standalone
  finding — so it does not inflate the risk score or the remediation
  tracker.
- **Each table appears once.** The findings list, the API route inventory,
  the remediation tracker and the red-team operation log each have one
  canonical section; every other section points at them instead of
  reprinting them.
- **The kill chain is honest.** A stage the engagement never entered reads
  *"— Not reached"*, not "pending" — "pending" would promise work the
  engagement never undertook.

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
│   │   ├── ad.rs              Native Active Directory enumeration: LDAP paging,
│   │   │                     domain/OU/user/group/computer/trust inventory,
│   │   │                     nTSecurityDescriptor ACL analysis, DCSync rights,
│   │   │                     group-nesting paths, Kerberoast/AS-REP/delegation
│   │   │                     candidates, password policy, least-privilege paths.
│   │   ├── adsec.rs           The Windows security-descriptor parser: SD/ACL/
│   │   │                     ACE decoding, access masks, extended-right GUIDs,
│   │   │                     object-specific property rights, dangerous-right
│   │   │                     classification.
│   │   ├── privesc.rs         LinPEAS-style local privilege-escalation surface:
│   │   │                     sudo NOPASSWD, sudoers writability, SUID/SGID
│   │   │                     inventory, writable cron/systemd targets, writable
│   │   │                     PATH dirs, docker socket, user namespaces,
│   │   │                     credential-store exposure. Pure Rust, no binaries.
│   │   ├── smb.rs             Native SMB2 share enumeration (pure-Rust `smb`
│   │   │                     crate) — admin shares, guest fallback, bounded reads.
│   │   ├── service_probe.rs   The 22 native protocol probes — read-only,
│   │   │                     single-shot, bounded response and timeouts.
│   │   ├── nse.rs             The NSE script-family primitive: script
│   │   │                     enumeration, the safety deny-list, XML extraction,
│   │   │                     the verdict rules and the severity derivation.
│   │   ├── cdn.rs             The edge origin hunt: candidate collection, the
│   │   │                     single governed probe per candidate, the unfiltered-
│   │   │                     route verdict.
│   │   └── redteam/          The five differential operation suites:
│   │                         sqli, xss, access_control, enumeration, injection,
│   │                         plus discovery — all through the single choke point.
│   ├── graph.rs              Maltego-style entity graph + Mermaid export.
│   ├── report.rs             Markdown report builder + report-set writer.
│   ├── report_view.rs        The report's view model: the one authority on
│   │                         what is a finding, the proof basis, and the
│   │                         exploitation-guidance builders.
│   ├── report_html.rs        The self-contained HTML dashboard generator.
│   ├── report_dashboard.rs   The interactive dashboard: one canonical finding
│   │                         list, one shared filter state, the cross-filter
│   │                         script, section navigation and per-section
│   │                         readings.
│   │   ├── surface.rs            The observed-surface model: service classification,
│   │                         per-service routes, attacker-value ordering, target
│   │                         profiles, edge detection.
│   │   ├── scenario.rs           The scenario definitions: the target profiles, the
│   │                         specialists each one needs, and the directions they
│   │                         are given.
│   ├── ui.rs / ui_setup.rs   The ratatui console and the onboarding wizard.
│   ├── tui/                  The interactive full-terminal operator console.
│   ├── assets/               Embedded wordlists + the inline D3.js/Chart.js used
│   │                         by the HTML report.
│   └── modules/              Recon modules: ping, portscan, banner, tls_capture,
│                             cve, vulns, dnsrecon, subdomain, subdir, snmp,
│                             netbios, smb, ldap, ad, privesc, whois, dork, geo,
│                             hostinfo, nmap, webscan, api_discovery.
├── tests/
│   ├── redteam_integration.rs  17 integration tests, including the three
│   │                           scope/budget/egress invariants asserted against
│   │                           the fixture server's own request counter.
│   ├── identity_integration.rs 6 live tests against a real BER-encoded LDAPv3
│   │                           fixture: directory enumeration, real-vs-noise ACL
│   │                           separation, anonymous bind, closed port, request
│   │                           budget, and the local privesc surface.
│   ├── ldap_responder.py      The live LDAPv3 fixture server — a real BER
│   │                           encoder, not a mock of the module: RootDSE, the
│   │                           domain object, users/groups/computers/OUs, a trust,
│   │                           the password policy, and security descriptors
│   │                           carrying a real DCSync ACE, a real memberOf
│   │                           write ACE, a READ_CONTROL-only negative control
│   │                           and a GenericAll grant to a principal that is
│   │                           supposed to hold it.
│   ├── codecs.rs               SNMP BER walk, NBNS, wrong-community.
│   ├── axfr.rs                 AXFR success + refused.
│   ├── dashboard_js.rs         The dashboard's runtime proof: the shipped
│   │                           cross-filter script is executed against the
│   │                           rendered HTML in a real JS engine (Boa, a
│   │                           dev-dependency only), and the DOM that results
│   │                           is asserted on.
│   ├── support/
│   │   ├── dashboard_dom_shim.js  A minimal DOM for that proof — it parses the
│   │   │                           real HTML and implements only the APIs the
│   │   │                           dashboard uses, with browser semantics.
│   │   └── chart_dom.js           The stand-in for the D3 render step; its
│   │                               contract is asserted against the
│   │                               renderer's own source.
│   └── e2e_wizard.py           Full pty-driven lifecycle E2E (wizard → scan →
│                              saved provider → second run).
└── tools/
    ├── setup_c_toolchain.sh      Host build setup for a machine without gcc:
    │                           separates the C compiler (`cc` → zig cc) from
    │                           the linker (`cc-link` → rust-lld), installs
    │                           both outside /tmp, and points cargo at the
    │                           linker. Idempotent; does nothing when a real
    │                           gcc/clang is present.
    ├── mock_nvidia.py          OpenAI-compatible mock NIM speaking the planner
    │                           contract, so the OODA path can be exercised
    │                           offline. It also answers the prosecutor,
    │                           defender and judge roles. MOCK_MALFORMED_FIRST=1
    │                           serves one truncated reply (recovery test);
    │                           MOCK_FIXED_ACTION=finish pins every round to a
    │                           premature finish (doctrine §9 guard test);
    │                           MOCK_EMPTY_ROUND=1 names no executable
    │                           primitive (the "the agent only logged an
    │                           intention" failure); MOCK_REPEAT_ACTION=<name>
    │                           re-proposes an already-completed action
    │                           (doctrine §7 repeat test); MOCK_SUBAGENT=off
    │                           suppresses the specialist.
    │                           The specialist is proposed once per *process*,
    │                           so a harness that runs several engagements must
    │                           restart the mock between them.
    ├── fixture_target.py       Deliberately vulnerable loopback target for the
    │                           end-to-end harness. It mirrors the fixture in
    │                           tests/redteam_integration.rs: an SQL-injection
    │                           oracle, a true IDOR endpoint, an XSS sink, a
    │                           CRLF sink, an SSTI evaluator, an
    │                           account-enumeration difference, and a negative
    │                           control that must *not* be reported. Binds to
    │                           127.0.0.1 only.
    ├── e2e_harness.py          The permanent end-to-end harness. Starts the
    │                           fixture and the mock, runs the real binary,
    │                           verifies the deliverable, and asserts the
    │                           scenario-specific doctrine guarantee.
    │                           Scenarios: clean, malformed, guard, empty,
    │                           repeat.
    ├── cdn_scenario_check.py   Live check for the edge case: starts a fixture
    │                           that answers with Cloudflare's headers, runs the
    │                           real binary, and asserts the edge was detected, the
    │                           origin hunt ran, the specialists spawned, and the
    │                           high-severity edge gaps were raised.
    ├── fixed_phase_courtroom_check.py
    │                           Live check for the fixed-phase path: asserts the
    │                           prosecutor/defender/judge exchange ran and that the
    │                           verdict was decided by the **model judge**, not the
    │                           engine's fallback gate.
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
    │                           really adjudicated its findings. Owns the
    │                           mock's and the fixture's lifecycle, so its
    │                           result cannot depend on an earlier engagement
    │                           having consumed the mock's one-shot
    │                           specialist — or on a target that was not
    │                           running.
    ├── vt_screen.py            VT100 screen reconstructor used by the pty checks.
    └── verify_run.py           Cross-artefact consistency checker (banner vs
                                register vs HTML vs §30 state).
```

## Testing

```bash
cargo test --profile test-release         # 439 unit + 43 integration tests
python3 tools/e2e_harness.py              # the five doctrine scenarios, end to end
python3 tools/tui_model_selection_check.py   # TUI: model selection must advance
python3 tools/tui_adjudication_check.py      # TUI: adjudication + sub-agent tabs
python3 tools/cdn_scenario_check.py           # the edge case, live
python3 tools/fixed_phase_courtroom_check.py  # the courtroom, on the fixed path
```

> **Use `--profile test-release`, not `--release`.** `cargo test --release`
> inherits `[profile.release]`, whose fat LTO applies to the test harness
> as well. A test binary contains the whole crate plus every integration
> test, and on a small host (4 GB) that single link is OOM-killed — the
> compile "fails" with a bare `SIGKILL` and no diagnostic. The
> `test-release` profile keeps release optimisation and drops fat LTO; the
> shipped binary is still built with `cargo build --release`.

### The dashboard's runtime proof

The HTML report's cross-filtering — click a severity chip and every other
view narrows to the same findings — is **executed**, not merely inspected.
`tests/dashboard_js.rs` renders the real report, parses the real HTML,
installs the payload the page ships, and evaluates the **shipped**
`report_dashboard::DASHBOARD_JS` in Boa, a pure-Rust JavaScript engine.
It then drives the dashboard's own entry points and asserts on the DOM
that results:

```bash
cargo test --profile test-release --test dashboard_js
```

The engine is a `[dev-dependencies]` entry, so it is never compiled into
the shipped binary — the release build still links the same three system
libraries, and the report still runs entirely offline in a browser. The
four D3-built views are stood in for by `tests/support/chart_dom.js`, whose
contract is asserted against the renderer's own source so it cannot
silently go stale.

### The identity subsystem

The Active Directory and local privilege-escalation modules are **native** —
no `nmap`/`ldapsearch`/`linpeas`/`smbclient` binary is invoked, and nothing
is fabricated. They read the target directly:

| Module | What it reads | What it proves |
|--------|---------------|----------------|
| `modules::ad` | LDAPv3 over 389/636/3268/3269, paged | The domain inventory, the security descriptors, and the least-privilege paths |
| `adsec` | The `nTSecurityDescriptor` bytes | Which principal holds which right, on which object |
| `modules::privesc` | The running host's filesystem | The local escalation surface, from the real permissions |
| `modules::smb` | SMB2 over 445/139 | The share surface, without shelling out to `smbclient` |

The live proof is a **real LDAPv3 server** — `tests/ldap_responder.py`
encodes BER by hand and serves a directory whose security descriptors carry
an actual DCSync ACE (the control-access ACE shape that uses a
`READ_CONTROL`-style mask and **no** `GENERIC_ALL` bit), an actual
`memberOf` write ACE, a `READ_CONTROL`-only grant that must never be
reported, and a `GenericAll` grant to a principal that is supposed to hold
it. The integration tests assert the negative controls, so the classic
DCSync false positive cannot come back unnoticed.

```bash
cargo test --profile test-release --test identity_integration
```

Run the real binary against that fixture to see the whole path:

```bash
python3 tests/ldap_responder.py 0 &          # prints the bound port
./target/release/night-crawler 127.0.0.1 --no-ai --fixed-phases \
    --ad-port <PORT> --ports <PORT>
```

### The end-to-end harness

`tools/e2e_harness.py` runs the **real binary** against a **real vulnerable
target** with the NVIDIA endpoint replaced by the offline mock, then verifies
the deliverable. It is the only check that exercises the whole chain:
planner → engine → detectors → adjudication → report.

```bash
cargo build --release
python3 tools/e2e_harness.py              # all five scenarios
python3 tools/e2e_harness.py clean guard  # a subset
```

| Scenario | What it proves |
|----------|----------------|
| `clean` | The planner drives, the agent finds the fixture's injection and access-control weaknesses, the adjudication argues them down, and the report says exactly what was found. |
| `malformed` | A truncated first model reply is repaired once and the engagement carries on. |
| `guard` | A model that tries to `finish` while critical gaps remain is vetoed, re-prompted, and handed over only after repeated identical attempts (doctrine §9). |
| `empty` | A round that names no executable primitive is refused **with a reason**, recorded on the plan, and re-prompted — the "the agent only logged an intention" failure. |
| `repeat` | A model that re-proposes a completed action is vetoed under doctrine §7, re-prompted, and handed over only after repeated identical attempts. |

The fixture matters: a run against a dead port legitimately produces **zero**
findings, and every report-quality check that depends on a finding then
degenerates into "there is nothing to check". A green verifier over an empty
target is not evidence. The fixture serves a genuine SQL-injection oracle, a
true IDOR endpoint, an XSS sink, a CRLF sink, an SSTI evaluator, an
account-enumeration difference, and a **negative control** that must never be
reported.

### Re-rendering an archived engagement

```bash
./target/release/night-crawler --render-from <FINDINGS_JSON> --output <DIR>
python3 tools/verify_run.py <DIR>
```

Re-renders a full report set from an archived results bundle **without
contacting the target**. The renderer is the same canonical writer
(`report::write_reports`), so the archived engagement produces the same
artefact tree as a live run — the timestamped report folder *and* the
`assessments/<id>/` persistent state.

Point the verifier at `<DIR>` (the **output root**), not at the report
folder: the assessment state (`scope.md`, `state.md`, `assets.json`,
`hypotheses.json`, `attack-paths.json`, `evidence/`) is written beside the
report folder, not inside it.

### The verifier

`tools/verify_run.py` asserts that the terminal banner, the HTML deliverable,
the JSON evidence bundle and the §30 persistent state all tell the same
story — the same findings, the same request count, the same evidence files.
It also checks the report folder carries the whole artefact set
(`report.html` + `report.md` + `findings.json` + `findings.csv`) and that
every OODA turn carries exactly one rationale, with the executed action
matching the persisted decision log.

Its checks are **conditional on the data**, because a run that honestly found
nothing is not a failed run:

| Situation | Rule |
|-----------|------|
| The register is empty | Doctrine §13.5 — *"zero confirmed findings is a valid outcome."* The findings-presupposing checks are skipped, not failed. |
| The bundle predates a feature | The bundle records a **results-schema version** (`meta.schema_version`). A bundle below schema v2 could not have produced sub-agent or attack-path records, so those checks are skipped with the reason — the renderer cannot invent what the run never produced. |
| The verdict was overruled | A judgement the citation gate took back is **engine-decided**, and the report has to say so. The model's citations are still shown, but as *overruled*. |

Keep the terminal log **inside** the run directory: `verify_run.py` reads the
banner from stderr, and a log left in the parent directory makes it pick up a
stale sibling run instead of the one under test.

It additionally checks the two closing mechanisms:

- **Finding adjudication** — every surviving finding carries a verdict, the
  rejected list agrees with the bundle, every rejection carries a reason,
  and every **model-decided** judgement cites evidence the register actually
  holds. A judgement the engine overruled is checked for the opposite
  property: that it is *labelled* as engine-decided.
- **Specialist sub-agents** — every sub-agent has a distinct name and a
  known status, ran nothing outside its granted vocabulary, and every
  finding it claims matches a register entry by **title and evidence**.
  A run that delegated nothing is legitimate; the harness asserts that the
  planner *did* delegate where the scenario requires it.
- **Attack-path semantics** — every attack-path step is an existence proof
  (`expose` / `validate` / `corroborate`) with a severity, and no step
  proposes payload delivery.

And the **report-quality** groups, which assert the document says only what
happened:

- **Driver provenance** — an AI-driven run never claims the agent was
  offline, and carries the right driver badge.
- **Hardening-note quarantine** — no hardening note reaches the findings
  register or the findings table, and the headline counts match the
  register.
- **Kill-chain honesty** — every stage carries a known status and no
  unreached stage is labelled "pending".
- **API table collapse** — no repeated `(method, path, type)` route.
- **Scope-refusal grouping** — refusals are grouped by host with the detail
  list capped.
- **Exploitation-guidance rails** — every guidance block states it was *not
  executed* and names an explicit proof basis; no CVE finding claims an
  executed-live proof.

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
findings and really spawned a specialist. It starts and stops its own mock
**and its own vulnerable fixture**, so a previous engagement cannot consume
the mock's one-shot specialist and leave the check silently weaker, and a
dead target port cannot be mistaken for a broken adjudication.

## Legal

Night Crawler performs active network scanning. Running it against systems
you do not own or are not explicitly authorized to test is illegal.
