# Tool Integration Matrix

## Scope and Evidence Rule

This matrix lists only integrations evidenced by current source:

- an external process is listed as executed only when source invokes it;
- an optional-tool dependency is listed when source detects it and uses it when present;
- a library or remote API is listed when source calls it;
- a command string emitted as a recommendation is not an integration.

No tool is installed, downloaded, pinned, or checksum-verified by the engine.

## Executed External Processes

| Tool | Module | Requirement | Actual use | Fallback or failure behavior |
|---|---|---|---|---|
| External scanner | `src/modules/nmap.rs` | Optional | Port scan with service/version detection and selected scripts | Falls back to `src/modules/portscan.rs` and `src/modules/banner.rs` |
| System ping | `src/modules/ping.rs` | Optional | ICMP liveness and round-trip measurement | Falls back to TCP-connect liveness |
| System route tracer | `src/modules/hostinfo.rs` | Optional | Route hops, invoked through the system shell when the binary exists | Target metadata remains without route hops |
| `smbclient` | `src/modules/smb.rs` | Optional | SMB share listing | Share data remains empty; result records the missing capability |
| `rpcclient` | `src/modules/smb.rs` | Optional | User and group enumeration when available | Account data remains empty; result records the missing capability |
| `enum4linux` | `src/modules/smb.rs` | Optional | Broader SMB/LDAP sweep, used only when share and account results are empty | Earlier SMB-tool results remain available |

The external scanner command is invoked directly by `src/modules/nmap.rs`. The system ping is invoked directly by `src/modules/ping.rs`. Route tracing is shell-based in `src/modules/hostinfo.rs`. The three SMB tools are invoked by `src/modules/smb.rs` with timeouts.

## Detected but Not Executed

`src/modules/smb.rs` detects the following tools as part of its availability list:

| Tool | Detection | Execution status |
|---|---|---|
| `nmblookup` | Detected | Not executed by the current source |
| `crackmapexec` | Detected | Not executed by the current source |
| `netexec` | Detected | Not executed by the current source |

Detection does not make these tools integrations.

## Native Libraries

| Dependency | Module | Purpose | Notes |
|---|---|---|---|
| `hickory-resolver` and `hickory-proto` | `src/modules/dnsrecon.rs`, `src/modules/subdomain.rs` | DNS resolution, record lookup, PTR, wildcard detection, address resolution | AXFR uses a native TCP DNS exchange rather than the resolver's high-level API |
| `reqwest` with Rustls | Multiple modules | HTTP/HTTPS clients, redirect control, JSON parsing | The red-team client uses a separate scope-aware redirect policy |
| `ldap3` | `src/modules/ldap.rs` | LDAP bind and enumeration | Supports TLS-enabled library configuration |
| `rustls`, `tokio-rustls`, and `x509-parser` | `src/modules/tls_capture.rs` and supporting code | TLS connections and certificate parsing | Certificate metadata can feed pivot analysis |
| `serde`, `serde_json`, `toml`, and `serde_yaml` | Multiple modules | Structured configuration and artifact serialization | Artifact files remain unencrypted |
| `regex` | Red-team discovery and parsing modules | Harvesting forms, links, JavaScript strings, and response patterns | Parsing is bounded by response and endpoint limits |

## Remote Data Sources

| Source | Module | Method | Fallback |
|---|---|---|---|
| NVD CVE API | `src/modules/cve.rs` | HTTPS JSON API with CPE and keyword queries | CIRCL search |
| CIRCL CVE search | `src/modules/cve.rs` | HTTPS JSON API by product and version | No second source after CIRCL |
| Certificate-transparency log | `src/modules/subdomain.rs` | HTTPS JSON query | Dictionary discovery |
| RDAP | `src/modules/whois.rs` | HTTPS JSON for domains and IP addresses | Legacy WHOIS over TCP/43 |
| Legacy WHOIS | `src/modules/whois.rs` | TCP port 43 | None after the RDAP attempt |
| Programmable search API | `src/modules/dork.rs` | HTTPS JSON API | Alternate search API, then HTML-search fallback |
| Alternate search API | `src/modules/dork.rs` | HTTPS JSON API | HTML-search fallback |
| HTML search fallback | `src/modules/dork.rs` | HTTPS form POST and response parsing | None |
| Geolocation provider 1 | `src/modules/geo.rs` | HTTP JSON | Geolocation provider 2 |
| Geolocation provider 2 | `src/modules/geo.rs` | HTTPS JSON | Geolocation provider 3 |
| Geolocation provider 3 | `src/modules/geo.rs` | HTTPS JSON with the fixed `apiKey=free` value | Empty geolocation result |
| Model provider | `src/ai.rs` | OpenAI-compatible HTTPS chat and model-list endpoints | Deterministic planning and evidence-based defaults |

## Internal Implementations, Not External Tools

| Capability | Module | Integration status |
|---|---|---|
| TCP port scanning | `src/modules/portscan.rs` | Internal Rust implementation |
| DNS zone transfer | `src/modules/dnsrecon.rs` | Internal DNS message construction and parsing |
| Web behavior probes | `src/modules/webscan.rs` | Internal Rust HTTP client; no external scanner process |
| Red-team discovery | `src/modules/redteam/discovery.rs` | Internal Rust HTTP client and parsers |
| Red-team risk suites | `src/modules/redteam/` | Internal Rust HTTP clients and differential logic |
| Certificate and SAN extraction | `src/modules/tls_capture.rs` | Internal TLS stack |
| Entity graph and Mermaid output | `src/graph.rs`, `src/report.rs` | Internal implementation |
| Graphical report generation | `src/report_html.rs` | Internal implementation with embedded assets |

## Execution Boundaries

### Optional Process Discovery

- `src/modules/nmap.rs` checks for the external scanner before use.
- `src/modules/smb.rs` checks each optional SMB tool before use.
- `src/modules/ping.rs` attempts the system ping and uses a built-in TCP fallback when it is absent.
- `src/modules/hostinfo.rs` invokes the route tracer only when the system command is available.

There is no common tool registry, manifest schema, version policy, health check, checksum check, or installation approval workflow.

### Command Recommendations Are Not Executions

`src/agent.rs` can generate recommended command strings for the model and report. A generated string does not prove that the process was invoked. The executed-process set is determined by the module that owns the call.

### Red-Team Request Governance

All red-team HTTP requests use `RedTeamContext` in `src/modules/redteam/mod.rs`:

```text
budget → scope → egress pacing/concurrency → dial
```

`src/egress.rs` provides per-host pacing, jitter, concurrency caps, backoff, user-agent selection, and host traffic counters. The `off` profile disables pacing but retains accounting.

### Scope Coverage

`src/scope.rs` is enforced by the red-team HTTP client in the fixed and recursive engines. It is not applied uniformly to every remote data source or reconnaissance network path.

## Remote Sources Not Directly Integrated

| Source or category | Status | Current behavior |
|---|---|---|
| Direct KEV feed | Not integrated | No client or direct feed parsing in source |
| Direct EPSS feed | Not integrated | No client or direct score parsing in source |
| Direct exploit-reference feed | Not integrated | No client or direct feed parsing in source |
| External active web-scanner process | Not integrated | Web checks use internal Rust requests |
| Dedicated subdomain enumeration process | Not integrated | Certificate and dictionary discovery use Rust code |
| Dedicated directory enumeration process | Not integrated | Directory discovery uses Rust code |
| Dedicated vulnerability-scanner process beyond the optional scanner | Not integrated | Version fingerprinting and CVE enrichment use Rust code |
| Automatic tool installer | Not implemented | The engine does not install external tools |

## Maintenance Rule

When an integration changes, update this matrix only after confirming the source path and actual call site. The matrix must distinguish:

- executed process from availability detection;
- remote API from local library;
- internal probe from external scanner;
- recommendation text from execution;
- implemented module from planned candidate.
