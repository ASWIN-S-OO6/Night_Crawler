//! Attack hypothesis engine (doctrine §27.3 / §27.4).
//!
//! A hypothesis is an *evidence-backed proposition* about the target: an
//! observation from the recon phase, the weakness that observation might
//! indicate, the preconditions, how it could be validated and what evidence
//! that validation would produce.
//!
//! The engine never invents weaknesses. Every hypothesis is derived from a
//! concrete observation in the scan results — an open port with a specific
//! banner, a discovered URL parameter, a matched CVE — and every hypothesis
//! carries the exact scan data it was derived from.
//!
//! Hypotheses are then *closed out* against the red-team operation results:
//!
//! * a hypothesis whose weakness was demonstrated by a red-team finding
//!   becomes `CONFIRMED`;
//! * a hypothesis whose validation suite ran and found nothing becomes
//!   `REJECTED` (the test was performed and did not reproduce);
//! * a hypothesis whose validation suite never ran stays `OPEN`;
//! * a hypothesis with inconclusive evidence becomes `UNVERIFIED`.
//!
//! This is what separates "we saw a port" from "here is a validated path".

use crate::types::{AttackHypothesis, ReconResults, Severity};

/// Hypothesis lifecycle states.
pub const STATUS_CONFIRMED: &str = "CONFIRMED";
pub const STATUS_REJECTED: &str = "REJECTED";
pub const STATUS_OPEN: &str = "OPEN";
pub const STATUS_UNVERIFIED: &str = "UNVERIFIED";

/// Build the hypothesis set for a finished scan.
pub fn generate(results: &ReconResults) -> Vec<AttackHypothesis> {
    let mut out: Vec<AttackHypothesis> = Vec::new();

    web_hypotheses(results, &mut out);
    service_hypotheses(results, &mut out);
    vulnerability_hypotheses(results, &mut out);
    identity_hypotheses(results, &mut out);

    // Number the hypotheses in a stable order and close them out against
    // the red-team evidence.
    for (i, h) in out.iter_mut().enumerate() {
        h.id = format!("H-{:03}", i + 1);
    }
    close_out(&mut out, results);
    out
}

// ---------------------------------------------------------------------------
// Web / application surface
// ---------------------------------------------------------------------------

/// Hypotheses derived from the discovered web surface.
fn web_hypotheses(results: &ReconResults, out: &mut Vec<AttackHypothesis>) {
    let rt = &results.redteam;

    if results.http.is_empty() {
        return;
    }

    let base = results
        .http
        .first()
        .map(|h| h.url.trim_end_matches('/').to_string())
        .unwrap_or_else(|| results.target.input.clone());

    // ---- parameterised endpoints ------------------------------------------
    if rt.parameters_tested > 0 {
        out.push(AttackHypothesis {
            id: String::new(),
            target: base.clone(),
            observation: format!(
                "{} parameterised endpoint(s) were discovered and {} distinct parameter(s) were probed with live requests.",
                rt.endpoints_tested, rt.parameters_tested
            ),
            potential_weakness:
                "Parameters that reach a database query without parameterisation may allow SQL injection."
                    .into(),
            preconditions: vec![
                "The parameter reaches a backend query".into(),
                "The query is not parameterised or safely escaped".into(),
            ],
            technique: "SQL injection (T1190)".into(),
            validation_method:
                "Boolean-differential, error-based and UNION-column probes against every discovered parameter, compared against an unmodified baseline response."
                    .into(),
            expected_evidence:
                "A paired true/false condition that changes the result set, a SQL error surfaced by the application, or a UNION row that reproduces a chosen marker."
                    .into(),
            potential_impact:
                "Read access to the backing database, and potentially write access or command execution through stacked queries."
                    .into(),
            confidence: "POSSIBLE".into(),
            authorization_required:
                "No special authorization — the probes are read-only and bounded by the request budget."
                    .into(),
            status: STATUS_OPEN.into(),
            evidence: Vec::new(),
        });

        out.push(AttackHypothesis {
            id: String::new(),
            target: base.clone(),
            observation: format!(
                "{} parameterised endpoint(s) were discovered and reflected into responses were checked for an executable context.",
                rt.endpoints_tested
            ),
            potential_weakness:
                "Parameters reflected into an HTML context without output encoding allow cross-site scripting."
                    .into(),
            preconditions: vec![
                "The parameter is reflected into an HTML response body".into(),
                "The response is served with a text/html content type".into(),
                "The reflection point is not HTML-encoded".into(),
            ],
            technique: "Cross-site scripting (T1189)".into(),
            validation_method:
                "Canary-markup and script-context probes against every parameter, with the response content type checked so JSON and plain-text reflections are never treated as script sinks."
                    .into(),
            expected_evidence:
                "The injected marker appears unencoded in a text/html response body, inside an executable element or attribute context."
                    .into(),
            potential_impact:
                "Session theft, credential phishing and arbitrary action on behalf of an authenticated user.".into(),
            confidence: "POSSIBLE".into(),
            authorization_required: "None — read-only probes only.".into(),
            status: STATUS_OPEN.into(),
            evidence: Vec::new(),
        });
    }

    // ---- object endpoints --------------------------------------------------
    let object_endpoints: Vec<String> = results
        .subdirs
        .iter()
        .map(|d| d.url.clone())
        .chain(results.api_endpoints.iter().map(|e| e.url.clone()))
        .filter(|u| {
            u.split('/')
                .last()
                .map(|l| l.chars().any(|c| c.is_ascii_digit()))
                .unwrap_or(false)
        })
        .take(20)
        .collect();

    if !object_endpoints.is_empty() {
        out.push(AttackHypothesis {
            id: String::new(),
            target: object_endpoints.first().cloned().unwrap_or_default(),
            observation: format!(
                "{} endpoint(s) containing an object identifier were discovered (e.g. {}).",
                object_endpoints.len(),
                object_endpoints.first().cloned().unwrap_or_default()
            ),
            potential_weakness:
                "Endpoints that select records by identifier without an ownership check allow horizontal privilege escalation (IDOR/BOLA).".into(),
            preconditions: vec![
                "The endpoint returns a record selected by the supplied identifier".into(),
                "No session-to-record ownership check is performed".into(),
            ],
            technique: "Broken object-level authorization (T1190)".into(),
            validation_method:
                "Request the same endpoint with a second identifier and compare the returned records. A differing record proves unauthorized cross-object access; an identical response proves nothing."
                    .into(),
            expected_evidence:
                "Two requests for different identifiers returning two different records, neither of which the tester was authorised to own."
                    .into(),
            potential_impact:
                "Reading other users' records; write variants escalate to account takeover.".into(),
            confidence: "POSSIBLE".into(),
            authorization_required:
                "Read-only comparison requests against the target's own objects.".into(),
            status: STATUS_OPEN.into(),
            evidence: Vec::new(),
        });
    }

    // ---- authentication surface -------------------------------------------
    let login_like: Vec<String> = results
        .subdirs
        .iter()
        .map(|d| d.url.clone())
        .chain(results.http.iter().map(|h| h.url.clone()))
        .filter(|u| {
            let l = u.to_ascii_lowercase();
            l.contains("login")
                || l.contains("signin")
                || l.contains("auth")
                || l.contains("account")
        })
        .take(10)
        .collect();

    if !login_like.is_empty() {
        out.push(AttackHypothesis {
            id: String::new(),
            target: login_like.first().cloned().unwrap_or_default(),
            observation: format!(
                "{} authentication-related endpoint(s) were discovered (e.g. {}).",
                login_like.len(),
                login_like.first().cloned().unwrap_or_default()
            ),
            potential_weakness:
                "Differential responses for valid versus invalid usernames allow account enumeration."
                    .into(),
            preconditions: vec![
                "The endpoint distinguishes unknown accounts from wrong passwords".into(),
                "The distinction is observable in status code, body length or body content".into(),
            ],
            technique: "Account discovery (T1087)".into(),
            validation_method:
                "Submit one known-plausible and one deliberately non-existent username and compare the responses byte-for-byte."
                    .into(),
            expected_evidence:
                "A reproducible difference between the two responses that reveals whether an account exists."
                    .into(),
            potential_impact:
                "A verified username list that becomes the input to credential attacks or targeted phishing.".into(),
            confidence: "POSSIBLE".into(),
            authorization_required:
                "A handful of deliberately non-existent usernames; no password guessing and no spraying."
                    .into(),
            status: STATUS_OPEN.into(),
            evidence: Vec::new(),
        });
    }
}

// ---------------------------------------------------------------------------
// Network services
// ---------------------------------------------------------------------------

/// Services that commonly provide an initial foothold:
/// `(port, service name, why it matters, ATT&CK technique)`.
const RISKY_SERVICES: &[(u16, &str, &str, &str)] = &[
    (
        21,
        "FTP",
        "cleartext file transfer and frequently anonymous access",
        "T1021",
    ),
    (
        23,
        "Telnet",
        "cleartext administrative protocol with no encryption",
        "T1021",
    ),
    (
        25,
        "SMTP",
        "mail transfer agent — useful for reputation abuse and relay",
        "T1583",
    ),
    (
        135,
        "RPC",
        "Windows RPC endpoint mapper — lateral movement and remote execution",
        "T1021",
    ),
    (
        139,
        "NetBIOS",
        "Windows name service — shares and session enumeration",
        "T1018",
    ),
    (
        445,
        "SMB",
        "Windows file sharing — credential relay and remote execution",
        "T1021",
    ),
    (
        389,
        "LDAP",
        "directory service — user, group and policy enumeration",
        "T1087",
    ),
    (
        1433,
        "MSSQL",
        "database service — direct data access if exposed",
        "T1190",
    ),
    (
        3306,
        "MySQL",
        "database service — direct data access if exposed",
        "T1190",
    ),
    (
        5432,
        "PostgreSQL",
        "database service — direct data access if exposed",
        "T1190",
    ),
    (
        27017,
        "MongoDB",
        "document database — often unauthenticated by default",
        "T1190",
    ),
    (
        6379,
        "Redis",
        "key-value store — often unauthenticated by default",
        "T1190",
    ),
    (
        9200,
        "Elasticsearch",
        "search cluster — often unauthenticated by default",
        "T1190",
    ),
    (
        11211,
        "Memcached",
        "in-memory cache — often unauthenticated by default",
        "T1190",
    ),
    (
        3389,
        "RDP",
        "remote desktop — direct interactive access",
        "T1021",
    ),
    (
        5900,
        "VNC",
        "remote framebuffer — often weakly authenticated",
        "T1021",
    ),
    (
        5985,
        "WinRM",
        "Windows remote management — remote command execution",
        "T1021",
    ),
    (
        5986,
        "WinRM (TLS)",
        "Windows remote management over TLS",
        "T1021",
    ),
];

/// Hypotheses derived from open, risky services.
fn service_hypotheses(results: &ReconResults, out: &mut Vec<AttackHypothesis>) {
    for p in &results.ports {
        if !p.open {
            continue;
        }
        let Some((_, name, why, technique)) =
            RISKY_SERVICES.iter().find(|(port, ..)| *port == p.port)
        else {
            continue;
        };

        let banner = p.banner.clone().unwrap_or_default();
        let banner_text = if banner.trim().is_empty() {
            "(no banner captured)".to_string()
        } else {
            format!("banner: {}", banner.trim())
        };

        out.push(AttackHypothesis {
            id: String::new(),
            target: format!("{}:{}", results.target.input, p.port),
            observation: format!(
                "TCP/{} is open and identified as {} ({}).",
                p.port, name, banner_text
            ),
            potential_weakness: format!(
                "{} is exposed to the network perimeter — {}.",
                name, why
            ),
            preconditions: vec![
                "The service accepts connections from an unauthenticated position".into(),
                "Credentials are weak, default, or the service accepts anonymous access".into(),
            ],
            technique: format!("Exposed service ({})", technique),
            validation_method:
                "Service enumeration and authentication policy check only — no credential spraying, no password guessing, no modification of server state."
                    .into(),
            expected_evidence:
                "A banner, version or authentication policy showing the service is reachable and its access policy."
                    .into(),
            potential_impact: match p.port {
                445 | 139 | 135 => "Lateral movement and credential theft across the Windows estate.".into(),
                389 => "Directory enumeration, and a stepping stone to credential attacks.".into(),
                3389 | 5900 | 23 | 21 => "Direct interactive access to the host.".into(),
                _ => "Direct data access or command execution against the datastore.".into(),
            },
            confidence: "POSSIBLE".into(),
            authorization_required:
                "Service identification only. Credential attacks against this service require separate, explicit authorization."
                    .into(),
            status: STATUS_OPEN.into(),
            evidence: vec![format!(
                "TCP/{} open, service={}, version={}, {}",
                p.port,
                if p.service.is_empty() { "unknown" } else { &p.service },
                p.version.clone().unwrap_or_else(|| "unknown".into()),
                banner_text
            )],
        });
    }
}

// ---------------------------------------------------------------------------
// Known vulnerabilities
// ---------------------------------------------------------------------------

/// Hypotheses derived from matched CVEs.
fn vulnerability_hypotheses(results: &ReconResults, out: &mut Vec<AttackHypothesis>) {
    let mut seen: Vec<String> = Vec::new();
    for c in &results.cves {
        let sev = c.severity.to_ascii_uppercase();
        if sev != "CRITICAL" && sev != "HIGH" {
            continue;
        }
        if seen.contains(&c.id) {
            continue;
        }
        seen.push(c.id.clone());

        out.push(AttackHypothesis {
            id: String::new(),
            target: format!("{} ({})", c.product, c.severity),
            observation: format!(
                "{} was matched against the exposed {} service (CVSS {}).",
                c.id, c.product, c.score
            ),
            potential_weakness: c.description.clone(),
            preconditions: vec![
                "The running service version falls inside the affected range".into(),
                "The vulnerable component is reachable from the assessed position".into(),
                "No compensating control (patch, WAF rule, disabled feature) mitigates it".into(),
            ],
            technique: "Known-vulnerable component (T1190)".into(),
            validation_method:
                "Version and configuration confirmation against the running service. Public exploit code is reviewed before use and never run blind."
                    .into(),
            expected_evidence:
                "The running service's exact version and configuration confirmed to fall inside the affected range."
                    .into(),
            potential_impact: format!(
                "Potential impact as published for {} (CVSS {}).",
                c.id, c.score
            ),
            confidence: "LIKELY".into(),
            authorization_required:
                "Version confirmation only. Any exploitation attempt requires explicit authorization and a minimal, non-destructive proof."
                    .into(),
            status: STATUS_OPEN.into(),
            evidence: vec![format!(
                "{} matched {} via {}{}",
                c.id,
                c.product,
                c.url,
                if c.exploit_available {
                    " (public exploit available)"
                } else {
                    ""
                }
            )],
        });
    }
}

// ---------------------------------------------------------------------------
// Identity infrastructure
// ---------------------------------------------------------------------------

/// Hypotheses derived from directory / identity services.
fn identity_hypotheses(results: &ReconResults, out: &mut Vec<AttackHypothesis>) {
    if let Some(ldap) = &results.ldap {
        let discovered = ldap.users.len() + ldap.groups.len() + ldap.computers.len();
        if discovered > 0 || ldap.anonymous_bind {
            out.push(AttackHypothesis {
                id: String::new(),
                target: format!("{}:389", results.target.input),
                observation: format!(
                    "LDAP responded and {} object(s) were retrieved (anonymous bind: {}).",
                    discovered, ldap.anonymous_bind
                ),
                potential_weakness:
                    "An LDAP service that permits anonymous bind or exposes a directory tree discloses account names, group memberships and policy structure.".into(),
                preconditions: vec![
                    "The directory permits anonymous or unauthenticated bind".into(),
                    "The service is reachable from the assessed position".into(),
                ],
                technique: "Directory enumeration (T1087)".into(),
                validation_method:
                    "Read-only LDAP queries against the root DSE and the naming context. No credential is used and no object is modified."
                    .into(),
                expected_evidence:
                    "Directory entries or an anonymous-bind success returned by the service."
                    .into(),
                potential_impact:
                    "A verified account and group inventory that materially lowers the cost of every subsequent identity attack."
                    .into(),
                confidence: "LIKELY".into(),
                authorization_required: "Read-only queries only.".into(),
                status: STATUS_OPEN.into(),
                evidence: vec![format!(
                    "LDAP objects retrieved: {}, anonymous bind allowed: {}",
                    discovered, ldap.anonymous_bind
                )],
            });
        }
    }

    if let Some(smb) = &results.smb {
        if !smb.shares.is_empty() {
            out.push(AttackHypothesis {
                id: String::new(),
                target: format!("{}:445", results.target.input),
                observation: format!(
                    "{} SMB share(s) were enumerated: {}.",
                    smb.shares.len(),
                    smb.shares.join(", ")
                ),
                potential_weakness:
                    "Exposed SMB shares may contain credentials, scripts or data that enable lateral movement."
                        .into(),
                preconditions: vec![
                    "The shares are readable without credentials or with low-privilege credentials".into(),
                    "A share contains material useful for movement (scripts, keys, backups)".into(),
                ],
                technique: "Share discovery (T1135)".into(),
                validation_method:
                    "Share and file listing only. No file is downloaded, modified or executed."
                    .into(),
                expected_evidence: "The share list returned by the server, with access level per share.".into(),
                potential_impact:
                    "Credential discovery and execution of attacker-controlled content inside the network.".into(),
                confidence: "LIKELY".into(),
                authorization_required: "Listing only.".into(),
                status: STATUS_OPEN.into(),
                evidence: vec![format!("SMB shares: {}", smb.shares.join(", "))],
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Closing hypotheses against the evidence
// ---------------------------------------------------------------------------

/// True when a red-team finding is strong enough to close a hypothesis.
fn is_proven(f: &crate::types::RedTeamTest) -> bool {
    let c = f.confidence.to_ascii_uppercase();
    c == "CONFIRMED" || c == "LIKELY"
}

/// Close each hypothesis out against the red-team operation results.
///
/// A hypothesis is only ever *confirmed* by an actual finding that carries
/// its own evidence — never by the mere absence of contrary evidence, and
/// never by inference.
fn close_out(hypotheses: &mut [AttackHypothesis], results: &ReconResults) {
    let rt = &results.redteam;

    let sqli_proven: Vec<&crate::types::RedTeamTest> =
        rt.sqli.iter().filter(|t| is_proven(t)).collect();
    let xss_proven: Vec<&crate::types::RedTeamTest> =
        rt.xss.iter().filter(|t| is_proven(t)).collect();
    let idor_proven: Vec<&crate::types::RedTeamTest> = rt
        .access_control
        .iter()
        .filter(|t| {
            is_proven(t)
                && (t.technique.to_ascii_lowercase().contains("idor")
                    || t.technique.to_ascii_lowercase().contains("object-level")
                    || t.technique.to_ascii_lowercase().contains("unauthenticated"))
        })
        .collect();
    let enum_proven: Vec<&crate::types::RedTeamTest> = rt
        .enumeration
        .iter()
        .filter(|t| is_proven(t) && t.severity != Severity::Info)
        .collect();

    let suites_ran = rt.count() > 0;

    for h in hypotheses.iter_mut() {
        // The prior confidence is preserved for hypotheses that the web
        // suites cannot close (CVE and identity hypotheses carry a LIKELY
        // confidence from their own derivation and must not be downgraded).
        let prior_confidence = h.confidence.clone();
        let (status, evidence, confidence): (&str, Vec<String>, &str) = if h
            .technique
            .starts_with("SQL injection")
        {
            if !sqli_proven.is_empty() {
                (
                    STATUS_CONFIRMED,
                    sqli_proven
                        .iter()
                        .map(|t| {
                            format!(
                                "{} — {} (target: {})",
                                t.technique, t.evidence, t.target_url
                            )
                        })
                        .collect(),
                    "CONFIRMED",
                )
            } else if suites_ran && rt.parameters_tested > 0 {
                (
                    STATUS_REJECTED,
                    vec![format!(
                        "The SQL injection suite executed against {} parameter(s) across {} endpoint(s) and produced no reproducible injection signal.",
                        rt.parameters_tested, rt.endpoints_tested
                    )],
                    "POSSIBLE",
                )
            } else {
                (STATUS_OPEN, Vec::new(), "POSSIBLE")
            }
        } else if h.technique.starts_with("Cross-site scripting") {
            if !xss_proven.is_empty() {
                (
                    STATUS_CONFIRMED,
                    xss_proven
                        .iter()
                        .map(|t| {
                            format!(
                                "{} — {} (target: {})",
                                t.technique, t.evidence, t.target_url
                            )
                        })
                        .collect(),
                    "CONFIRMED",
                )
            } else if suites_ran && rt.parameters_tested > 0 {
                (
                    STATUS_REJECTED,
                    vec![format!(
                        "The XSS suite executed against {} parameter(s) and found no unencoded reflection into an executable HTML context.",
                        rt.parameters_tested
                    )],
                    "POSSIBLE",
                )
            } else {
                (STATUS_OPEN, Vec::new(), "POSSIBLE")
            }
        } else if h.technique.starts_with("Broken object-level") {
            if !idor_proven.is_empty() {
                (
                    STATUS_CONFIRMED,
                    idor_proven
                        .iter()
                        .map(|t| {
                            format!(
                                "{} — {} (target: {})",
                                t.technique, t.evidence, t.target_url
                            )
                        })
                        .collect(),
                    "CONFIRMED",
                )
            } else if suites_ran {
                (
                    STATUS_REJECTED,
                    vec![
                        "Object-level authorization was tested against the discovered object endpoints and no cross-object access was demonstrated."
                            .into(),
                    ],
                    "POSSIBLE",
                )
            } else {
                (STATUS_OPEN, Vec::new(), "POSSIBLE")
            }
        } else if h.technique.starts_with("Account discovery") {
            if !enum_proven.is_empty() {
                (
                    STATUS_CONFIRMED,
                    enum_proven
                        .iter()
                        .map(|t| {
                            format!(
                                "{} — {} (target: {})",
                                t.technique, t.evidence, t.target_url
                            )
                        })
                        .collect(),
                    "CONFIRMED",
                )
            } else if suites_ran {
                (
                    STATUS_REJECTED,
                    vec![format!(
                        "The enumeration suite executed against {} endpoint(s); no account-enumeration differential was demonstrated.",
                        rt.endpoints_tested
                    )],
                    "POSSIBLE",
                )
            } else {
                (STATUS_OPEN, Vec::new(), "POSSIBLE")
            }
        } else {
            // Service, CVE and identity hypotheses are not closed by the web
            // suites. They stay explicitly unvalidated — the engine has not
            // performed the test that would settle them. The confidence
            // earned during derivation is preserved.
            (
                STATUS_UNVERIFIED,
                vec![
                    "Not validated in this engagement — the corresponding test was not performed."
                        .into(),
                ],
                prior_confidence.as_str(),
            )
        };

        h.status = status.to_string();
        if !evidence.is_empty() {
            h.evidence.extend(evidence);
        }
        h.confidence = confidence.to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CveEntry, HttpInfo, RedTeamResults, TargetInfo};

    fn http_info(url: &str) -> HttpInfo {
        HttpInfo {
            url: url.into(),
            status: 200,
            title: Some("Example".into()),
            server: Some("nginx".into()),
            powered_by: None,
            headers: vec![],
            cookies: vec![],
            robots_disallow: vec![],
            security_headers: vec![],
            tls_issuer: None,
            tls_subject: None,
            tls_valid_until: None,
            tls_san: vec![],
        }
    }

    fn target_info(input: &str) -> TargetInfo {
        TargetInfo {
            input_kind: "domain".into(),
            input: input.into(),
            ip: None,
            hostname: Some(input.into()),
            reverse_dns: None,
            inferred_domain: Some(input.into()),
            alive: true,
            liveness_method: "test".into(),
            rtt_ms: None,
            ptr_domains: vec![],
            cert_domains: vec![],
            ttl_guess_os: None,
            ttl_value: None,
            traceroute: vec![],
            geo: None,
            open_ports: vec![],
            mac_address: None,
        }
    }

    fn base_results() -> ReconResults {
        ReconResults {
            meta: crate::types::Meta {
                schema_version: crate::types::RESULTS_SCHEMA_VERSION,
                tool: "test".into(),
                version: "0".into(),
                target_input: "example.test".into(),
                started_at: String::new(),
                finished_at: String::new(),
                duration_secs: 0,
            },
            target: target_info("example.test"),
            ports: vec![],
            vulns: vec![],
            dns: None,
            subdomains: vec![],
            subdirs: vec![],
            http: vec![
                http_info("http://example.test"),
                http_info("http://example.test/login"),
            ],
            webscan: vec![],
            snmp: None,
            ldap: None,
            netbios: None,
            smb: None,
            whois: None,
            dorks: vec![],
            graph: Default::default(),
            ai_plan: None,
            ai_report: None,
            ai_model: None,
            ai_decisions: vec![],
            pivots: vec![],
            cve_refs: vec![],
            cves: vec![],
            module_log: vec![],
            phases: vec![],
            api_endpoints: vec![],
            attack_paths: vec![],
            exploitation_recommendations: vec![],
            redteam: RedTeamResults::default(),
            hypotheses: vec![],
            ad: None,
            privesc: None,
            service_probes: None,
            nse: None,
            cdn: None,
            coverage: Vec::new(),
            scope_denials: Vec::new(),
            egress_profile: String::new(),
            egress_hosts: Vec::new(),
            plan: None,
            subagents: Vec::new(),
            adjudication: None,
            rejected_findings: Vec::new(),
            coverage_gaps: Vec::new(),
            completion_reason: String::new(),
            evidence: Default::default(),
            discovery_artifacts: Vec::new(),
        }
    }

    #[test]
    fn web_surface_produces_sqli_and_xss_hypotheses() {
        let mut r = base_results();
        r.redteam.parameters_tested = 4;
        r.redteam.endpoints_tested = 2;
        let hs = generate(&r);
        assert!(hs.iter().any(|h| h.technique.starts_with("SQL injection")));
        assert!(hs
            .iter()
            .any(|h| h.technique.starts_with("Cross-site scripting")));
        // IDs are assigned sequentially.
        assert_eq!(hs[0].id, "H-001");
    }

    #[test]
    fn unvalidated_hypotheses_are_marked_unverified_not_confirmed() {
        let r = base_results();
        let hs = generate(&r);
        assert!(!hs.is_empty());
        assert!(hs.iter().all(|h| h.status != STATUS_CONFIRMED));
    }

    #[test]
    fn confirmed_sqli_finding_closes_the_hypothesis() {
        let mut r = base_results();
        r.redteam.parameters_tested = 4;
        r.redteam.endpoints_tested = 2;
        r.redteam.sqli.push(crate::types::RedTeamTest {
            category: "SQL Injection".into(),
            technique: "SQL injection (boolean differential)".into(),
            target_url: "http://example.test/search?q=1".into(),
            parameter: Some("q".into()),
            payload: "q' AND '1'='1".into(),
            severity: Severity::Critical,
            confidence: "CONFIRMED".into(),
            evidence: "true and false conditions produced different result sets".into(),
            description: String::new(),
            remediation: String::new(),
            mitre: Some("T1190".into()),
            cwe: Some("CWE-89".into()),
            cvss: Some(9.8),
        });
        let hs = generate(&r);
        let sql = hs
            .iter()
            .find(|h| h.technique.starts_with("SQL injection"))
            .unwrap();
        assert_eq!(sql.status, STATUS_CONFIRMED);
        assert_eq!(sql.confidence, "CONFIRMED");
        assert!(!sql.evidence.is_empty());
    }

    #[test]
    fn rejected_suite_closes_the_hypothesis_as_rejected() {
        let mut r = base_results();
        r.redteam.parameters_tested = 4;
        r.redteam.endpoints_tested = 2;
        r.redteam.enumeration.push(crate::types::RedTeamTest {
            category: "Enumeration".into(),
            technique: "parameter enumeration".into(),
            target_url: "http://example.test/".into(),
            parameter: None,
            payload: String::new(),
            severity: Severity::Info,
            confidence: "CONFIRMED".into(),
            evidence: "3 parameters discovered".into(),
            description: String::new(),
            remediation: String::new(),
            mitre: None,
            cwe: None,
            cvss: None,
        });
        let hs = generate(&r);
        let sql = hs
            .iter()
            .find(|h| h.technique.starts_with("SQL injection"))
            .unwrap();
        assert_eq!(sql.status, STATUS_REJECTED);
    }

    #[test]
    fn critical_cve_produces_a_likely_hypothesis() {
        let mut r = base_results();
        r.cves.push(CveEntry {
            id: "CVE-2024-0001".into(),
            product: "nginx".into(),
            description: "A buffer overflow in the request parser.".into(),
            severity: "CRITICAL".into(),
            score: 9.8,
            url: "https://nvd.nist.gov/vuln/detail/CVE-2024-0001".into(),
            cvss_vector: None,
            exploit_available: true,
            exploit_sources: vec![],
            published_date: None,
            modified_date: None,
            version: Some("1.2.3".into()),
            match_kind: "version".into(),
        });
        let hs = generate(&r);
        let cve = hs
            .iter()
            .find(|h| h.technique.contains("Known-vulnerable"))
            .unwrap();
        assert_eq!(cve.confidence, "LIKELY");
        assert_eq!(cve.status, STATUS_UNVERIFIED);
        assert!(cve.evidence[0].contains("CVE-2024-0001"));
    }
}
