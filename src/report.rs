use crate::types::{ReconResults, Severity};
use crate::util::timestamp_slug;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Write the full report set: report.md, findings.json, link_analysis.mmd, link_analysis.json
pub fn write_reports(
    results: &ReconResults,
    out_root: &Path,
    shared: Option<&crate::state::SharedState>,
) -> Result<PathBuf> {
    let dir = out_root.join(format!(
        "nightcrawler_{}_{}",
        crate::util::safe_dir_name(&results.target.input),
        timestamp_slug()
    ));
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("creating report dir {}", dir.display()))?;

    // findings.json — everything, raw
    let json = serde_json::to_string_pretty(results).context("serialize findings")?;
    std::fs::write(dir.join("findings.json"), json)?;

    // findings.csv — the findings register as a spreadsheet.
    //
    // The operator asked for the export to be a folder carrying HTML, CSV
    // and JSON together. The JSON above is the machine-readable archive;
    // the CSV is what gets pasted into a ticket tracker; the HTML below is
    // the shareable graphical deliverable. All three belong in the same
    // folder, or the operator has to hunt for the one they want.
    //
    // A CSV failure must not destroy the graphical report — the report is
    // the deliverable, the spreadsheet is a convenience.
    if let Err(e) = write_findings_csv(results, &dir.join("findings.csv")) {
        if let Some(shared) = shared {
            shared.log(format!("⚠️  findings CSV not written: {e}"));
        }
    }

    // graph exports
    let mermaid = build_mermaid_from_graph(&results.graph);
    std::fs::write(dir.join("link_analysis.mmd"), &mermaid)?;
    std::fs::write(
        dir.join("link_analysis.json"),
        serde_json::to_string_pretty(&results.graph)?,
    )?;

    // report.md (text) + report.html (graphical dashboard)
    let md = build_markdown(results, &mermaid);
    std::fs::write(dir.join("report.md"), md)?;

    let html_path = dir.join("report.html");
    // A reporting bug must never destroy the scan results. If the graphical
    // renderer panics, fall back to a minimal but complete HTML document so
    // the operator still gets the findings — a partial report beats none.
    let html = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::report_html::build_html(results)
    })) {
        Ok(h) => h,
        Err(_) => fallback_html(results),
    };
    std::fs::write(&html_path, html)?;

    // Record the report location so the terminal banner and the TUI can
    // point the operator at the deliverable.
    if let Some(shared) = shared {
        shared.set_report_path(html_path.to_string_lossy().to_string());
    }

    // Persistent assessment state (doctrine §30). The engagement must be
    // resumable: the scope, the state, the asset inventory, the hypothesis
    // register, the findings, the attack paths and the raw evidence are
    // written next to the reports so the next run can pick up where this
    // one stopped.
    //
    // A failure here must never destroy the report: the assessment state is
    // a continuity aid, the report is the deliverable.
    match crate::assessment::persist(results, out_root, Some(&dir)) {
        Ok(adir) => {
            if let Some(shared) = shared {
                shared.log(format!("Assessment state persisted to {}", adir.display()));
            }
        }
        Err(e) => {
            if let Some(shared) = shared {
                shared.log(format!("⚠️  assessment state not persisted: {e}"));
            }
        }
    }

    Ok(html_path)
}

/// Write the findings register as CSV.
///
/// This is the same column set the TUI's original export produced, kept
/// byte-for-byte compatible so an operator's existing ticketing workflow
/// still works. The only change is *where* it lands: inside the report
/// folder next to `report.html` and `findings.json`, instead of loose in
/// the output directory where it was impossible to tell which engagement
/// it belonged to.
pub fn write_findings_csv(results: &ReconResults, path: &Path) -> Result<()> {
    let mut wtr =
        csv::Writer::from_path(path).with_context(|| format!("creating {}", path.display()))?;
    wtr.write_record(&[
        "severity",
        "category",
        "title",
        "confidence",
        "cve",
        "affected",
        "evidence",
        "description",
        "remediation_priority",
    ])?;
    for f in &results.vulns {
        let prio = f
            .remediation_priority
            .map(|p| p.to_string())
            .unwrap_or_default();
        wtr.write_record(&[
            f.severity.label(),
            "finding",
            &f.title,
            &f.confidence,
            f.cve.as_deref().unwrap_or(""),
            &f.affected,
            &f.evidence,
            &f.description,
            &prio,
        ])?;
    }
    wtr.flush()?;
    Ok(())
}

/// Minimal, dependency-free HTML fallback used when the graphical renderer
/// panics. It still carries the complete findings table so the operator is
/// never left with an empty report.
fn fallback_html(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str("<!DOCTYPE html><html><head><meta charset=\"utf-8\">");
    h.push_str("<title>NightCrawler Report</title>");
    h.push_str("<style>body{background:#0b0f14;color:#d7e0ea;font-family:ui-monospace,Menlo,monospace;margin:2rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #243040;padding:.4rem .6rem;text-align:left}th{background:#121a24}.CRITICAL{color:#ff5f56}.HIGH{color:#ff9f43}.MEDIUM{color:#feca57}.LOW{color:#48dbfb}.INFO{color:#a4b0be}</style>");
    h.push_str("</head><body>");
    h.push_str("<h1>NightCrawler Adversary Simulation Report</h1>");
    h.push_str("<p><b>Note:</b> the graphical renderer failed and this is the reduced fallback report. The raw findings remain available in <code>findings.json</code>.</p>");
    h.push_str(&format!(
        "<h2>Target: {}</h2><p>{} finding(s) across {} open port(s).</p>",
        crate::report_html::html_escape(&results.target.input),
        results.vulns.len(),
        results.target.open_ports.len()
    ));
    h.push_str("<h2>Findings</h2><table><thead><tr><th>Severity</th><th>Title</th><th>Affected</th><th>Confidence</th><th>Evidence</th></tr></thead><tbody>");
    for v in &results.vulns {
        h.push_str(&format!(
            "<tr><td class=\"{}\">{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
            format!("{:?}", v.severity).to_uppercase(),
            format!("{:?}", v.severity).to_uppercase(),
            crate::report_html::html_escape(&v.title),
            crate::report_html::html_escape(&v.affected),
            crate::report_html::html_escape(&v.confidence),
            crate::report_html::html_escape(&v.evidence),
        ));
    }
    h.push_str("</tbody></table></body></html>");
    h
}

fn build_mermaid_from_graph(graph: &crate::types::GraphData) -> String {
    let mut gb = crate::graph::GraphBuilder::new();
    // rebuild from data to reuse renderer
    let mut map = std::collections::HashMap::new();
    for n in &graph.nodes {
        let id = gb.add_node(&n.kind, &n.label);
        map.insert(n.id, id);
    }
    for e in &graph.edges {
        if let (Some(a), Some(b)) = (map.get(&e.from), map.get(&e.to)) {
            gb.add_edge(*a, *b, &e.label);
        }
    }
    gb.to_mermaid(140)
}

fn sev_tag(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

/// Markdown block describing the red-team operations that were executed.
fn redteam_markdown(results: &ReconResults) -> String {
    use crate::types::RedTeamTest;

    let rt = &results.redteam;
    let mut m = String::new();
    m.push_str("## Red Team Operations\n\n");
    m.push_str(&format!(
        "| | |\n|---|---|\n| **Operations executed** | {} |\n| **Endpoints tested** | {} |\n| **Parameters probed** | {} |\n| **HTTP requests issued** | {} |\n| **Suite duration** | {}s |\n\n",
        rt.count(),
        rt.endpoints_tested,
        rt.parameters_tested,
        rt.requests_issued,
        rt.duration_secs
    ));

    let cats: Vec<(&str, &Vec<RedTeamTest>)> = vec![
        ("SQL Injection", &rt.sqli),
        ("Cross-Site Scripting", &rt.xss),
        ("Broken Access Control", &rt.access_control),
        ("Enumeration", &rt.enumeration),
        ("Server-Side Injection", &rt.injection),
    ];

    for (title, tests) in cats {
        m.push_str(&format!("### {}\n\n", title));
        if tests.is_empty() {
            m.push_str(&format!(
                "_No {} issues detected across the probed surface._\n\n",
                title
            ));
            continue;
        }
        m.push_str("| Severity | Technique | Target | Confidence | Evidence | Remediation |\n|---|---|---|---|---|---|\n");
        for t in tests {
            let target = match &t.parameter {
                Some(p) => format!("{} [{}]", t.target_url, p),
                None => t.target_url.clone(),
            };
            let refs = match (&t.cwe, &t.mitre) {
                (Some(c), Some(mi)) => format!(" ({}, {})", c, mi),
                (Some(c), None) => format!(" ({})", c),
                (None, Some(mi)) => format!(" ({})", mi),
                (None, None) => String::new(),
            };
            m.push_str(&format!(
                "| {} | {} | {} | {} | {} | {}{} |\n",
                sev_tag(t.severity),
                t.technique.replace('|', "\\|"),
                target.replace('|', "\\|"),
                t.confidence,
                t.evidence.replace('\n', " ").replace('|', "\\|"),
                t.remediation.replace('|', "\\|"),
                refs
            ));
        }
        m.push('\n');
    }
    m
}

pub fn build_markdown(results: &ReconResults, mermaid: &str) -> String {
    let mut m = String::new();
    m.push_str("# Night Crawler — Reconnaissance Report\n\n");
    m.push_str(&format!(
        "| | |\n|---|---|\n| **Target** | {} |\n| **Started** | {} |\n| **Duration** | {}s |\n| **Tool** | {} v{} |\n\n",
        results.target.input,
        results.meta.started_at,
        results.meta.duration_secs,
        results.meta.tool,
        results.meta.version
    ));

    // Executive summary
    if let Some(ai) = &results.ai_report {
        m.push_str(ai.trim());
        m.push_str("\n\n");
    } else {
        m.push_str("## Executive Summary\n\n");
        m.push_str(&fallback_summary(results));
    }

    // Target overview
    let t = &results.target;
    m.push_str("## Target Overview\n\n");
    m.push_str(&format!(
        "| | |\n|---|---|\n| Input kind | {} |\n| IP | {} |\n| Hostname | {} |\n| Reverse DNS | {} |\n| Alive | {} ({}) |\n| RTT | {} ms |\n| Inferred domain (from IP) | {} |\n\n",
        t.input_kind,
        t.ip.map(|i| i.to_string()).unwrap_or("-".into()),
        t.hostname.clone().unwrap_or("-".into()),
        t.reverse_dns.clone().unwrap_or("-".into()),
        t.alive, t.liveness_method,
        t.rtt_ms.map(|r| format!("{:.1}", r)).unwrap_or("-".into()),
        t.inferred_domain.clone().unwrap_or("-".into()),
    ));
    if !t.ptr_domains.is_empty() {
        m.push_str(&format!("PTR domains: {}\n\n", t.ptr_domains.join(", ")));
    }
    if !t.cert_domains.is_empty() {
        m.push_str(&format!(
            "TLS certificate identities: {}\n\n",
            t.cert_domains.join(", ")
        ));
    }

    // Ports
    m.push_str("## Open Ports & Services\n\n");
    if results.ports.is_empty() {
        m.push_str("_No open TCP ports detected._\n\n");
    } else {
        m.push_str(
            "| Port | Proto | Service | Product | Version | Banner |\n|---|---|---|---|---|---|\n",
        );
        for p in &results.ports {
            m.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                p.port,
                p.proto,
                p.service,
                p.product.clone().unwrap_or("-".into()),
                p.version.clone().unwrap_or("-".into()),
                p.banner
                    .clone()
                    .unwrap_or("-".into())
                    .replace('|', "\\|")
                    .replace('\n', " ")
            ));
        }
        m.push('\n');
    }

    // Vulnerability findings
    m.push_str("## Vulnerability Findings\n\n");
    if results.vulns.is_empty() {
        m.push_str("_No version-based CVE matches or exposure findings from the local fingerprint database._\n\n");
    } else {
        for v in &results.vulns {
            m.push_str(&format!(
                "### [{}] {} {}\n\n- **Severity:** {}\n- **Affected:** {}\n- **Evidence:** {}\n- {}\n{}\n{}\n\n",
                sev_tag(v.severity),
                v.title,
                v.cve.clone().map(|c| format!("({})", c)).unwrap_or_default(),
                sev_tag(v.severity),
                v.affected,
                v.evidence.replace('\n', " "),
                v.description,
                v.reference
                    .clone()
                    .map(|r| format!("- **Reference:** {}", r))
                    .unwrap_or_default(),
                if v.next_steps.is_empty() {
                    String::new()
                } else {
                    format!(
                        "- **Next Steps:**\n{}",
                        v.next_steps
                            .iter()
                            .map(|s| format!("  - {}", s))
                            .collect::<Vec<_>>()
                            .join("\n")
                    )
                },
            ));
        }
    }

    // Red-team operations
    m.push_str(&redteam_markdown(results));

    // DNS
    if let Some(dns) = &results.dns {
        m.push_str("## DNS Recon\n\n");
        m.push_str(&format!("**Records ({}):**\n\n", dns.records.len()));
        if !dns.records.is_empty() {
            m.push_str("| Type | Name | Value |\n|---|---|---|\n");
            for r in dns.records.iter().take(200) {
                m.push_str(&format!(
                    "| {} | {} | {} |\n",
                    r.rtype,
                    r.name.replace('|', "\\|"),
                    r.value.replace('|', "\\|")
                ));
            }
            m.push('\n');
        }
        m.push_str(&format!(
            "**Wildcard detection:** {}\n\n",
            dns.wildcard
                .clone()
                .map(|w| format!("WILDCARD present ({})", w))
                .unwrap_or("no wildcard".into())
        ));
        m.push_str(&format!(
            "**Zone transfer (AXFR):** {}\n\n",
            if dns.axfr_success {
                format!(
                    "SUCCESS against {} — {} records leaked",
                    dns.axfr_servers.join(", "),
                    dns.axfr_records.len()
                )
            } else {
                "failed on all nameservers (properly configured)".into()
            }
        ));
        if dns.axfr_success {
            m.push_str("| Type | Name | Value |\n|---|---|---|\n");
            for r in dns.axfr_records.iter().take(300) {
                m.push_str(&format!(
                    "| {} | {} | {} |\n",
                    r.rtype,
                    r.name.replace('|', "\\|"),
                    r.value.replace('|', "\\|")
                ));
            }
            m.push('\n');
        }
    }

    // Subdomains
    m.push_str(&format!("## Subdomains ({})\n\n", results.subdomains.len()));
    if results.subdomains.is_empty() {
        m.push_str("_No subdomains discovered._\n\n");
    } else {
        m.push_str("| Subdomain | IPs | Source |\n|---|---|---|\n");
        for s in results.subdomains.iter().take(300) {
            m.push_str(&format!(
                "| {} | {} | {} |\n",
                s.name,
                s.ips.join(", "),
                s.source
            ));
        }
        m.push('\n');
    }

    // HTTP fingerprint
    if !results.http.is_empty() {
        m.push_str("## HTTP Fingerprint\n\n");
        for h in &results.http {
            m.push_str(&format!("### {}\n\n", h.url));
            m.push_str(&format!(
                "- Status: {} | Title: {} \n",
                h.status,
                h.title.clone().unwrap_or("-".into())
            ));
            m.push_str(&format!(
                "- Server: {} | X-Powered-By: {}\n",
                h.server.clone().unwrap_or("-".into()),
                h.powered_by.clone().unwrap_or("-".into())
            ));
            let missing: Vec<String> = h
                .security_headers
                .iter()
                .filter(|(_, ok)| !ok)
                .map(|(k, _)| k.clone())
                .collect();
            if !missing.is_empty() {
                m.push_str(&format!(
                    "- Missing security headers: {}\n",
                    missing.join(", ")
                ));
            }
            if !h.cookies.is_empty() {
                m.push_str(&format!(
                    "- Cookies: {}\n",
                    h.cookies
                        .iter()
                        .map(|c| c.split(';').next().unwrap_or("").to_string())
                        .collect::<Vec<_>>()
                        .join("; ")
                ));
            }
            if !h.robots_disallow.is_empty() {
                m.push_str(&format!(
                    "- robots.txt disallows ({}): {}\n",
                    h.robots_disallow.len(),
                    h.robots_disallow.join(", ")
                ));
            }
            if let Some(issuer) = &h.tls_issuer {
                m.push_str(&format!(
                    "- TLS: issuer = {}, subject = {}, valid until {}\n",
                    issuer,
                    h.tls_subject.clone().unwrap_or("-".into()),
                    h.tls_valid_until.clone().unwrap_or("-".into())
                ));
                if !h.tls_san.is_empty() {
                    m.push_str(&format!("- TLS SANs: {}\n", h.tls_san.join(", ")));
                }
            }
            m.push('\n');
        }
    }

    // Directories
    m.push_str(&format!(
        "## Discovered Web Paths ({})\n\n",
        results.subdirs.len()
    ));
    if results.subdirs.is_empty() {
        m.push_str("_No web paths discovered (or no web service)._\n\n");
    } else {
        m.push_str("| URL | Status | Length | Title | Note |\n|---|---|---|---|---|\n");
        for d in results.subdirs.iter().take(400) {
            m.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                d.url,
                d.status,
                d.length,
                d.title.clone().unwrap_or("-".into()),
                d.note
            ));
        }
        m.push('\n');
    }

    // SNMP
    if let Some(snmp) = &results.snmp {
        m.push_str("## SNMP Enumeration\n\n");
        m.push_str(&format!(
            "- Community string: `{}` ({})\n",
            snmp.community, snmp.version
        ));
        m.push_str(&format!(
            "- sysDescr: {}\n",
            snmp.sysdescr.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "- sysName: {}\n",
            snmp.sysname.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "- sysLocation: {}\n",
            snmp.syslocation.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "- sysContact: {}\n",
            snmp.syscontact.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "- sysObjectID: {}\n",
            snmp.sysobjectid.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "- Uptime: {}\n",
            snmp.uptime.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "- Vendor guess: {}\n",
            snmp.vendor_guess.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "\nMIB-2 walk collected **{}** varbinds (full data in findings.json). Sample:\n\n",
            snmp.varbind_count
        ));
        for (oid, val) in snmp.objects.iter().take(40) {
            let v: String = val.chars().take(80).collect();
            m.push_str(&format!("- `{}` = {}\n", oid, v));
        }
        m.push('\n');
    }

    // LDAP
    if let Some(ldap) = &results.ldap {
        m.push_str("## LDAP Enumeration\n\n");
        m.push_str(&format!("- Server: `{}`\n", ldap.server));
        m.push_str(&format!(
            "- Anonymous bind: {}\n",
            if ldap.anonymous_bind {
                "ALLOWED"
            } else {
                "denied"
            }
        ));
        if !ldap.root_dse.is_empty() {
            m.push_str("\n**RootDSE:**\n\n| Attribute | Value |\n|---|---|\n");
            for (k, v) in ldap.root_dse.iter().take(40) {
                m.push_str(&format!("| {} | {} |\n", k, v.replace('|', "\\|")));
            }
            m.push('\n');
        }
        if !ldap.users.is_empty() {
            m.push_str(&format!(
                "\n**Users ({}):** {}\n\n",
                ldap.users.len(),
                ldap.users.join(", ")
            ));
        }
        if !ldap.groups.is_empty() {
            m.push_str(&format!(
                "**Groups ({}):** {}\n\n",
                ldap.groups.len(),
                ldap.groups.join(", ")
            ));
        }
        if !ldap.computers.is_empty() {
            m.push_str(&format!(
                "**Computers ({}):** {}\n\n",
                ldap.computers.len(),
                ldap.computers.join(", ")
            ));
        }
        if !ldap.note.is_empty() {
            m.push_str(&format!("Note: {}\n\n", ldap.note));
        }
    }

    // NetBIOS / SMB
    if let Some(nb) = &results.netbios {
        m.push_str("## NetBIOS Enumeration\n\n");
        m.push_str(&format!("- MAC address: {}\n", nb.mac_address));
        m.push_str("\n| Name | Service |\n|---|---|\n");
        for (name, svc) in &nb.names {
            m.push_str(&format!("| {} | {} |\n", name, svc));
        }
        m.push('\n');
    }
    if let Some(smb) = &results.smb {
        m.push_str("## SMB Enumeration\n\n");
        m.push_str(&format!(
            "- Tools available: {}\n",
            if smb.tools_available.is_empty() {
                "none".into()
            } else {
                smb.tools_available.join(", ")
            }
        ));
        if !smb.shares.is_empty() {
            m.push_str("\n**Shares:**\n\n");
            for s in &smb.shares {
                m.push_str(&format!("- {}\n", s));
            }
        }
        if !smb.users.is_empty() {
            m.push_str(&format!(
                "\n**Domain users ({}):** {}\n",
                smb.users.len(),
                smb.users.join(", ")
            ));
        }
        if !smb.groups.is_empty() {
            m.push_str(&format!(
                "\n**Domain groups ({}):** {}\n",
                smb.groups.len(),
                smb.groups.join(", ")
            ));
        }
        for n in &smb.notes {
            m.push_str(&format!("- {}\n", n));
        }
        m.push('\n');
    }

    // WHOIS
    if let Some(w) = &results.whois {
        m.push_str("## WHOIS\n\n");
        m.push_str(&format!("- Server: {}\n", w.server));
        m.push_str(&format!(
            "- Registrar: {}\n",
            w.registrar.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "- Created: {}\n",
            w.created.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "- Expires: {}\n",
            w.expires.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "- Organization: {}\n",
            w.org.clone().unwrap_or("-".into())
        ));
        m.push_str(&format!(
            "- Abuse contact: {}\n\n",
            w.abuse_email.clone().unwrap_or("-".into())
        ));
        m.push_str("<details><summary>Raw WHOIS</summary>\n\n```\n");
        let raw: String = w.raw.chars().take(6000).collect();
        m.push_str(&raw);
        m.push_str("\n```\n</details>\n\n");
    }

    // Dorks
    if !results.dorks.is_empty() {
        m.push_str("## OSINT / Dorking Results\n\n");
        for d in &results.dorks {
            m.push_str(&format!("**`{}`** _({})_\n\n", d.query, d.engine));
            if let Some(e) = &d.error {
                m.push_str(&format!("> error: {}\n\n", e));
            } else if d.results.is_empty() {
                m.push_str("> no results\n\n");
            } else {
                for r in &d.results {
                    m.push_str(&format!("- {}\n", r));
                }
                m.push('\n');
            }
        }
    }

    // Link analysis
    m.push_str("## Link Analysis (entity graph)\n\n");
    m.push_str(&format!(
        "Graph contains **{} nodes** and **{} edges**. Top hub entities:\n\n",
        results.graph.nodes.len(),
        results.graph.edges.len()
    ));
    let mut gb = crate::graph::GraphBuilder::new();
    let mut map = std::collections::HashMap::new();
    for n in &results.graph.nodes {
        let id = gb.add_node(&n.kind, &n.label);
        map.insert(n.id, id);
    }
    for e in &results.graph.edges {
        if let (Some(a), Some(b)) = (map.get(&e.from), map.get(&e.to)) {
            gb.add_edge(*a, *b, &e.label);
        }
    }
    for (kind, label, degree) in gb.hubs(15) {
        m.push_str(&format!("- **{}** `{}` — {} links\n", kind, label, degree));
    }
    m.push_str("\n### Entity Relationship Diagram (Mermaid)\n\n```mermaid\n");
    m.push_str(mermaid);
    m.push_str("\n```\n\n");

    // AI decision timeline
    if !results.ai_decisions.is_empty() {
        m.push_str("## AI Decision Timeline\n\n");
        m.push_str("| Stage | Decision | Rationale |\n|---|---|---|\n");
        for d in &results.ai_decisions {
            m.push_str(&format!(
                "| {} | `{}` | {} |\n",
                d.stage,
                d.decision.replace('|', "\\|"),
                d.rationale.replace('|', "\\|")
            ));
        }
        m.push('\n');
    }

    // Pivot domains
    if !results.pivots.is_empty() {
        m.push_str(&format!(
            "## Pivot Domains ({} — AI-selected)\n\n",
            results.pivots.len()
        ));
        for p in &results.pivots {
            m.push_str(&format!("### {}\n\n", p.domain));
            if let Some(dns) = &p.dns {
                m.push_str(&format!(
                    "- {} DNS records · AXFR: {}\n",
                    dns.records.len(),
                    if dns.axfr_success {
                        format!("SUCCESS ({} records)", dns.axfr_records.len())
                    } else {
                        "refused".to_string()
                    }
                ));
                for r in dns.records.iter().take(15) {
                    m.push_str(&format!("  - {} {} -> {}\n", r.rtype, r.name, r.value));
                }
            }
            let dork_hits: usize = p.dorks.iter().map(|d| d.results.len()).sum();
            m.push_str(&format!("- dorking: {} result URLs\n\n", dork_hits));
        }
    }

    // AI recommendations
    if let Some(plan) = &results.ai_plan {
        m.push_str("## AI Planning Notes\n\n");
        m.push_str(&format!(
            "- Model: `{}`\n- Selected modules: {}\n- Priorities: {}\n- Rationale: {}\n\n",
            plan.model,
            plan.modules.join(", "),
            plan.priorities.join("; "),
            plan.rationale
        ));
    }

    // Module log
    m.push_str("## Execution Log\n\n```\n");
    for (phase, summary) in results.phases.iter().take(60) {
        m.push_str(&format!("[{}] {}\n", phase, summary));
    }
    m.push_str("```\n\n");

    m.push_str("## Appendix\n\n- Full raw data: `findings.json`\n- Mermaid graph: `link_analysis.mmd`\n- Graph JSON: `link_analysis.json`\n\n");
    m.push_str(
        "_Generated by Night Crawler. Use only against systems you are authorized to test._\n",
    );
    m
}

fn fallback_summary(results: &ReconResults) -> String {
    let mut s = String::new();
    s.push_str("_AI analysis disabled or unavailable — rule-based intelligence summary._\n\n");

    let open: Vec<_> = results.ports.iter().filter(|p| p.open).collect();
    let crit = results
        .vulns
        .iter()
        .filter(|v| v.severity == Severity::Critical)
        .count();
    let high = results
        .vulns
        .iter()
        .filter(|v| v.severity == Severity::High)
        .count();
    let med = results
        .vulns
        .iter()
        .filter(|v| v.severity == Severity::Medium)
        .count();
    let low = results
        .vulns
        .iter()
        .filter(|v| v.severity == Severity::Low)
        .count();

    // risk score mirrors the HTML dashboard gauge
    let score: u32 = results
        .vulns
        .iter()
        .map(|v| match v.severity {
            Severity::Critical => 25,
            Severity::High => 15,
            Severity::Medium => 8,
            Severity::Low => 3,
            Severity::Info => 1,
        })
        .sum::<u32>()
        .min(100);
    let rating = if crit > 0 {
        "CRITICAL"
    } else if high > 0 {
        "HIGH"
    } else if med > 0 {
        "MEDIUM"
    } else if low > 0 {
        "LOW"
    } else {
        "MINIMAL"
    };

    // ---- risk assessment table ---------------------------------------------
    s.push_str("### Risk Assessment\n\n");
    s.push_str("| Dimension | Assessment |\n|---|---|\n");
    s.push_str(&format!("| **Overall Risk** | **{}** |\n", rating));
    s.push_str(&format!("| **Risk Score** | {}/100 |\n", score));
    s.push_str(&format!("| **Critical / High** | {} / {} |\n", crit, high));
    s.push_str(&format!("| **Medium / Low** | {} / {} |\n", med, low));
    s.push_str(&format!("| **Exposed Services** | {} |\n", open.len()));
    s.push_str(&format!(
        "| **Attack Paths** | {} |\n",
        results.attack_paths.len()
    ));
    s.push_str(&format!(
        "| **Host** | {} |\n\n",
        results
            .target
            .ip
            .map(|i| i.to_string())
            .unwrap_or_else(|| "unknown".into())
    ));

    // ---- key intelligence ----------------------------------------------------
    s.push_str("### Key Intelligence\n\n");
    s.push_str(&format!(
        "- Target `{}` is {} ({} open TCP port{}).\n",
        results.target.input,
        if results.target.alive {
            "up"
        } else {
            "not responding"
        },
        open.len(),
        if open.len() == 1 { "" } else { "s" }
    ));
    for p in open.iter().take(8) {
        s.push_str(&format!(
            "  - `{}` — {}{}\n",
            p.port,
            p.product.clone().unwrap_or_else(|| p.service.clone()),
            match &p.version {
                Some(v) => format!(" {}", v),
                None => String::new(),
            }
        ));
    }
    s.push('\n');
    s.push_str(&format!(
        "- {} critical / {} high findings (local fingerprint + NVD product/version matching).\n",
        crit, high
    ));
    if let Some(dns) = &results.dns {
        if dns.axfr_success {
            s.push_str(&format!(
                "- **Zone transfer succeeded** against {} — the entire DNS zone is exposed.\n",
                dns.axfr_servers.join(", ")
            ));
        }
    }
    if !results.subdomains.is_empty() {
        s.push_str(&format!(
            "- {} subdomains discovered (sources: crt.sh + dictionary).\n",
            results.subdomains.len()
        ));
    }
    if let Some(snmp) = &results.snmp {
        s.push_str(&format!(
            "- SNMP exposed with community string `{}`.\n",
            snmp.community
        ));
    }
    if let Some(ldap) = &results.ldap {
        if ldap.anonymous_bind {
            s.push_str("- LDAP allows anonymous binds and directory data was retrieved.\n");
        }
    }

    // ---- priority actions ----------------------------------------------------
    s.push_str("\n### Priority Actions\n\n");
    let mut actions: Vec<String> = Vec::new();
    for v in results
        .vulns
        .iter()
        .filter(|v| matches!(v.severity, Severity::Critical | Severity::High))
        .take(5)
    {
        actions.push(format!(
            "**{}** — {}{}",
            sev_tag(v.severity),
            v.title,
            v.cve
                .clone()
                .map(|c| format!(" ({})", c))
                .unwrap_or_default()
        ));
    }
    if results
        .dns
        .as_ref()
        .map(|d| d.axfr_success)
        .unwrap_or(false)
    {
        actions.push(
            "**CRITICAL** — Restrict zone transfers to trusted secondary resolvers".to_string(),
        );
    }
    if actions.is_empty() {
        actions.push(
            "Continue monitoring and re-run reconnaissance after remediation cycles".to_string(),
        );
    }
    for (i, a) in actions.iter().enumerate() {
        s.push_str(&format!("{}. {}\n", i + 1, a));
    }
    s.push('\n');
    s
}
