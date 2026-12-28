//! The dashboard layer — one linked filter across every view.
//!
//! The report is a document, but it is also a *tool*. An operator who
//! finds a Critical on one asset wants to see, in one click, every other
//! finding on that asset, every technique that touches it, and every
//! attack path that proves it. A report that renders the same list six
//! times in six unconnected tables cannot answer that question.
//!
//! So the dashboard has three parts:
//!
//! * a **canonical finding list** — one record per defensible finding,
//!   carrying the identity every view needs (severity, weakness family,
//!   asset, confidence, proof basis);
//! * a **single filter state** — severity, weakness family, asset, a
//!   free-text query, and an explicit selection — that every view
//!   consults;
//! * **cross-filtering** — selecting a cell in the heatmap, a point on
//!   the timeline or a node in the topology narrows every other view,
//!   and the views report how many findings remain.
//!
//! The authority for *what is a finding* stays in
//! `crate::report_view::defensible_findings()`. The dashboard never
//! re-derives it, so a hardening note can never leak into a filtered
//! count and the filter bar can never disagree with the findings table.

use crate::types::{ReconResults, Severity, VulnFinding};
use serde::Serialize;

// ---------------------------------------------------------------------------
// The canonical finding list
// ---------------------------------------------------------------------------

/// One finding, as the dashboard sees it.
///
/// The record carries exactly what every view needs to place the finding
/// on its own axis. It deliberately does **not** carry the evidence — the
/// drill-down already owns that, and duplicating it would double the
/// report's size for no reader benefit.
#[derive(Debug, Clone, Serialize)]
pub struct DashboardFinding {
    /// The stable id used by every view (`f0`, `f1`, …).
    pub id: String,
    /// The finding's title.
    pub title: String,
    /// The affected asset, as the findings register records it.
    pub asset: String,
    /// `critical` / `high` / `medium` / `low` / `info`.
    pub severity: String,
    /// The weakness family (`web`, `api`, `identity`, `local`, `infra`,
    /// `credential`, `config`).
    pub kind: String,
    /// The confidence the adjudication left on the finding.
    pub confidence: String,
    /// The proof basis (`executed-live`, `static-analysis-unexecuted`,
    /// `unverified`).
    pub proof: String,
    /// The CVE, when the register carries one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
    /// A lower-cased search blob: title, asset, CVE, confidence, proof,
    /// description and family.
    pub text: String,
}

/// The canonical finding list for one engagement.
///
/// The order is the findings register's order, so the id `fN` is stable
/// across every view in the document.
pub fn dashboard_findings(results: &ReconResults) -> Vec<DashboardFinding> {
    let mut out = Vec::new();
    for (idx, v) in crate::report_view::defensible_findings(results)
        .iter()
        .enumerate()
    {
        let kind = categorize_vuln(results, v);
        let proof = crate::report_view::proof_basis(results, v);
        let text = format!(
            "{} {} {} {} {} {} {}",
            v.title,
            v.affected,
            v.cve.as_deref().unwrap_or(""),
            v.confidence,
            v.description,
            proof.label(),
            kind,
        )
        .to_lowercase();
        out.push(DashboardFinding {
            id: format!("f{}", idx),
            title: v.title.clone(),
            asset: v.affected.clone(),
            severity: severity_key(&v.severity),
            kind,
            confidence: v.confidence.clone(),
            proof: proof.label().to_string(),
            cve: v.cve.clone(),
            text,
        });
    }
    out
}

/// The severity key used by every view.
pub fn severity_key(s: &Severity) -> String {
    format!("{:?}", s).to_lowercase()
}

/// The heatmap's category for a finding.
///
/// The category is derived from the **same classifier** the drill-down
/// uses, so a finding cannot be filed as "web" in one place and as
/// "identity" in another. A directory escalation path is not a web
/// vulnerability, and a local filesystem fact is not either — the heatmap
/// is the operator's map of *where* the weaknesses are.
///
/// The renderer owns this classifier (`report_html::categorize_vuln`) and
/// the dashboard calls it, rather than keeping a second copy: two copies
/// would eventually disagree, and a disagreement here would put a
/// directory finding in the "web" column of the heatmap while the
/// drill-down showed identity guidance.
pub fn categorize_vuln(results: &ReconResults, v: &VulnFinding) -> String {
    crate::report_html::categorize_vuln(results, v)
}

// ---------------------------------------------------------------------------
// Attack paths and topology: the link back to the findings
// ---------------------------------------------------------------------------

/// One attack path, with the findings it proves.
#[derive(Debug, Clone, Serialize)]
pub struct DashboardPath {
    /// The path's index in the register.
    pub index: usize,
    /// The path's name.
    pub name: String,
    /// The worst severity across the path's steps.
    pub severity: String,
    /// The ids of the findings this chain proves.
    pub fids: Vec<String>,
}

/// Link every attack path to the findings it proves.
///
/// The link uses `agent::chain_covers_finding` — the same authority that
/// decides whether a finding already has a chain — so the dashboard and
/// the chain builder can never disagree about which path proves what.
pub fn dashboard_paths(results: &ReconResults) -> Vec<DashboardPath> {
    let findings = crate::report_view::defensible_findings(results);
    let mut out = Vec::new();
    for (index, path) in results.attack_paths.iter().enumerate() {
        let fids = findings
            .iter()
            .enumerate()
            .filter(|(_, v)| crate::agent::chain_covers_finding(path, v))
            .map(|(i, _)| format!("f{}", i))
            .collect();
        out.push(DashboardPath {
            index,
            name: path.name.clone(),
            severity: severity_key(&path.worst_step_severity()),
            fids,
        });
    }
    out
}

/// One topology node, with the findings that touch it.
#[derive(Debug, Clone, Serialize)]
pub struct DashboardNode {
    /// The node's id in the topology graph.
    pub id: String,
    /// The node's label.
    pub label: String,
    /// The ids of the findings that affect this node.
    pub fids: Vec<String>,
}

/// The findings that touch a labelled asset.
///
/// The match is deliberately loose on the *label* side and exact on the
/// finding side: a finding recorded against `https://example.com/login`
/// belongs to the `example.com` node, and a finding recorded against
/// `example.com:445` belongs to both the `example.com` node and the
/// `smb:445` service node.
pub fn findings_for_label(findings: &[DashboardFinding], label: &str) -> Vec<String> {
    let needle = label.trim().to_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    // A service node is labelled `product:port`; the port alone is too
    // weak an anchor (it matches every `https://host:443/...`), so the
    // service nodes match on the port **and** the product.
    let (product, port) = match label.rsplit_once(':') {
        Some((p, pt)) if pt.chars().all(|c| c.is_ascii_digit()) => {
            (Some(p.to_lowercase()), pt.to_string())
        }
        _ => (None, String::new()),
    };
    let mut out = Vec::new();
    for f in findings {
        let asset = f.asset.to_lowercase();
        let hit = match (&product, &port) {
            // A service node is labelled `product:port`; the port alone is
            // too weak an anchor (it matches every `https://host:443/...`),
            // so the service nodes match on the port **and** the product.
            (Some(product), port) if !port.is_empty() => {
                let has_port = asset.contains(&format!(":{}", port));
                let has_product = !product.is_empty() && asset.contains(product);
                has_port && has_product
            }
            _ => asset.contains(&needle),
        };
        if hit {
            out.push(f.id.clone());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The payload the page carries
// ---------------------------------------------------------------------------

/// Everything the dashboard's JavaScript needs, in one object.
#[derive(Debug, Clone, Serialize)]
pub struct DashboardPayload {
    /// The canonical finding list.
    pub findings: Vec<DashboardFinding>,
    /// The attack paths and the findings they prove.
    pub paths: Vec<DashboardPath>,
    /// The topology nodes and the findings that touch them.
    pub nodes: Vec<DashboardNode>,
    /// The distinct assets, for the asset filter.
    pub assets: Vec<String>,
    /// The distinct weakness families, for the family filter.
    pub kinds: Vec<String>,
}

/// Build the dashboard payload.
pub fn dashboard_payload(results: &ReconResults) -> DashboardPayload {
    let findings = dashboard_findings(results);
    let paths = dashboard_paths(results);

    // The topology nodes mirror `report_html::build_network_topology_data`;
    // the ids and labels must agree so the cross-filter can bind them.
    let mut nodes = Vec::new();
    nodes.push(DashboardNode {
        id: "target".to_string(),
        label: results.target.input.clone(),
        fids: findings_for_label(&findings, &results.target.input),
    });
    for (i, sub) in results.subdomains.iter().enumerate() {
        nodes.push(DashboardNode {
            id: format!("sub-{}", i),
            label: sub.name.clone(),
            fids: findings_for_label(&findings, &sub.name),
        });
    }
    for p in &results.ports {
        if !p.open {
            continue;
        }
        nodes.push(DashboardNode {
            id: format!("svc-{}", p.port),
            label: format!("{}:{}", p.service, p.port),
            fids: findings_for_label(&findings, &format!("{}:{}", p.service, p.port)),
        });
    }

    let mut assets: Vec<String> = findings.iter().map(|f| f.asset.clone()).collect();
    assets.sort();
    assets.dedup();

    let mut kinds: Vec<String> = findings.iter().map(|f| f.kind.clone()).collect();
    kinds.sort();
    kinds.dedup();

    DashboardPayload {
        findings,
        paths,
        nodes,
        assets,
        kinds,
    }
}

// ---------------------------------------------------------------------------
// Section navigation
// ---------------------------------------------------------------------------

/// One section of the report, as the navigation sees it.
#[derive(Debug, Clone)]
pub struct SectionRef {
    /// The DOM id of the section.
    pub id: String,
    /// The section's key.
    pub key: String,
    /// The section's title (already HTML-escaped by the renderer).
    pub title: String,
}

/// Extract the report's sections from the assembled body.
///
/// The navigation is derived from the document rather than from a
/// hand-maintained list, so a section can never appear in the sidebar
/// without existing in the report, or exist in the report without
/// appearing in the sidebar.
pub fn extract_sections(body: &str) -> Vec<SectionRef> {
    const MARK: &str = "<div class=\"section nc-section\"";
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(idx) = rest.find(MARK) {
        let tail = &rest[idx + MARK.len()..];
        let end = match tail.find('>') {
            Some(e) => e,
            None => break,
        };
        let attrs = &tail[..end];
        out.push(SectionRef {
            id: attr_value(attrs, "id=\""),
            key: attr_value(attrs, "data-sec-key=\""),
            title: unescape_html(&attr_value(attrs, "data-sec-title=\"")),
        });
        rest = &tail[end + 1..];
    }
    out
}

/// Read one HTML attribute value out of an attribute list.
fn attr_value(attrs: &str, prefix: &str) -> String {
    match attrs.find(prefix) {
        Some(idx) => {
            let rest = &attrs[idx + prefix.len()..];
            match rest.find('"') {
                Some(end) => rest[..end].to_string(),
                None => String::new(),
            }
        }
        None => String::new(),
    }
}

/// Undo the escaping the renderer applied to an attribute value.
///
/// The renderer escapes every attribute it writes, so the sidebar needs
/// the *raw* title back — otherwise `Scope & Authorization` would be
/// rendered as `Scope &amp; Authorization` in the navigation.
fn unescape_html(s: &str) -> String {
    // The entity names are assembled from the ampersand so the source
    // cannot be misread as pre-escaped markup.
    let amp = "&";
    s.replace(&format!("{}lt;", amp), "<")
        .replace(&format!("{}gt;", amp), ">")
        .replace(&format!("{}quot;", amp), "\"")
        .replace(&format!("{}#39;", amp), "'")
        .replace(&format!("{}amp;", amp), "&")
}

/// The stable key for a report section.
///
/// The key is what the summary dispatcher and the DOM id are built from,
/// so it has to survive a title rewording: renaming *"Interactive Attack
/// Paths"* to *"Attack Paths"* must not orphan the section's summary or
/// break its navigation anchor.
///
/// The table is therefore explicit rather than derived. A title that is
/// not listed falls back to a slug of the title, which is still unique
/// and still stable for as long as the title is.
pub fn section_key(title: &str) -> String {
    let key: &str = match title {
        "Executive Summary / Analysis" => "exec-summary",
        "Scope & Authorization" => "scope",
        "Scan Statistics" => "stats",
        "Visual Overview" => "charts",
        "Target Host Information" => "host",
        "Methodology" => "methodology",
        "Attack Surface Map (Interactive)" => "attack-surface",
        "DNS Reconnaissance & Zone Transfer" => "dns",
        "Active Directory Enumeration" => "ad",
        "Local Privilege Escalation Surface" => "privesc",
        "Observed Service Probes & NSE Script Families" => "surface-probes",
        "CDN Edge & Origin Discovery" => "cdn-origin",
        "Kill Chain Graph (Animated)" => "kill-chain",
        "Attack Path Graphs (Existence-Proof Chains)" => "attack-path-graphs",
        "Vulnerability Heatmap" => "vuln-heatmap",
        "Credential Map — NOT EXERCISED" => "credential-map",
        "Network Topology" => "network-topology",
        "Credential Reuse Heatmap — NOT EXERCISED" => "credential-heatmap",
        "Interactive Attack Paths" => "attack-paths-interactive",
        "Vulnerability Discovery Timeline" => "vuln-timeline",
        "All Findings" => "findings",
        "Hardening Notes" => "hardening",
        "Attack Paths — Vulnerability Existence Proofs" => "attack-paths",
        "Red Team Operations" => "redteam",
        "Red Team Assessment" => "red-team-assessment",
        "Exploitation Recommendations" => "exploitation",
        "API Endpoints Discovered" => "api",
        "CVE / Exploit References" => "cves",
        "MITRE ATT&CK Coverage Heatmap" => "mitre",
        "Remediation Priority Matrix" => "remediation-priority",
        "Remediation Tracker" => "remediation-tracker",
        "Raw Evidence Explorer" => "evidence",
        "Agent Plan" => "plan",
        "Sub-Agents (Specialist Workers)" => "subagents",
        "Finding Adjudication (Prosecutor · Defender · Judge)" => "adjudication",
        "AI Agent Decisions" => "ai-decisions",
        "Pivot Log" => "pivot-log",
        "Limitations" => "limitations",
        "Conclusion" => "conclusion",
        _ => "",
    };
    if !key.is_empty() {
        return key.to_string();
    }
    // A title that is not listed falls back to a slug of the title, which
    // is still unique and still stable for as long as the title is.
    let mut slug = String::new();
    let mut prev_dash = false;
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    slug.trim_end_matches('-').to_string()
}

/// The sidebar navigation for the report.
///
/// The sidebar is the operator's table of contents and their filter
/// console: the sections are collapsible, the current one is highlighted
/// as the reader scrolls, and the severity chips at the top drive the
/// same filter state as the findings table.
pub fn nav_html(sections: &[SectionRef]) -> String {
    let mut h = String::new();
    h.push_str(
        r###"<nav class="nc-sidebar" id="nc-sidebar" aria-label="Report sections">
  <div class="nc-sidebar-head">
    <div class="nc-sidebar-title">Contents</div>
    <div class="nc-sidebar-actions">
      <button type="button" class="nc-mini-btn" onclick="ncSetAllSections(true)">Expand</button>
      <button type="button" class="nc-mini-btn" onclick="ncSetAllSections(false)">Collapse</button>
    </div>
  </div>
  <ol class="nc-nav-list" id="nc-nav-list">"###,
    );
    for s in sections {
        h.push_str(&format!(
            "<li><a class=\"nc-nav-link\" href=\"#{id}\" data-target=\"{id}\">{title}</a></li>",
            id = s.id,
            title = s.title,
        ));
    }
    h.push_str("</ol></nav>");
    h
}

// ---------------------------------------------------------------------------
// The filter bar
// ---------------------------------------------------------------------------

/// The linked filter bar.
///
/// The bar is sticky, so it stays with the reader while they scroll a
/// long section. It drives **one** filter state; every view consults it,
/// so the operator never has to reconcile two different filters.
pub fn filter_bar_html(payload: &DashboardPayload) -> String {
    let mut sev_counts: Vec<(String, usize)> = Vec::new();
    for sev in ["critical", "high", "medium", "low", "info"] {
        let n = payload
            .findings
            .iter()
            .filter(|f| f.severity == sev)
            .count();
        sev_counts.push((sev.to_string(), n));
    }
    let kind_counts: Vec<(String, usize)> = payload
        .kinds
        .iter()
        .map(|k| {
            (
                k.clone(),
                payload.findings.iter().filter(|f| &f.kind == k).count(),
            )
        })
        .collect();

    let mut h = String::new();
    h.push_str(
        r###"<div class="nc-filterbar" id="nc-filterbar">
  <div class="nc-filter-row">
    <span class="nc-filter-label">Severity</span>"###,
    );
    for (sev, n) in &sev_counts {
        h.push_str(&format!(
            "<button type=\"button\" class=\"nc-sev-chip nc-sev-{sev}\" data-sev=\"{sev}\" onclick=\"ncToggleSev('{sev}')\" title=\"Filter to {sev}\"><span class=\"nc-dot\"></span>{label} <b data-count=\"{sev}\">{n}</b></button>",
            sev = sev,
            label = title_case(sev),
            n = n,
        ));
    }
    h.push_str(
        r###"</div>
  <div class="nc-filter-row">
    <span class="nc-filter-label">Weakness family</span>
    <select id="nc-filter-kind" class="nc-select" onchange="ncSetKind(this.value)">
      <option value="">All families</option>"###,
    );
    for (kind, n) in &kind_counts {
        h.push_str(&format!(
            "<option value=\"{kind}\">{label} ({n})</option>",
            kind = kind,
            label = title_case(kind),
            n = n,
        ));
    }
    h.push_str(
        r###"</select>
    <span class="nc-filter-label">Asset</span>
    <select id="nc-filter-asset" class="nc-select" onchange="ncSetAsset(this.value)">
      <option value="">All assets</option>"###,
    );
    for asset in &payload.assets {
        h.push_str(&format!(
            "<option value=\"{asset}\">{asset}</option>",
            asset = crate::report_html::html_escape(asset)
        ));
    }
    h.push_str(r###"</select>
    <input type="text" id="nc-filter-q" class="nc-input" placeholder="Filter by text (title, CVE, evidence)…" oninput="ncSetQuery(this.value)">
    <button type="button" class="viz-btn" onclick="ncClearFilters()">Clear filters</button>
  </div>
  <div class="nc-filter-status" id="nc-filter-status"><b>0</b> of <b>0</b> findings match — no filter applied</div>
</div>"###);
    h
}

/// Capitalise the first letter of a lower-case key.
fn title_case(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Per-section "what this means"
// ---------------------------------------------------------------------------

/// The one-line reading of a section.
///
/// Every section carries a sentence that says what the section's contents
/// mean for the operator, computed from the engagement's own evidence.
/// The point is that a reader who lands on a section — from the sidebar,
/// from a jump link, or from a shared URL fragment — knows what to take
/// from it without reading the whole table underneath.
pub fn section_summary(results: &ReconResults, key: &str) -> String {
    let findings = crate::report_view::defensible_findings(results);
    let total = findings.len();
    let crit = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Critical))
        .count();
    let high = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::High))
        .count();

    match key {
        "exec-summary" => {
            let score = crate::report_html::compute_risk_score(results);
            let driver = results.agent_provenance().summary();
            if total == 0 {
                format!(
                    "No vulnerability met the reporting bar (risk score {score}/100). {driver} \
                     drove the engagement; the honest result of an assessment can be a clean one."
                )
            } else {
                format!(
                    "{total} finding(s) survived adjudication — {crit} critical, {high} high — \
                     for a risk score of {score}/100. {driver} drove the engagement."
                )
            }
        }
        "scope" => {
            let denials = results.scope_denials.len();
            let host = &results.target.input;
            if denials > 0 {
                format!(
                    "The engagement stayed inside {host}; {denials} request(s) were refused by \
                     the scope gate and are listed as evidence rather than silently dropped."
                )
            } else {
                format!(
                    "The engagement stayed inside {host} and no request was refused — the \
                     perimeter was never tested against an out-of-scope host."
                )
            }
        }
        "stats" => {
            let open = results.ports.iter().filter(|p| p.open).count();
            let subs = results.subdomains.len();
            format!(
                "{open} open port(s), {subs} subdomain(s) and {total} finding(s) across the \
                 engagement. These are the headline counts; every one is traceable to a section \
                 below."
            )
        }
        "charts" => format!(
            "The distribution of {total} finding(s) by severity and by service. Read a slice as \
             concentration — where the weaknesses cluster — not as a severity ranking."
        ),
        "host" => {
            let ip = results
                .target
                .ip
                .as_ref()
                .map(|i| i.to_string())
                .unwrap_or_else(|| "not resolved".to_string());
            format!(
                "The assessed host resolved to {ip}. Everything below was observed against this \
                 address, not against a name."
            )
        }
        "methodology" => "Every number in this report came from a live probe or a decoded \
             artefact. Nothing here is inferred from a version string alone, and the proof basis \
             on each finding says which it was."
            .to_string(),
        "attack-surface" => {
            let assets = results.subdomains.len() + results.ports.iter().filter(|p| p.open).count();
            format!(
                "{assets} asset(s) and their relationships, drawn the way an attacker would \
                 traverse them. A cluster of edges is a concentration of routes worth testing."
            )
        }
        "dns" => {
            let axfr = findings
                .iter()
                .any(|v| v.title.to_lowercase().contains("zone transfer"));
            if axfr {
                "A zone transfer succeeded: the whole zone was disclosed. This is the single \
                 highest-yield DNS result, because every name in it is a target the owner \
                 never meant to publish."
                    .to_string()
            } else {
                "The DNS surface was enumerated and no zone transfer succeeded. The names, \
                 records and resolver configuration below are the reconnaissance the rest of \
                 the engagement built on."
                    .to_string()
            }
        }
        "ad" => match &results.ad {
            Some(ad) if !ad.escalation_paths.is_empty() => format!(
                "{} principal(s) were read from the directory and {} least-privilege escalation \
                 path(s) were established from the directory's own ACLs. Each path names the \
                 right, the object and the principal that holds it.",
                ad.users.len() + ad.groups.len() + ad.computers.len(),
                ad.escalation_paths.len()
            ),
            Some(ad) => format!(
                "{} principal(s) were read from the directory. No dangerous grant was found — \
                 that is a clean result for this module, not an absence of testing.",
                ad.users.len() + ad.groups.len() + ad.computers.len()
            ),
            None => "No directory was reached in this engagement, so Active Directory was not \
                     examined. An unexamined surface is not a clean one."
                .to_string(),
        },
        "privesc" => match &results.privesc {
            Some(p) if !p.findings.is_empty() => format!(
                "{} local check(s) ran against the host and {} escalation opportunity(s) were \
                 established from the configuration that was actually read.",
                p.checks_run.len(),
                p.findings.len()
            ),
            Some(p) => format!(
                "{} local check(s) ran against the host and none of them found an escalation \
                 opportunity.",
                p.checks_run.len()
            ),
            None => "The local host was not examined for privilege escalation in this \
                     engagement. The checks listed below did not run."
                .to_string(),
        },
        "cdn-origin" => {
            let Some(c) = results.cdn.as_ref() else {
                return "This target did not answer through a CDN / WAF edge, so no origin hunt \
                        was run — it is assessed directly rather than through an edge."
                    .to_string();
            };
            let unfiltered = c.unfiltered_hosts.len();
            let candidates = c.candidates.len();
            let out_of_scope = c.out_of_scope_addresses.len();
            if unfiltered > 0 {
                format!(
                    "The target answered through {}. The hunt established a route to the \
                     application that does not go through the edge: {unfiltered} host(s) answered \
                     without the edge's headers. That is the edge's protection not covering them. \
                     {candidates} candidate host(s) were considered and {out_of_scope} \
                     address(es) outside the authorised perimeter were deliberately not contacted.",
                    if c.edge.is_empty() {
                        "a CDN / WAF edge"
                    } else {
                        &c.edge
                    }
                )
            } else {
                format!(
                    "The target answered through {}. The hunt considered {candidates} candidate \
                     host(s) and established **no** unfiltered route to the origin. That is an \
                     unresolved question, not a clean result: the names this engagement could \
                     resolve all point at the edge. {out_of_scope} address(es) outside the \
                     authorised perimeter were deliberately not contacted.",
                    if c.edge.is_empty() {
                        "a CDN / WAF edge"
                    } else {
                        &c.edge
                    }
                )
            }
        }
        "surface-probes" => {
            let probes = results
                .service_probes
                .as_ref()
                .map(|p| p.probes.len())
                .unwrap_or(0);
            let families = results.nse.as_ref().map(|n| n.runs.len()).unwrap_or(0);
            let scripts = results
                .nse
                .as_ref()
                .map(|n| {
                    n.runs
                        .iter()
                        .map(|r| r.scripts_selected.len())
                        .sum::<usize>()
                })
                .unwrap_or(0);
            if probes == 0 && families == 0 {
                "No service was interrogated below the application layer in this engagement. The \
                 services the target is running are listed in the **Attack Surface** section; what \
                 was *asked* of them is recorded here — and here it is empty, which is a coverage \
                 gap rather than a clean result."
                    .to_string()
            } else {
                format!(
                    "{probes} native service probe(s) and {families} NSE script family/families \
                     ({scripts} script(s) selected) were run against the target. Every probe was \
                     read-only, and a script that ran and found nothing is recorded as an \
                     observation — not as a clean surface."
                )
            }
        }
        "kill-chain" => {
            let reached = results.attack_paths.len();
            format!(
                "The adversary simulation's progress through the kill chain, stage by stage. A \
                 stage marked *not reached* was never entered — it is not a pending task, and it \
                 is not a clean result. {reached} existence-proof chain(s) were produced."
            )
        }
        "attack-path-graphs" => format!(
            "{} chain(s), each a sequence of proven conditions rather than a payload recipe. \
             Read a chain as the route an attacker would have to walk to turn the finding into \
             impact.",
            results.attack_paths.len()
        ),
        "vuln-heatmap" => {
            let assets: Vec<&str> = findings
                .iter()
                .map(|v| v.affected.as_str())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            format!(
                "Severity by asset and weakness family across {} asset(s). The densest column is \
                 where remediation effort pays back fastest; click a cell to narrow every other \
                 view to it.",
                assets.len()
            )
        }
        "credential-map" => "Credential reuse was **not exercised** in this build — no \
             credential-discovery module ran. Treat this as a coverage gap, not as evidence that \
             no credentials are reused."
            .to_string(),
        "network-topology" => {
            let hosts = results.subdomains.len();
            format!(
                "The reachable estate: {hosts} discovered host(s) and their links to the target. \
                 The shape of this graph is the shape of the lateral-movement surface."
            )
        }
        "credential-heatmap" => "Credential reuse was **not exercised** in this build. The \
             matrix is empty because the question was never asked, not because the answer was \
             no."
        .to_string(),
        "attack-paths-interactive" => format!(
            "The same {} chain(s) in a readable form, with the command for each step. These \
             commands were **not** run against the target — they are the operator's sequence, \
             under the operator's own authorisation.",
            results.attack_paths.len()
        ),
        "vuln-timeline" => format!(
            "When each weakness was established, and the order the engagement found them in. A \
             gap in the timeline is a gap in coverage, not a quiet period."
        ),
        "findings" => {
            if total == 0 {
                "The register is empty: nothing met the reporting bar. The hardening notes below \
                 record what was measured but did not qualify."
                    .to_string()
            } else {
                format!(
                    "The complete register: {total} finding(s). Each row states its proof basis \
                     and opens a drill-down with the evidence, the reproduction, the operator's \
                     exploitation guidance and the adjudication that ruled on it."
                )
            }
        }
        "hardening" => {
            let notes = crate::report_view::hardening_notes(results).len();
            format!(
                "{notes} observation(s) that are real but do not qualify as standalone \
                 findings. They are excluded from the risk score, the findings table and the \
                 remediation tracker — and they are still shown, because the operator deserves \
                 to know what was measured."
            )
        }
        "attack-paths" => format!(
            "{} existence-proof chain(s). Every step states what it *proves*, so the chain can \
             be audited against the evidence rather than taken on trust.",
            results.attack_paths.len()
        ),
        "redteam" => {
            let ops = results.redteam.count();
            format!(
                "{ops} offensive probe(s) were executed against the target, each compared \
                 against a baseline. The baseline comparison is why the module reports no \
                 false positives."
            )
        }
        "red-team-assessment" => "The §27.16 assessment: initial access, hypotheses, validated \
             paths, identity, privilege, lateral movement and defensive visibility. Each \
             sub-section states what was established and what was not."
            .to_string(),
        "exploitation" => {
            let n = results.exploitation_recommendations.len();
            format!(
                "{n} exploitation recommendation(s) — ordered steps and commands for the \
                 operator. **None of them were executed against the target**; the engagement \
                 proved the weaknesses exist and left the delivery to the operator."
            )
        }
        "api" => {
            let n = results.api_endpoints.len();
            format!(
                "{n} API endpoint(s) were discovered. The route table is collapsed on \
                 (method, path, type) so one endpoint cannot be counted twice under two \
                 spellings."
            )
        }
        "cves" => {
            let verified = results
                .cves
                .iter()
                .filter(|c| c.is_version_verified())
                .count();
            let candidates = results.cves.len() - verified;
            format!(
                "{verified} version-verified advisory match(es) and {candidates} unverified \
                 candidate(s). The split is deliberate: only a match against the version the \
                 target actually advertised may be promoted to a finding."
            )
        }
        "mitre" => format!(
            "The ATT&CK techniques this engagement's {total} finding(s) map to. A gap in the map \
             is a gap in detection coverage, not just in the report."
        ),
        "remediation-priority" => format!(
            "The {total} actionable finding(s) ordered by remediation priority, so the operator \
             works the cheapest-to-fix, highest-impact items first."
        ),
        "remediation-tracker" => "The working checklist. It de-duplicates on (title, affected \
             asset), so a root cause reached by two probes appears once — with one fix."
            .to_string(),
        "evidence" => "Every raw observation the engagement recorded, searchable and \
             copy-pastable. This is the layer the findings are argued from."
            .to_string(),
        "plan" => "The plan the agent wrote and the rounds it took. The plan is the agent's own \
             record of what it intended; the rounds are what it actually did."
            .to_string(),
        "subagents" => {
            let n = results.subagents.len();
            format!(
                "{n} specialist worker(s) were delegated to. Each carried its own objective, \
                 its own granted vocabulary and its own step budget — and its findings are \
                 attributed to it."
            )
        }
        "adjudication" => {
            let n = results
                .adjudication
                .as_ref()
                .map(|a| a.upheld.len() + a.rejected.len())
                .unwrap_or(0);
            format!(
                "{n} candidate(s) were argued down by a prosecutor, a defender and a judge. A \
                 rejection is not a deletion: the candidate, both arguments and the reason are \
                 all kept below."
            )
        }
        "ai-decisions" => {
            let n = results.ai_decisions.len();
            format!(
                "{n} decision(s) were recorded, each with the rationale the model gave. The \
                 rationale is quoted verbatim — an engine-authored rationale dressed up as a \
                 model's would misrepresent the engagement."
            )
        }
        "pivot-log" => "Every pivot the engagement considered and whether it was authorised. \
             The refusals are kept, because a pivot that was *not* taken is part of the scope \
             record."
            .to_string(),
        "limitations" => "What this engagement did **not** establish, and the environmental \
             blocks that stopped it. A limitation stated here is a fact about the assessment; \
             the same gap hidden in a clean-looking section would be a lie."
            .to_string(),
        "conclusion" => {
            let score = crate::report_html::compute_risk_score(results);
            format!(
                "The operator's decision point. {total} finding(s), risk score {score}/100, and \
                 a remediation order that starts with the {crit} critical and {high} high \
                 item(s)."
            )
        }
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// The summary injection
// ---------------------------------------------------------------------------

/// Replace every section's summary placeholder with the section's reading.
///
/// The renderer writes a `<!--NC_SUMMARY:key-->` marker where the summary
/// belongs, because the renderer does not have the engagement's results at
/// the moment it opens a section. Filling the markers afterwards keeps the
/// two facts apart — the *structure* of a section is the renderer's, the
/// *reading* of a section is the engagement's — while guaranteeing that
/// every section gets exactly one summary.
pub fn inject_summaries(body: &str, results: &ReconResults) -> String {
    let mut out = String::with_capacity(body.len() + 16 * 1024);
    let mut rest = body;
    while let Some(idx) = rest.find("<!--NC_SUMMARY:") {
        let (head, tail) = rest.split_at(idx);
        out.push_str(head);
        let Some(end) = tail.find("-->") else {
            out.push_str(tail);
            return out;
        };
        let marker = &tail[..end];
        let key = marker.trim_start_matches("<!--NC_SUMMARY:");
        let summary = section_summary(results, key);
        if summary.is_empty() {
            // A section with no reading yet renders as nothing rather than
            // as an empty badge.
            out.push_str("");
        } else {
            out.push_str(&format!(
                "<div class=\"nc-sec-summary\"><span class=\"nc-what\">What this means</span><span>{}</span></div>",
                render_inline(&summary)
            ));
        }
        rest = &tail[end + 3..];
    }
    out.push_str(rest);
    out
}

/// Render the small amount of inline markup the summaries use.
///
/// The summaries are written in plain prose with `**bold**` for emphasis.
/// Rendering them through a tiny, explicit converter — rather than a
/// general markdown pass — keeps the output predictable and keeps any
/// angle bracket in the prose inert.
pub fn render_inline(text: &str) -> String {
    let escaped = crate::report_html::html_escape(text);
    let mut out = String::with_capacity(escaped.len());
    let mut rest = escaped.as_str();
    while let Some(idx) = rest.find("**") {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 2..];
        match after.find("**") {
            Some(end) => {
                out.push_str("<b>");
                out.push_str(&after[..end]);
                out.push_str("</b>");
                rest = &after[end + 2..];
            }
            None => {
                // An unbalanced marker is literal text, not markup.
                out.push_str("**");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// The dashboard's CSS
// ---------------------------------------------------------------------------

/// The dashboard's styles.
///
/// The report's existing stylesheet stays as it is; this adds the sidebar,
/// the sticky filter bar, the collapsible sections and the dimming that
/// the cross-filter uses.
pub const DASHBOARD_CSS: &str = r###"
/* ---- dashboard shell ---------------------------------------------------- */
.nc-layout { display: grid; grid-template-columns: 268px minmax(0, 1fr); gap: 18px; align-items: start; }
.nc-main { min-width: 0; }
.nc-sidebar { position: sticky; top: 12px; max-height: calc(100vh - 24px); overflow-y: auto; background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px 12px; }
.nc-sidebar-head { display: flex; flex-direction: column; gap: 8px; padding-bottom: 10px; border-bottom: 1px solid var(--border); margin-bottom: 8px; }
.nc-sidebar-title { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 1px; color: var(--muted); }
.nc-sidebar-actions { display: flex; gap: 6px; }
.nc-mini-btn { flex: 1; background: var(--panel2); border: 1px solid var(--border); color: var(--muted); border-radius: 6px; cursor: pointer; font-size: 0.7rem; padding: 3px 6px; }
.nc-mini-btn:hover { color: var(--text); border-color: var(--accent2); }
.nc-nav-list { list-style: none; margin: 0; padding: 0; }
.nc-nav-list li { margin: 1px 0; }
.nc-nav-link { display: block; padding: 5px 8px; border-radius: 6px; color: var(--muted); font-size: 0.78rem; text-decoration: none; border-left: 2px solid transparent; }
.nc-nav-link:hover { background: var(--panel2); color: var(--text); text-decoration: none; }
.nc-nav-link.active { background: rgba(34, 211, 238, 0.08); color: var(--accent2); border-left-color: var(--accent2); }
.nc-nav-link.collapsed { opacity: 0.55; }

/* ---- the linked filter bar ------------------------------------------------ */
.nc-filterbar { position: sticky; top: 0; z-index: 900; background: rgba(10, 14, 20, 0.94); backdrop-filter: blur(6px); border: 1px solid var(--border); border-radius: 12px; padding: 10px 12px; margin-bottom: 16px; }
.nc-filter-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px; }
.nc-filter-label { font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); margin-right: 2px; }
.nc-sev-chip { display: inline-flex; align-items: center; gap: 6px; background: var(--panel2); border: 1px solid var(--border); color: var(--muted); border-radius: 20px; cursor: pointer; font-size: 0.74rem; padding: 4px 11px; transition: all 0.15s; }
.nc-sev-chip:hover { color: var(--text); border-color: var(--accent2); }
.nc-sev-chip.active { color: #0a0e14; font-weight: 700; }
.nc-sev-chip .nc-dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; opacity: 0.85; }
.nc-sev-chip[data-sev="critical"] .nc-dot { background: #ef4444; }
.nc-sev-chip[data-sev="high"] .nc-dot { background: #f97316; }
.nc-sev-chip[data-sev="medium"] .nc-dot { background: #fbbf24; }
.nc-sev-chip[data-sev="low"] .nc-dot { background: #22d3ee; }
.nc-sev-chip[data-sev="info"] .nc-dot { background: #64748b; }
.nc-sev-chip.active[data-sev="critical"] { background: #ef4444; border-color: #ef4444; }
.nc-sev-chip.active[data-sev="high"] { background: #f97316; border-color: #f97316; }
.nc-sev-chip.active[data-sev="medium"] { background: #fbbf24; border-color: #fbbf24; }
.nc-sev-chip.active[data-sev="low"] { background: #22d3ee; border-color: #22d3ee; }
.nc-sev-chip.active[data-sev="info"] { background: #64748b; border-color: #64748b; }
.nc-select, .nc-input { background: var(--panel2); border: 1px solid var(--border); color: var(--text); padding: 5px 9px; border-radius: 6px; font-size: 0.78rem; }
.nc-select:focus, .nc-input:focus { outline: none; border-color: var(--accent2); }
.nc-input { min-width: 240px; flex: 1 1 240px; }
.nc-filter-status { font-size: 0.76rem; color: var(--muted); border-top: 1px solid var(--border); padding-top: 7px; }
.nc-filter-status b { color: var(--text); }
.nc-filter-status .nc-filter-detail { color: var(--accent2); }

/* ---- collapsible sections -------------------------------------------------- */
.nc-section { scroll-margin-top: 92px; }
.nc-section-head { display: flex; align-items: center; gap: 10px; margin-bottom: 14px; }
.nc-section-head h2 { flex: 1; margin: 0; }
.nc-collapse { background: var(--panel2); border: 1px solid var(--border); color: var(--muted); border-radius: 6px; cursor: pointer; font-size: 0.8rem; padding: 2px 9px; transition: transform 0.18s; flex: 0 0 auto; }
.nc-collapse:hover { color: var(--text); border-color: var(--accent2); }
.nc-section.collapsed .nc-collapse { transform: rotate(-90deg); }
.nc-section.collapsed > *:not(.nc-section-head):not(.nc-sec-summary) { display: none; }
.nc-sec-summary { display: flex; gap: 10px; align-items: baseline; background: rgba(34, 211, 238, 0.05); border-left: 3px solid var(--accent2); border-radius: 0 8px 8px 0; padding: 8px 12px; margin-top: -4px; margin-bottom: 14px; font-size: 0.83rem; color: var(--text); }
.nc-sec-summary b { color: var(--text); }
.nc-what { flex: 0 0 auto; font-size: 0.62rem; text-transform: uppercase; letter-spacing: 1px; color: var(--accent2); font-weight: 700; }

/* ---- cross-filter dimming --------------------------------------------------- */
/* `!important` so the linked filter wins over the inline opacity the older
   per-view filters (heatmap severity, timeline phase) set. Those filters
   narrow *within* a view; the linked filter narrows the whole document. */
.nc-dim { opacity: 0.10 !important; }
.nc-off { display: none !important; }
.nc-hm-off { display: none; }
.nc-tl-off { display: none; }
.nc-path-card { cursor: pointer; }
.nc-path-card.nc-selected { outline: 1px solid var(--accent2); }
.net-node.nc-dim { opacity: 0.12 !important; }
.timeline-event.nc-dim { opacity: 0.12 !important; }
.heatmap-cell.nc-dim { opacity: 0.08 !important; }

@media (max-width: 1100px) {
  .nc-layout { grid-template-columns: 1fr; }
  .nc-sidebar { position: relative; top: 0; max-height: none; }
  .nc-nav-list { max-height: 220px; overflow-y: auto; }
}
@media print {
  .nc-sidebar, .nc-filterbar, .nc-collapse { display: none !important; }
  .nc-section.collapsed > *:not(.nc-section-head) { display: block !important; }
}
"###;

// ---------------------------------------------------------------------------
// The dashboard's JavaScript
// ---------------------------------------------------------------------------

/// The dashboard's behaviour.
///
/// The script owns one filter state and one apply function. Every view
/// subscribes to it by carrying `data-fid` (a single finding) or
/// `data-fids` (a comma-separated list), and the apply function shows,
/// hides or dims the element accordingly.
pub const DASHBOARD_JS: &str = r###"
(function(){
  const PAYLOAD = window.NC_DASHBOARD || {findings:[],paths:[],nodes:[],assets:[],kinds:[]};
  const FINDINGS = PAYLOAD.findings || [];
  const NC_FILTER = {sev:new Set(), tableSev:'', kind:'', asset:'', q:'', fids:null};

  function ncEsc(s){
    return String(s===null||s===undefined?'':s)
      .replace(/&/g,'\u0026').replace(/</g,'\u003c').replace(/>/g,'\u003e')
      .replace(/"/g,'\u0022').replace(/'/g,'\u0027');
  }

  function ncAssetMatch(f, asset){
    if(!asset) return true;
    const a = String(f.asset||'').toLowerCase();
    const b = String(asset).toLowerCase();
    if(a === b) return true;
    return a.indexOf(b) !== -1 || b.indexOf(a) !== -1;
  }

  // The predicate every view consults. `skip` names a dimension to leave
  // out, which is how the chips show "how many would remain if I also
  // clicked this one".
  //
  // The findings table's own toolbar is folded into the same predicate
  // rather than applied independently. Two filters over one table is the
  // defect this dashboard exists to remove: the reader would have to
  // reconcile them, and they would eventually disagree.
  function ncMatches(f, skip){
    skip = skip || {};
    if(NC_FILTER.fids && NC_FILTER.fids.length && NC_FILTER.fids.indexOf(f.id) === -1) return false;
    if(!skip.sev && NC_FILTER.sev.size && !NC_FILTER.sev.has(f.severity)) return false;
    if(!skip.tableSev && NC_FILTER.tableSev && NC_FILTER.tableSev !== 'all' && f.severity !== NC_FILTER.tableSev) return false;
    if(!skip.kind && NC_FILTER.kind && f.kind !== NC_FILTER.kind) return false;
    if(!skip.asset && NC_FILTER.asset && !ncAssetMatch(f, NC_FILTER.asset)) return false;
    if(!skip.q && NC_FILTER.q && String(f.text||'').indexOf(NC_FILTER.q) === -1) return false;
    return true;
  }

  function ncMatched(){
    return FINDINGS.filter(f => ncMatches(f));
  }

  function ncFidList(el){
    const raw = el.getAttribute('data-fids');
    if(raw === null) return null;
    return raw.split(',').map(s=>s.trim()).filter(s=>s.length>0);
  }

  function ncApply(){
    const matched = ncMatched();
    const ids = {};
    matched.forEach(f => { ids[f.id] = true; });

    // ---- findings table ------------------------------------------------
    // The table is the one view where a filtered-out finding is *removed*
    // rather than dimmed: the row carries the finding's whole text, and a
    // dimmed row is still a row the operator has to read past.
    const rows = document.querySelectorAll('#findings-table tbody tr');
    let shownRows = 0;
    rows.forEach(r => {
      const fid = r.getAttribute('data-fid');
      const vis = !fid || !!ids[fid];
      r.style.display = vis ? '' : 'none';
      if(vis) shownRows++;
    });

    // ---- vulnerability heatmap -----------------------------------------
    document.querySelectorAll('#vuln-heatmap .heatmap-cell').forEach(c => {
      const fid = c.getAttribute('data-fid');
      const vis = !fid || !!ids[fid];
      c.classList.toggle('nc-dim', !vis);
    });

    // ---- vulnerability timeline ----------------------------------------
    document.querySelectorAll('#vuln-timeline .timeline-event').forEach(e => {
      const single = e.getAttribute('data-fid');
      const list = ncFidList(e);
      let vis = true;
      if(single) vis = !!ids[single];
      else if(list && list.length) vis = list.some(id => !!ids[id]);
      e.classList.toggle('nc-dim', !vis);
    });

    // ---- network topology ------------------------------------------------
    document.querySelectorAll('#network-topology .net-node').forEach(n => {
      const list = ncFidList(n);
      let vis = true;
      if(list && list.length) vis = list.some(id => !!ids[id]);
      n.classList.toggle('nc-dim', !vis);
    });

    // ---- attack path cards -------------------------------------------------
    document.querySelectorAll('#attack-paths-interactive .nc-path-card').forEach(c => {
      const list = ncFidList(c);
      let vis = true;
      if(list && list.length) vis = list.some(id => !!ids[id]);
      c.classList.toggle('nc-off', !vis);
    });

    // ---- the findings count and the chip counts ------------------------------
    const total = FINDINGS.length;
    const status = document.getElementById('nc-filter-status');
    if(status){
      const detail = ncFilterDescription();
      status.innerHTML = '<b>' + matched.length + '</b> of <b>' + total + '</b> findings match' +
        (detail ? ' &middot; <span class="nc-filter-detail">' + ncEsc(detail) + '</span>' : ' — no filter applied');
    }
    document.querySelectorAll('.nc-sev-chip').forEach(chip => {
      const sev = chip.getAttribute('data-sev');
      const n = FINDINGS.filter(f => ncMatches(f, {sev:true}) && f.severity === sev).length;
      const b = chip.querySelector('b[data-count]');
      if(b) b.textContent = n;
      chip.classList.toggle('active', NC_FILTER.sev.has(sev));
    });

    const count = document.getElementById('findings-count');
    if(count) count.textContent = shownRows + ' of ' + total + ' findings shown';
    const fs = document.getElementById('findings-search');
    if(fs && fs.value.trim().toLowerCase() !== NC_FILTER.q){
      fs.value = NC_FILTER.q;
    }
  }

  function ncFilterDescription(){
    const parts = [];
    if(NC_FILTER.sev.size) parts.push('severity ' + Array.from(NC_FILTER.sev).join('/'));
    if(NC_FILTER.tableSev && NC_FILTER.tableSev !== 'all') parts.push('table severity ' + NC_FILTER.tableSev);
    if(NC_FILTER.kind) parts.push('family ' + NC_FILTER.kind);
    if(NC_FILTER.asset) parts.push('asset ' + NC_FILTER.asset);
    if(NC_FILTER.q) parts.push('text "' + NC_FILTER.q + '"');
    if(NC_FILTER.fids && NC_FILTER.fids.length){
      parts.push(NC_FILTER.fids.length === 1 ? 'one selected finding' : (NC_FILTER.fids.length + ' selected findings'));
    }
    return parts.join(' · ');
  }

  // ---- the filter controls --------------------------------------------------
  window.ncToggleSev = function(sev){
    if(NC_FILTER.sev.has(sev)) NC_FILTER.sev.delete(sev); else NC_FILTER.sev.add(sev);
    NC_FILTER.fids = null;
    ncApply();
  };
  window.ncSetKind = function(v){ NC_FILTER.kind = v || ''; NC_FILTER.fids = null; ncApply(); };
  window.ncSetAsset = function(v){ NC_FILTER.asset = v || ''; NC_FILTER.fids = null; ncApply(); };
  window.ncSetQuery = function(v){
    NC_FILTER.q = String(v||'').trim().toLowerCase();
    NC_FILTER.fids = null;
    const fs = document.getElementById('findings-search');
    if(fs && fs.value !== NC_FILTER.q) fs.value = NC_FILTER.q;
    ncApply();
  };
  window.ncClearFilters = function(){
    NC_FILTER.sev.clear();
    NC_FILTER.tableSev = '';
    NC_FILTER.kind = '';
    NC_FILTER.asset = '';
    NC_FILTER.q = '';
    NC_FILTER.fids = null;
    const k = document.getElementById('nc-filter-kind'); if(k) k.value = '';
    const a = document.getElementById('nc-filter-asset'); if(a) a.value = '';
    const q = document.getElementById('nc-filter-q'); if(q) q.value = '';
    const fs = document.getElementById('findings-search'); if(fs) fs.value = '';
    const ts = document.getElementById('findings-sev'); if(ts) ts.value = 'all';
    document.querySelectorAll('.nc-path-card.nc-selected').forEach(c => c.classList.remove('nc-selected'));
    ncApply();
  };

  // The findings table's own toolbar writes into the shared state rather
  // than filtering the table on its own.
  window.filterFindings = function(){
    const q = (document.getElementById('findings-search')?.value || '').trim().toLowerCase();
    const sev = document.getElementById('findings-sev')?.value || 'all';
    NC_FILTER.q = q;
    NC_FILTER.tableSev = String(sev).toLowerCase();
    NC_FILTER.fids = null;
    const qBox = document.getElementById('nc-filter-q');
    if(qBox && qBox.value !== q) qBox.value = q;
    ncApply();
  };

  // Clicking a view element selects the findings it represents, and every
  // other view narrows to them. Clicking the same element again clears
  // the selection.
  window.ncSelectFindings = function(fids, sourceEl){
    const list = (fids || []).filter(s => s && s.length);
    if(!list.length) return;
    const same = NC_FILTER.fids && NC_FILTER.fids.length === list.length &&
      list.every(id => NC_FILTER.fids.indexOf(id) !== -1);
    NC_FILTER.fids = same ? null : list;
    document.querySelectorAll('.nc-path-card.nc-selected').forEach(c => c.classList.remove('nc-selected'));
    if(!same && sourceEl && sourceEl.classList) sourceEl.classList.add('nc-selected');
    ncApply();
  };

  // ---- collapsible sections ---------------------------------------------------
  window.ncToggleSection = function(id){
    const sec = document.getElementById(id);
    if(!sec) return;
    sec.classList.toggle('collapsed');
    const link = document.querySelector('.nc-nav-link[data-target="' + id + '"]');
    if(link) link.classList.toggle('collapsed', sec.classList.contains('collapsed'));
  };
  window.ncSetAllSections = function(open){
    document.querySelectorAll('.nc-section').forEach(sec => {
      sec.classList.toggle('collapsed', !open);
    });
    document.querySelectorAll('.nc-nav-link').forEach(l => l.classList.toggle('collapsed', !open));
  };

  // ---- the scroll spy ---------------------------------------------------------
  function ncInitScrollSpy(){
    const links = Array.from(document.querySelectorAll('.nc-nav-link'));
    if(!links.length) return;
    const sections = links.map(l => document.getElementById(l.getAttribute('data-target'))).filter(Boolean);
    if(!sections.length) return;
    function spy(){
      let best = null, bestTop = -Infinity;
      sections.forEach(s => {
        const top = s.getBoundingClientRect().top - 140;
        if(top <= 0 && top > bestTop){ bestTop = top; best = s; }
      });
      if(!best){
        // Nothing has scrolled past the header yet — use the first section.
        best = sections[0];
      }
      links.forEach(l => l.classList.toggle('active', best && l.getAttribute('data-target') === best.id));
    }
    window.addEventListener('scroll', spy, {passive:true});
    spy();
  }

  // ---- the cross-filter wiring -------------------------------------------------
  function ncBindCrossFilter(){
    document.querySelectorAll('#vuln-heatmap .heatmap-cell').forEach(c => {
      c.style.cursor = 'pointer';
      c.addEventListener('click', function(){
        const fid = c.getAttribute('data-fid');
        if(fid) window.ncSelectFindings([fid], c);
      });
    });
    document.querySelectorAll('#vuln-timeline .timeline-event').forEach(e => {
      e.style.cursor = 'pointer';
      e.addEventListener('click', function(){
        const single = e.getAttribute('data-fid');
        const list = ncFidList(e);
        if(single) window.ncSelectFindings([single], e);
        else if(list && list.length) window.ncSelectFindings(list, e);
      });
    });
    document.querySelectorAll('#network-topology .net-node').forEach(n => {
      n.style.cursor = 'pointer';
      n.addEventListener('click', function(){
        const list = ncFidList(n);
        if(list && list.length) window.ncSelectFindings(list, n);
      });
    });
    document.querySelectorAll('#attack-paths-interactive .nc-path-card').forEach(c => {
      c.addEventListener('click', function(ev){
        if(ev.target && ev.target.tagName === 'BUTTON') return;
        const list = ncFidList(c);
        if(list && list.length) window.ncSelectFindings(list, c);
      });
    });
  }

  // ---- init --------------------------------------------------------------------
  function ncInit(){
    ncInitScrollSpy();
    ncBindCrossFilter();
    ncApply();
  }

  if(document.readyState === 'loading'){
    document.addEventListener('DOMContentLoaded', ncInit);
  } else {
    ncInit();
  }
  window.ncDashboard = {apply:ncApply, state:NC_FILTER, matches:ncMatches};
})();
"###;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Meta, ReconResults, Severity, VulnFinding};

    fn results_with(findings: Vec<VulnFinding>) -> ReconResults {
        // `ReconResults` has no `Default` — every field is part of the
        // engagement's shape and an omitted one would be a silent gap.
        ReconResults {
            meta: Meta::default(),
            target: Default::default(),
            ports: Vec::new(),
            vulns: findings,
            dns: None,
            subdomains: Vec::new(),
            subdirs: Vec::new(),
            http: Vec::new(),
            webscan: Vec::new(),
            snmp: None,
            ldap: None,
            netbios: None,
            smb: None,
            whois: None,
            dorks: Vec::new(),
            graph: Default::default(),
            ai_plan: None,
            ai_report: None,
            ai_model: None,
            ai_decisions: Vec::new(),
            pivots: Vec::new(),
            cve_refs: Vec::new(),
            cves: Vec::new(),
            module_log: Vec::new(),
            phases: Vec::new(),
            api_endpoints: Vec::new(),
            attack_paths: Vec::new(),
            exploitation_recommendations: Vec::new(),
            redteam: Default::default(),
            hypotheses: Vec::new(),
            ad: None,
            privesc: None,
            service_probes: None,
            nse: None,
            cdn: None,
            coverage: Vec::new(),
            scope_denials: Vec::new(),
            egress_profile: "balanced".into(),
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

    fn finding(title: &str, affected: &str, severity: Severity) -> VulnFinding {
        VulnFinding {
            title: title.into(),
            severity,
            confidence: "CONFIRMED".into(),
            cve: None,
            affected: affected.into(),
            description: "test".into(),
            evidence: "evidence".into(),
            reference: None,
            exploit_available: None,
            exploit_sources: Vec::new(),
            remediation_priority: Some(3),
            next_steps: vec!["fix it".into()],
        }
    }

    #[test]
    fn the_canonical_list_carries_the_register_order() {
        let r = results_with(vec![
            finding("First issue", "a.example", Severity::Critical),
            finding("Second issue", "b.example", Severity::High),
        ]);
        let list = dashboard_findings(&r);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, "f0");
        assert_eq!(list[1].id, "f1");
        assert_eq!(list[0].severity, "critical");
        assert_eq!(list[0].asset, "a.example");
    }

    #[test]
    fn the_search_blob_is_lower_cased_and_covers_the_cve() {
        let mut f = finding("SQL Injection", "https://x.test/s", Severity::Critical);
        f.cve = Some("CVE-2024-0001".into());
        let r = results_with(vec![f]);
        let list = dashboard_findings(&r);
        assert!(list[0].text.contains("cve-2024-0001"));
        assert!(list[0].text.contains("sql injection"));
        assert_eq!(list[0].text, list[0].text.to_lowercase());
    }

    #[test]
    fn the_topology_link_finds_the_findings_that_touch_a_host() {
        let r = results_with(vec![
            finding("Web issue", "https://shop.example/login", Severity::High),
            finding("Other issue", "other.example", Severity::Low),
        ]);
        let list = dashboard_findings(&r);
        let ids = findings_for_label(&list, "shop.example");
        assert_eq!(ids, vec!["f0".to_string()]);
        let ids = findings_for_label(&list, "other.example");
        assert_eq!(ids, vec!["f1".to_string()]);
    }

    #[test]
    fn the_topology_link_matches_a_service_node_on_product_and_port() {
        let r = results_with(vec![
            finding("SMB issue", "smb.example:445", Severity::Critical),
            finding("Web issue", "https://shop.example:445/x", Severity::Low),
        ]);
        let list = dashboard_findings(&r);
        let ids = findings_for_label(&list, "smb:445");
        assert_eq!(ids, vec!["f0".to_string()]);
    }

    #[test]
    fn sections_are_extracted_from_the_document() {
        let body = concat!(
            "<div class=\"section nc-section\" id=\"sec-a\" data-sec-key=\"a\" data-sec-title=\"Alpha\">",
            "<div class=\"section nc-section\" id=\"sec-b\" data-sec-key=\"b\" data-sec-title=\"Beta & Co\">",
        );
        let sections = extract_sections(body);
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].id, "sec-a");
        assert_eq!(sections[0].key, "a");
        assert_eq!(sections[1].title, "Beta & Co");
    }

    #[test]
    fn a_missing_attribute_yields_an_empty_value() {
        let body = "<div class=\"section nc-section\" id=\"sec-a\">";
        let sections = extract_sections(body);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].key, "");
        assert_eq!(sections[0].title, "");
    }

    #[test]
    fn the_summary_never_claims_a_clean_surface_it_did_not_examine() {
        let r = results_with(vec![]);
        let ad = section_summary(&r, "ad");
        assert!(ad.contains("not examined"));
        let creds = section_summary(&r, "credential-map");
        assert!(creds.contains("not exercised"));
    }

    #[test]
    fn the_summary_reports_the_register_counts() {
        let r = results_with(vec![
            finding("A", "x", Severity::Critical),
            finding("B", "y", Severity::High),
            finding("C", "z", Severity::Medium),
        ]);
        let s = section_summary(&r, "findings");
        assert!(s.contains("3 finding"), "{}", s);
    }

    /// Check that a JavaScript fragment is structurally balanced.
    ///
    /// The dashboard's behaviour is entirely in JavaScript, and the host
    /// this project builds on has no JavaScript engine — so a syntax error
    /// in `DASHBOARD_JS` would ship silently and the operator would open
    /// a report whose cross-filters do nothing, with no error to explain
    /// it. This is not a parser; it is a balance check that understands
    /// strings, template literals, regex literals and comments, which is
    /// enough to catch the failure mode that actually bites: an
    /// unbalanced brace from an edited template.
    ///
    /// Returns the offending position and what was expected.
    pub fn js_balance_error(src: &str) -> Option<(usize, String)> {
        let bytes: Vec<char> = src.chars().collect();
        let mut stack: Vec<(char, usize)> = Vec::new();
        let mut i = 0usize;
        let mut prev_significant: Option<char> = None;
        while i < bytes.len() {
            let c = bytes[i];
            // ---- comments ------------------------------------------------
            if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == '/' {
                while i < bytes.len() && bytes[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == '*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == '*' && bytes[i + 1] == '/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
            // ---- strings -------------------------------------------------
            if c == '"' || c == '\'' || c == '`' {
                let quote = c;
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == '\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        break;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Some((start, "unterminated string literal".to_string()));
                }
                i += 1;
                prev_significant = Some('x');
                continue;
            }
            // ---- regex literals -------------------------------------------
            // A `/` starts a regex only where a value is expected. The
            // dashboard's own source uses `/` for division and for regex
            // tests alike, so the preceding significant character decides.
            if c == '/'
                && matches!(
                    prev_significant,
                    None | Some('(')
                        | Some(',')
                        | Some('=')
                        | Some(':')
                        | Some('[')
                        | Some('!')
                        | Some('&')
                        | Some('|')
                        | Some('?')
                        | Some('{')
                        | Some(';')
                )
            {
                let start = i;
                i += 1;
                let mut in_class = false;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == '\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == '[' {
                        in_class = true;
                    } else if bytes[i] == ']' {
                        in_class = false;
                    } else if bytes[i] == '/' && !in_class {
                        closed = true;
                        break;
                    } else if bytes[i] == '\n' {
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Some((start, "unterminated regular expression".to_string()));
                }
                i += 1;
                prev_significant = Some('x');
                continue;
            }
            // ---- brackets ------------------------------------------------
            match c {
                '(' | '[' | '{' => stack.push((c, i)),
                ')' | ']' | '}' => {
                    let expected = match c {
                        ')' => '(',
                        ']' => '[',
                        _ => '{',
                    };
                    match stack.pop() {
                        Some((open, _)) if open == expected => {}
                        Some((open, at)) => {
                            return Some((at, format!("`{}` closed by `{}`", open, c)))
                        }
                        None => return Some((i, format!("`{}` with nothing open", c))),
                    }
                }
                _ => {}
            }
            if !c.is_whitespace() {
                prev_significant = Some(c);
            }
            i += 1;
        }
        if let Some((open, at)) = stack.pop() {
            return Some((at, format!("`{}` was never closed", open)));
        }
        None
    }

    #[test]
    fn the_dashboard_script_is_structurally_balanced() {
        if let Some((pos, what)) = js_balance_error(DASHBOARD_JS) {
            panic!(
                "the dashboard script is unbalanced at offset {}: {}",
                pos, what
            );
        }
    }

    #[test]
    fn the_balance_check_understands_strings_and_comments() {
        // Braces inside a string, a comment and a regex are not brackets.
        assert!(js_balance_error("const a = '{'; // } \n").is_none());
        assert!(js_balance_error("const a = \"}\"; /* { */").is_none());
        assert!(js_balance_error("const re = /[{}]/;").is_none());
        // A real imbalance is still caught.
        assert!(js_balance_error("function f() { return 1;").is_some());
        assert!(js_balance_error("const a = 'unterminated;").is_some());
    }

    /// Build an existence-proof chain that names one of the findings.
    ///
    /// The dashboard links a path card to the findings it proves, so the
    /// test needs a path that actually covers a finding — otherwise the
    /// link is empty and the assertion proves nothing.
    fn path_for(finding_title: &str) -> crate::types::AttackPath {
        crate::types::AttackPath {
            name: format!("Prove {}", finding_title),
            description: "existence proof".into(),
            steps: vec![crate::types::AttackStep {
                order: 1,
                title: "Establish the service is reachable".into(),
                description: "confirm".into(),
                tool: Some("nmap".into()),
                command: Some("nmap -Pn -p 443 target".into()),
                expected_result: "the service answers".into(),
                evidence: vec!["the service answered".into()],
                kind: "expose".into(),
                severity: crate::types::Severity::High,
            }],
            severity: crate::types::Severity::High,
            confidence: "CONFIRMED".into(),
            prerequisites: Vec::new(),
            impact: "impact".into(),
        }
    }

    #[test]
    fn every_link_in_the_payload_names_a_finding_that_exists() {
        // A cross-filter that points at a finding id the payload does not
        // contain selects nothing, and the operator sees a filter that
        // "does nothing" with no error. Every id in every link list must
        // resolve against the canonical finding list.
        let mut r = results_with(vec![
            finding(
                "SQL Injection",
                "https://x.test/search?q=1",
                Severity::Critical,
            ),
            finding(
                "Cross-Site Scripting",
                "https://x.test/search?q=1",
                Severity::High,
            ),
        ]);
        r.attack_paths = vec![path_for("SQL Injection")];

        let payload = dashboard_payload(&r);
        let known: Vec<&str> = payload.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(known, vec!["f0", "f1"]);

        for p in &payload.paths {
            for fid in &p.fids {
                assert!(
                    known.contains(&fid.as_str()),
                    "path {} links to unknown finding {}",
                    p.index,
                    fid
                );
            }
        }
        for n in &payload.nodes {
            for fid in &n.fids {
                assert!(
                    known.contains(&fid.as_str()),
                    "node {} links to unknown finding {}",
                    n.id,
                    fid
                );
            }
        }
    }

    #[test]
    fn the_chart_payloads_only_carry_known_finding_ids() {
        // The heatmap, the timeline and the interactive path cards are
        // rendered by D3 from JSON payloads embedded in the page. Their
        // `fid`/`fids` fields are the cross-filter keys, and they are
        // built in `report_html` — a *different* module from the one that
        // builds the dashboard payload. Two builders of the same id
        // scheme can drift, so the contract is asserted against the
        // rendered document rather than against either builder alone.
        let mut r = results_with(vec![
            finding(
                "SQL Injection",
                "https://x.test/search?q=1",
                Severity::Critical,
            ),
            finding(
                "Cross-Site Scripting",
                "https://x.test/search?q=1",
                Severity::High,
            ),
        ]);
        r.attack_paths = vec![path_for("SQL Injection")];
        let html = crate::report_html::build_html(&r);

        let known: Vec<String> = dashboard_findings(&r)
            .iter()
            .map(|f| f.id.clone())
            .collect();
        for marker in [
            "vulnHeatmapData = ",
            "vulnTimelineData = ",
            "interactiveAttackPaths = ",
        ] {
            let value = json_after(&html, marker)
                .unwrap_or_else(|| panic!("{} payload not found in the document", marker));
            let items = value.as_array().expect("the chart payload is an array");
            for item in items {
                if let Some(fid) = item.get("fid").and_then(|v| v.as_str()) {
                    if !fid.is_empty() {
                        assert!(
                            known.iter().any(|k| k == fid),
                            "{} carries unknown fid {}",
                            marker,
                            fid
                        );
                    }
                }
                if let Some(fids) = item.get("fids").and_then(|v| v.as_array()) {
                    for fid in fids.iter().filter_map(|v| v.as_str()) {
                        assert!(
                            known.iter().any(|k| k == fid),
                            "{} carries unknown fid {}",
                            marker,
                            fid
                        );
                    }
                }
            }
        }
    }

    /// Pull the JSON value that follows `marker` out of a document.
    ///
    /// The chart payloads are emitted as `const NAME = <json>;` inside a
    /// `<script>` block, and the dashboard's own state as
    /// `window.NC_DASHBOARD = <json>;`. A test needs the value itself,
    /// not a guess about where it ends — so this scans forward while
    /// tracking bracket depth and string state.
    fn json_after(html: &str, marker: &str) -> Option<serde_json::Value> {
        let start = html.find(marker)? + marker.len();
        let bytes = html.as_bytes();
        let mut i = start;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let open = *bytes.get(i)?;
        let close = match open {
            b'[' => b']',
            b'{' => b'}',
            _ => return None,
        };
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        while i < bytes.len() {
            let c = bytes[i];
            if in_string {
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == b'"' {
                    in_string = false;
                }
            } else {
                match c {
                    b'"' => in_string = true,
                    _ if c == open => depth += 1,
                    _ if c == close => {
                        depth -= 1;
                        if depth == 0 {
                            return serde_json::from_str(&html[start..=i]).ok();
                        }
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        None
    }
}
