//! Self-contained graphical HTML report generator.
//!
//! Produces `report.html`: dark-themed, zero external dependencies
//! (inline CSS + D3.js v7 + Leaflet.js + hand-rolled SVG charts), so the file
//! renders offline in any browser.

use crate::modules::api_discovery::ApiType;
use crate::types::{PortResult, ReconResults, Severity, VulnFinding};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

/// D3.js v7 — embedded verbatim so the report renders fully offline
/// (no CDN calls, no network dependency at view time).
const D3_JS: &str = include_str!("assets/d3.min.js");

/// Chart.js v4 — embedded verbatim so donut/pie/bar charts render offline.
const CHARTJS_JS: &str = include_str!("assets/chart.umd.min.js");

/// Truncate to at most `max` *characters* (not bytes) and append an ellipsis.
///
/// Byte slicing such as `&s[..22]` panics whenever the cut lands inside a
/// multi-byte UTF-8 sequence — and finding titles routinely contain em
/// dashes, arrows and other non-ASCII punctuation. This walks the string by
/// `char` so it can never split a code point.
pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push_str("…");
    out
}

/// Serialise a value to JSON that is safe to embed inside an inline
/// `<script>` block.
///
/// `serde_json` does not escape `<`, `>` or `&`. A finding whose evidence
/// contains the literal `</script>` — which is exactly what an XSS or HTML
/// injection payload looks like — terminates the script element early and
/// breaks every graph on the page. Escaping them as `\uXXXX` keeps the
/// parsed value byte-identical while making the sequence inert in HTML.
fn js_json<T: serde::Serialize>(v: &T) -> String {
    let raw = serde_json::to_string(v).unwrap_or_else(|_| "null".to_string());
    let mut out = String::with_capacity(raw.len() + 16);
    for c in raw.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
    out
}

pub fn html_escape(s: &str) -> String {
    let amp: &str = &['&', 'a', 'm', 'p', ';'].iter().collect::<String>();
    let lt: &str = &['&', 'l', 't', ';'].iter().collect::<String>();
    let gt: &str = &['&', 'g', 't', ';'].iter().collect::<String>();
    let quot: &str = &['&', 'q', 'u', 'o', 't', ';'].iter().collect::<String>();
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => out.push_str(amp),
            '<' => out.push_str(lt),
            '>' => out.push_str(gt),
            '"' => out.push_str(quot),
            _ => out.push(c),
        }
    }
    out
}

fn sev_color(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "#ef4444",
        Severity::High => "#f97316",
        Severity::Medium => "#fbbf24",
        Severity::Low => "#22d3ee",
        Severity::Info => "#64748b",
    }
}

fn sev_label(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

fn api_type_label(t: &ApiType) -> &'static str {
    match t {
        ApiType::Rest => "REST",
        ApiType::Graphql => "GraphQL",
        ApiType::Grpc => "gRPC",
        ApiType::Soap => "SOAP",
        ApiType::Websocket => "WebSocket",
        ApiType::Unknown => "Unknown",
    }
}

/// Open a report section.
///
/// The section carries three pieces of identity the dashboard needs: a
/// stable DOM id (the navigation anchor), a stable key (the summary
/// dispatcher) and the title (the navigation label). The summary itself
/// is left as a marker — the renderer does not have the engagement's
/// results at this point, so the reading of the section is filled in
/// afterwards by `report_dashboard::inject_summaries`.
fn section_open(title: &str, icon: &str) -> String {
    let key = crate::report_dashboard::section_key(title);
    let id = format!("nc-sec-{}", key);
    format!(
        r###"<div class="section nc-section" id="{id}" data-sec-key="{key}" data-sec-title="{title}">
<div class="nc-section-head"><button type="button" class="nc-collapse" onclick="ncToggleSection('{id}')" aria-label="Collapse or expand this section" title="Collapse or expand this section">▾</button><h2>{icon} {title}</h2></div>
<!--NC_SUMMARY:{key}-->"###,
        id = html_escape(&id),
        key = html_escape(&key),
        title = html_escape(title),
        icon = icon,
    )
}

fn section_close() -> String {
    r###"</div>"###.to_string()
}

/// Build the complete HTML dashboard for a finished scan.
pub fn build_html(results: &ReconResults) -> String {
    // The body is assembled first so the navigation, the filter bar and
    // the per-section readings can all be derived from the document that
    // was actually produced — a sidebar entry that points at a section
    // the report does not contain is a broken link, and a section with no
    // navigation entry is a section the reader has to hunt for.
    let mut body = String::with_capacity(512 * 1024);

    // Doctrine order: Executive Summary -> Scope & Authorization -> ...
    body.push_str(&exec_summary_block(results));
    body.push_str(&scope_block(results));
    body.push_str(&stats_block(results));
    body.push_str(&charts_block(results));
    body.push_str(&host_block(results));
    body.push_str(&methodology_block());
    body.push_str(&attack_surface_map_block(results));
    // DNS recon + the zone-transfer verdict: first-class attack-surface
    // evidence, and the place a Critical AXFR finding must be visible.
    body.push_str(&dns_block(results));
    // The directory-level and local escalation surfaces: the two places a
    // least-privilege path becomes visible. They are first-class sections
    // because "here is the path to Domain Admin" is the answer an operator
    // is looking for, not a footnote under an LDAP banner.
    body.push_str(&ad_block(results));
    body.push_str(&privesc_block(results));
    // The observed-service probes and the NSE script families: what the
    // engine actually asked of each service it found. A service that was
    // probed and produced nothing is *evidence*, and doctrine §15 says an
    // absent finding is never a clean surface — so the operator has to be
    // able to see which services were interrogated and which were not.
    body.push_str(&cdn_block(results));
    body.push_str(&surface_probe_block(results));
    body.push_str(&kill_chain_graph_block(results));
    body.push_str(&attack_paths_graph_block(results));
    body.push_str(&vulnerability_heatmap_block(results));
    body.push_str(&credential_map_block(results));
    body.push_str(&network_topology_block(results));
    body.push_str(&credential_heatmap_block(results));
    body.push_str(&attack_paths_graph_block_interactive(results));
    body.push_str(&vulnerability_timeline_block(results));

    // Findings table (sortable / filterable / exportable)
    body.push_str(&findings_block(results));

    // Hardening notes — real observations that doctrine §13.6 does not
    // treat as standalone findings. Own section; never in the register.
    body.push_str(&hardening_notes_block(results));

    // Attack Paths (detailed, copyable commands)
    body.push_str(&attack_paths_block(results));

    // Red-team operations (SQLi / XSS / access control / enumeration / injection)
    body.push_str(&redteam_block(results));

    // §27.16 — the full red-team assessment: initial access, hypotheses,
    // validated paths, web/API exploitation, identity & privilege, local
    // escalation, AD, internal network, cloud & container, lateral movement,
    // ATT&CK mapping, defensive detection, business impact, evidence and
    // remediation. Every sub-section is honest about what was and was not
    // established.
    body.push_str(&red_team_assessment_block(results));

    // Exploitation Recommendations
    body.push_str(&exploitation_recommendations_block(results));

    // API Endpoints
    body.push_str(&api_endpoints_block(results));

    // CVE / exploit references from the CSE
    body.push_str(&cve_references_block(results));

    // MITRE ATT&CK coverage
    body.push_str(&mitre_attack_heatmap_block(results));

    // Remediation priority matrix + working tracker
    body.push_str(&remediation_priority_block(results));
    body.push_str(&remediation_tracker_block(results));

    // Raw evidence explorer
    body.push_str(&evidence_explorer_block(results));

    // The plan the agent wrote (ARTEX's TodoStore).
    body.push_str(&plan_block(results));

    // The specialist sub-agents the planner created and the engine ran.
    body.push_str(&subagents_block(results));

    // The finding adjudication — prosecutor, defender, judge.
    body.push_str(&adjudication_block(results));

    // AI Decisions
    body.push_str(&ai_decisions_block(results));

    // Pivot Log
    body.push_str(&pivot_log_block(results));

    // Limitations
    body.push_str(&limitations_block(results));

    // Conclusion
    body.push_str(&conclusion_block(results));

    // ---- the dashboard layer ----------------------------------------------
    let body = crate::report_dashboard::inject_summaries(&body, results);
    let sections = crate::report_dashboard::extract_sections(&body);
    let payload = crate::report_dashboard::dashboard_payload(results);
    let nav = crate::report_dashboard::nav_html(&sections);
    let filters = crate::report_dashboard::filter_bar_html(&payload);
    let dashboard_payload = js_json(&payload);

    let mut h = String::with_capacity(body.len() + 64 * 1024);
    h.push_str(&header_block(results));
    h.push_str("<div class=\"nc-layout\">\n");
    h.push_str(&nav);
    h.push_str("<div class=\"nc-main\">\n");
    h.push_str(&filters);
    h.push_str(&body);
    h.push_str("\n</div>\n</div>\n");
    h.push_str(&footer_block(&dashboard_payload));
    h
}

// =============================================================================
// HTML Blocks
// =============================================================================

fn header_block(results: &ReconResults) -> String {
    let target_label = html_escape(&results.target.input);
    let target_kind = html_escape(&results.target.input_kind);
    let started = &results.meta.started_at;
    let elapsed = format!("{}s", results.meta.duration_secs);
    let risk_score = compute_risk_score(results);
    let css = format!("{}{}", CSS_STYLES, crate::report_dashboard::DASHBOARD_CSS);

    format!(
        r###"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NightCrawler — Adversary Simulation Report: {target}</title>
<style>{css}</style>
<script>{d3_js}</script>
<script>{chart_js}</script>
</head>
<body>
<div class="app">
<header>
  <div class="header-left">
    <h1>🕷 NightCrawler</h1>
    <span class="badge">Adversary Simulation Report</span>
  </div>
  <div class="header-right">
    <div class="risk-gauge" style="--score: {risk_score}">{risk_score}</div>
    <div class="meta">
      <span>Target: <b>{target}</b> ({kind})</span>
      <span>Started: {started}</span>
      <span>Duration: {elapsed}</span>
    </div>
  </div>
</header>
<div class="viz-toolbar" style="margin-bottom:18px;">
  <input type="text" id="global-search" placeholder="Search all findings..." oninput="globalSearch(this.value)">
  <label class="viz-btn" onclick="exportFindingsCSV()">⬇ Findings CSV</label>
  <label class="viz-btn" onclick="exportFindingsJSON()">⬇ Findings JSON</label>
  <label class="viz-btn" onclick="window.print()">🖨 Print / PDF</label>
  <span class="muted">Self-contained · offline · no external requests</span>
</div>
"###,
        target = target_label,
        kind = target_kind,
        started = started,
        elapsed = elapsed,
        risk_score = risk_score,
        css = css,
        d3_js = D3_JS,
        chart_js = CHARTJS_JS
    )
}

fn conclusion_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Conclusion", "🏁"));

    // The register is the authority on what counts as a finding — the
    // conclusion must not disagree with the findings table or the risk
    // score.
    let findings = crate::report_view::defensible_findings(results);
    let crit = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Critical))
        .count();
    let high = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::High))
        .count();
    let med = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Medium))
        .count();
    let open = results.ports.iter().filter(|p| p.open).count();
    let score = compute_risk_score(results);

    let verdict = if crit > 0 {
        ("CRITICAL", "Immediate action required", "#ef4444")
    } else if high > 0 {
        (
            "HIGH",
            "Remediation required before the next exposure window",
            "#f97316",
        )
    } else if med > 0 {
        (
            "MEDIUM",
            "Schedule remediation and re-test after the cycle",
            "#fbbf24",
        )
    } else {
        (
            "LOW",
            "No significant exposure identified — maintain monitoring",
            "#22d3ee",
        )
    };

    h.push_str(&format!(
        r###"<div style="background:var(--panel);border:1px solid var(--border);border-left:4px solid {color};border-radius:8px;padding:16px 18px;margin-bottom:14px;">
<div style="font-size:1.6rem;font-weight:800;color:{color};letter-spacing:1px;">{rating}</div>
<div style="margin-top:4px;font-size:1rem;">{action}</div>
</div>
<p><b>Risk score {score}/100</b> · {crit} critical · {high} high · {med} medium findings across {open} exposed service(s).</p>
<p>The simulation mapped the externally reachable attack surface for <code>{target}</code>, validated {vuln_total} finding(s) against collected evidence, and generated {paths} evidence-grounded attack path(s).</p>
<p>Every finding in this report is tied to collected scan evidence and carries a confidence rating. No ports, versions, CVEs or hosts were inferred without a corresponding observation.</p>
<ul style="padding-left:20px;">
<li><b>Immediate:</b> address all critical and high findings — the Remediation Tracker below is the working checklist.</li>
<li><b>Short term:</b> close medium-severity coverage gaps, then re-run the simulation to verify the fixes.</li>
<li><b>Ongoing:</b> re-assess after each remediation cycle; the evidence explorer retains the raw observations needed for comparison.</li>
</ul>"###,
        color = verdict.2,
        rating = verdict.0,
        action = verdict.1,
        score = score,
        crit = crit,
        high = high,
        med = med,
        open = open,
        target = html_escape(&results.target.input),
        vuln_total = findings.len(),
        paths = results.attack_paths.len(),
    ));
    h.push_str(&section_close());
    h
}

fn footer_block(dashboard_payload: &str) -> String {
    // The script bodies are inserted by marker rather than by `format!`:
    // JavaScript is full of braces, and a format string would demand that
    // every one of them be escaped by hand — an error waiting to happen
    // the next time someone edits a callback.
    r###"
<footer>
  <p>NightCrawler v0.1.0 — Autonomous Adversary Simulation Agent</p>
  <p class="muted">Report generated on demand. All data self-contained in this file.</p>
</footer>
</div>
<script>
  // Initialize all visualizations
  document.addEventListener('DOMContentLoaded', () => {
    initAttackSurfaceMap();
    initKillChainGraph();
    initAttackPathGraph();
    initVulnHeatmap();
    initCredentialMap();
    initNetworkTopology();
    initCredentialHeatmap();
    initAttackPathGraphInteractive();
    initVulnTimeline();
    initMitreHeatmap();
    initRemediationMatrix();
    initRemediationTracker();
    initEvidenceExplorer();
  });

  // ---- Shared tooltip helpers -------------------------------------------
  // Every D3 visualization wires .on("mouseover", ...) / .on("mouseout",
  // hideTooltip). D3 evaluates the listener reference at bind time, so both
  // helpers must exist as globals before any graph is constructed.
  let ncTooltipEl = null;
  function ncTooltip(){
    if(!ncTooltipEl){
      ncTooltipEl = document.createElement('div');
      ncTooltipEl.className = 'tooltip';
      ncTooltipEl.style.display = 'none';
      document.body.appendChild(ncTooltipEl);
    }
    return ncTooltipEl;
  }
  function showTooltip(event, html){
    try{
      const el = ncTooltip();
      el.innerHTML = html;
      el.style.display = 'block';
      const pad = 14;
      const rect = el.getBoundingClientRect();
      const px = (event && event.clientX) || 0;
      const py = (event && event.clientY) || 0;
      let x = px + pad;
      let y = py + pad;
      if(x + rect.width > window.innerWidth - 8) x = Math.max(8, px - rect.width - pad);
      if(y + rect.height > window.innerHeight - 8) y = Math.max(8, py - rect.height - pad);
      el.style.left = x + 'px';
      el.style.top = y + 'px';
    }catch(e){ /* tooltips are cosmetic — never break a graph over one */ }
  }
  function hideTooltip(){
    try{ if(ncTooltipEl) ncTooltipEl.style.display = 'none'; }catch(e){}
  }
  window.showTooltip = showTooltip;
  window.hideTooltip = hideTooltip;

  // Global search — filters the findings table and the raw evidence explorer
  function globalSearch(q){
    q = (q || '').trim();
    const fs = document.getElementById('findings-search');
    if(fs){
      fs.value = q;
    }
    // The dashboard owns the filter state, so the global search writes
    // into it rather than filtering the table on its own. Every view
    // narrows together.
    if(typeof ncSetQuery === 'function'){
      ncSetQuery(q);
    } else if(typeof filterFindings === 'function'){
      filterFindings();
    }
    const es = document.getElementById('evidence-search');
    if(es){
      es.value = q;
      es.dispatchEvent(new Event('input'));
    }
    if(q){
      const first = document.querySelector('#findings-table tbody tr');
      if(first && first.style.display !== 'none' && first.closest('.section')){
        first.closest('.section').scrollIntoView({behavior:'smooth', block:'start'});
      }
    }
  }
  window.globalSearch = globalSearch;
</script>
<!-- The dashboard's canonical finding list. It is emitted before the
     dashboard script so the filter state exists when the script binds
     its cross-filter handlers. -->
<script>window.NC_DASHBOARD = /*NC_DASHBOARD_PAYLOAD*/;</script>
<script>
/*NC_DASHBOARD_JS*/
</script>
</body>
</html>
"###
    .replace("/*NC_DASHBOARD_PAYLOAD*/", dashboard_payload)
    .replace("/*NC_DASHBOARD_JS*/", crate::report_dashboard::DASHBOARD_JS)
}

// CSS Styles - embedded as const
const CSS_STYLES: &str = r###"
* { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg: #0a0e14;
  --panel: #111826;
  --panel2: #161f2e;
  --border: #1e2a3d;
  --text: #dbe4f0;
  --muted: #7a8ba5;
  --accent: #d946ef;
  --accent2: #22d3ee;
  --green: #22c55e;
  --red: #ef4444;
  --orange: #f97316;
  --yellow: #fbbf24;
  --cyan: #06b6d4;
  --purple: #a855f7;
}
body { font-family: 'IBM Plex Sans', system-ui, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }
.app { max-width: 1400px; margin: 0 auto; padding: 24px; }
header { display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 16px; margin-bottom: 24px; padding: 20px; background: linear-gradient(120deg, #1b0b23, #0a1a2e); border: 1px solid #2c1f3d; border-radius: 14px; }
.header-left { display: flex; align-items: center; gap: 12px; }
.header-left h1 { font-size: 1.8rem; background: linear-gradient(90deg, #e879f9, #22d3ee); -webkit-background-clip: text; background-clip: text; color: transparent; }
.badge { background: linear-gradient(90deg, #d946ef, #22d3ee); color: #0a0e14; padding: 4px 12px; border-radius: 20px; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.5px; }
/* Coverage-gap notice: a surface that was NOT examined must not look like a
   clean result. Used by the credential-map sections, which have no backing
   discovery module in this build. */
.callout { border-left: 4px solid var(--orange); background: rgba(249, 115, 22, 0.08); border-radius: 0 8px 8px 0; padding: 12px 16px; margin: 0 0 14px 0; color: var(--text); font-size: 0.9rem; }
.callout strong { color: var(--orange); }
.header-right { text-align: right; }
.risk-gauge { display: inline-block; width: 80px; height: 80px; border-radius: 50%; background: conic-gradient(var(--red) calc(var(--score) * 3.6deg), #1e2a3d 0deg); font-size: 1.5rem; font-weight: 700; display: flex; align-items: center; justify-content: center; margin-bottom: 8px; }
.risk-gauge::before { content: ""; width: 60px; height: 60px; border-radius: 50%; background: var(--bg); }
.meta { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; color: var(--muted); }
.meta b { color: var(--text); }
.section { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 16px; }
.section h2 { display: flex; align-items: center; gap: 10px; margin-bottom: 16px; font-size: 1.25rem; color: var(--text); border-bottom: 1px solid var(--border); padding-bottom: 10px; }
.section h3 { margin: 16px 0 8px; font-size: 1rem; color: var(--accent2); }
.muted { color: var(--muted); font-size: 0.9rem; }
.chip { display: inline-block; padding: 2px 8px; border-radius: 20px; font-size: 11px; font-weight: 700; color: #0a0e14; letter-spacing: 0.5px; margin-right: 8px; }
.viz-container { width: 100%; background: #0a0e14; border: 1px solid #17202e; border-radius: 10px; }
.viz-controls { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
.viz-btn { background: var(--panel2); border: 1px solid var(--border); color: var(--text); padding: 6px 12px; border-radius: 6px; cursor: pointer; font-size: 0.8rem; transition: all 0.2s; }
.viz-btn:hover, .viz-btn.active { background: var(--accent); color: #0a0e14; border-color: var(--accent); }
.viz-toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 10px 0 14px 0; }
.viz-toolbar input[type="text"] { background: var(--panel2); border: 1px solid var(--border); color: var(--text); padding: 6px 10px; border-radius: 6px; font-size: 0.8rem; min-width: 220px; }
.viz-toolbar input[type="text"]:focus { outline: none; border-color: var(--accent2); }
th.sortable { cursor: pointer; user-select: none; white-space: nowrap; }
th.sortable:hover { color: var(--accent2); }
th.sortable.sorted-asc::after { content: " ▲"; color: var(--accent2); }
th.sortable.sorted-desc::after { content: " ▼"; color: var(--accent2); }
.findings-table tbody tr:hover { background: rgba(34, 211, 238, 0.06); }
.findings-table td { font-size: 13px; }
/* ---- interactive finding drill-down (modal) ---------------------------------
   The drill-down is a modal rather than an inline <details> row on purpose:
   an inline expander changes the row's height, which breaks the sortable
   table's layout and makes the filter count disagree with what the reader
   sees. A modal keeps the table a table. */
.nc-finding-link { color: var(--accent2); cursor: pointer; font-weight: 600; border-bottom: 1px dotted rgba(34,211,238,0.45); }
.nc-finding-link:hover { color: #67e8f9; border-bottom-style: solid; }
.nc-modal { position: fixed; inset: 0; z-index: 2000; display: none; }
.nc-modal.open { display: block; }
.nc-modal-backdrop { position: absolute; inset: 0; background: rgba(3, 7, 18, 0.82); backdrop-filter: blur(2px); }
.nc-modal-panel { position: relative; margin: 4vh auto; max-width: 1000px; width: calc(100% - 32px); max-height: 92vh; display: flex; flex-direction: column; background: var(--panel); border: 1px solid var(--border); border-radius: 14px; box-shadow: 0 24px 70px rgba(0,0,0,0.65); }
.nc-modal-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; padding: 16px 18px 12px 18px; border-bottom: 1px solid var(--border); }
.nc-modal-head h3 { margin: 0 0 4px; font-size: 1.05rem; color: var(--text); }
.nc-modal-close { background: transparent; border: 1px solid var(--border); color: var(--muted); border-radius: 6px; cursor: pointer; font-size: 1rem; padding: 2px 10px; }
.nc-modal-close:hover { color: var(--text); border-color: var(--accent2); }
.nc-modal-tabs { display: flex; flex-wrap: wrap; gap: 4px; padding: 10px 18px 0 18px; border-bottom: 1px solid var(--border); }
.nc-tab { background: transparent; border: none; border-bottom: 2px solid transparent; color: var(--muted); cursor: pointer; font-size: 0.82rem; padding: 7px 12px; }
.nc-tab:hover { color: var(--text); }
.nc-tab.active { color: var(--accent2); border-bottom-color: var(--accent2); }
.nc-modal-body { overflow-y: auto; padding: 16px 18px 20px 18px; font-size: 0.9rem; }
.nc-tabpanel { display: none; }
.nc-tabpanel.active { display: block; }
.nc-tabpanel h4 { margin: 14px 0 6px; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.5px; color: var(--accent2); }
.nc-tabpanel h4:first-child { margin-top: 0; }
.nc-tabpanel ul, .nc-tabpanel ol { padding-left: 20px; margin: 6px 0 10px; }
.nc-tabpanel li { margin-bottom: 5px; }
.nc-rail { border-left: 4px solid var(--orange); background: rgba(249, 115, 22, 0.08); border-radius: 0 8px 8px 0; padding: 10px 14px; margin: 10px 0; font-size: 0.85rem; }
.nc-rail strong { color: var(--orange); }
.nc-cmd { position: relative; background: #0a0e14; border: 1px solid #17202e; border-radius: 8px; padding: 10px 12px; margin: 6px 0; overflow-x: auto; font-size: 12.5px; white-space: pre-wrap; word-break: break-word; }
.nc-cmd-copy { position: absolute; top: 6px; right: 6px; background: var(--panel2); border: 1px solid var(--border); color: var(--muted); border-radius: 5px; cursor: pointer; font-size: 11px; padding: 1px 8px; }
.nc-cmd-copy:hover { color: var(--text); border-color: var(--accent2); }
.nc-proof { display: inline-block; font-size: 11px; font-weight: 700; letter-spacing: 0.4px; border-radius: 20px; padding: 2px 9px; border: 1px solid var(--border); }
.nc-proof.executed-live { color: #86efac; border-color: #166534; background: rgba(34,197,94,0.10); }
.nc-proof.static-analysis-unexecuted { color: #fde047; border-color: #854d0e; background: rgba(251,191,36,0.10); }
.nc-proof.unverified { color: #fca5a5; border-color: #7f1d1d; background: rgba(239,68,68,0.10); }
.nc-meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 8px 16px; margin: 6px 0 12px; font-size: 0.82rem; }
.nc-meta-grid span { color: var(--muted); }
.nc-meta-grid b { color: var(--text); }
@media print {
  body { background: #fff; color: #111; }
  .app { max-width: none; padding: 0; }
  header, .section { background: #fff !important; border-color: #ccc !important; }
  .viz-toolbar { display: none; }
  .nc-modal { display: none !important; }
}
.tooltip { position: fixed; background: #0a0e14; border: 1px solid #2c1f3d; border-radius: 8px; padding: 10px 12px; font-size: 12px; pointer-events: none; z-index: 1000; max-width: 300px; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }
table { width: 100%; border-collapse: collapse; font-size: 13.5px; margin: 12px 0; }
th { text-align: left; color: #93a6c1; font-weight: 600; padding: 8px 10px; border-bottom: 2px solid var(--border); font-size: 12.5px; text-transform: uppercase; letter-spacing: 0.5px; }
td { padding: 7px 10px; border-bottom: 1px solid #17202e; vertical-align: top; }
tr:hover td { background: #0d1420; }
.finding { background: var(--panel); border: 1px solid var(--border); border-left: 4px solid #333; border-radius: 10px; padding: 14px 16px; margin: 12px 0; }
.finding h3 { margin: 0 0 8px; font-size: 15.5px; }
.finding .meta { color: var(--muted); font-size: 12.5px; margin-bottom: 6px; }
.finding pre { background: #0a0e14; border: 1px solid #17202e; padding: 10px; border-radius: 8px; overflow-x: auto; font-size: 12.5px; }
code { background: #1a2332; padding: 1px 5px; border-radius: 5px; font-size: 12.5px; color: #a5f3fc; }
pre { background: #0a0e14; border: 1px solid #17202e; padding: 1rem; border-radius: 8px; overflow-x: auto; font-size: 12.5px; }
pre code { background: none; padding: 0; color: inherit; }
a { color: var(--cyan); text-decoration: none; }
a:hover { text-decoration: underline; }
footer { text-align: center; padding: 24px; color: var(--muted); font-size: 0.85rem; border-top: 1px solid var(--border); margin-top: 24px; }
.stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 16px; }
.stat-card { background: var(--panel2); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
.stat-card .label { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }
.stat-card .value { font-size: 2rem; font-weight: 700; color: var(--text); margin-top: 4px; }
.stat-card.critical .value { color: #ef4444; }
.stat-card.high .value { color: #f97316; }
.stat-card.medium .value { color: #fbbf24; }
.stat-card.low .value { color: #22d3ee; }
.charts-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(400px, 1fr)); gap: 16px; }
.chart-card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; height: 300px; overflow: hidden; }
.chart-card h3 { margin: 0 0 8px; font-size: 0.95rem; }
.chart-card canvas { display: block; }
.legend { display: flex; gap: 16px; flex-wrap: wrap; margin: 12px 0; font-size: 12px; }
.legend-item { display: flex; align-items: center; gap: 6px; }
.legend-color { width: 12px; height: 12px; border-radius: 3px; }
#evidence-search { width: 100%; padding: 10px 12px; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; color: var(--text); font-size: 14px; margin-bottom: 16px; }
#evidence-search:focus { outline: none; border-color: var(--accent); }
.evidence-row { padding: 8px; border-bottom: 1px solid #17202e; font-family: ui-monospace, monospace; font-size: 12px; cursor: pointer; }
.evidence-row:hover { background: #0d1420; }
.evidence-row.match { background: rgba(217, 70, 239, 0.1); }
.heatmap-cell { transition: transform 0.2s; }
.heatmap-cell:hover { transform: scale(1.02); }
.remediation-item { display: flex; align-items: center; gap: 12px; padding: 12px; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; margin: 8px 0; }
.remediation-item input[type="checkbox"] { width: 20px; height: 20px; accent-color: var(--accent); }
.remediation-priority { width: 80px; text-align: center; font-weight: 700; font-size: 12px; border-radius: 4px; padding: 2px 8px; }
.priority-critical { background: #ef4444; color: #0a0e14; }
.priority-high { background: #f97316; color: #0a0e14; }
.priority-medium { background: #fbbf24; color: #0a0e14; }
.priority-low { background: #22d3ee; color: #0a0e14; }
.timeline-event { display: flex; gap: 16px; padding: 12px 0; border-left: 2px solid var(--border); padding-left: 16px; position: relative; }
.timeline-event::before { content: ""; position: absolute; left: -6px; top: 16px; width: 10px; height: 10px; border-radius: 50%; background: var(--accent); border: 2px solid var(--bg); }
.timeline-event.phase-recon::before { background: #22d3ee; }
.timeline-event.phase-exploit::before { background: #ef4444; }
.timeline-event.phase-lateral::before { background: #f97316; }
.timeline-event.phase-persist::before { background: #e879f9; }
.timeline-event.phase-impact::before { background: #f87171; }
#mitre-heatmap { overflow-x: auto; }
#mitre-heatmap table { min-width: 800px; }
.mitre-cell { text-align: center; font-size: 11px; }
.mitre-cell.covered { background: rgba(34, 197, 94, 0.3); }
.mitre-cell.partial { background: rgba(251, 191, 36, 0.3); }
.mitre-cell.missing { background: rgba(239, 68, 68, 0.3); }
"###;

fn stats_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Scan Statistics", "📊"));
    h.push_str("<div class='stats-grid'>");

    let findings = crate::report_view::defensible_findings(results);
    let critical = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Critical))
        .count();
    let high = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::High))
        .count();
    let medium = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Medium))
        .count();
    let low = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Low))
        .count();
    let info = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Info))
        .count();

    h.push_str(&format!(r###"<div class="stat-card critical"><div class="label">Critical</div><div class="value">{}</div></div>"###, critical));
    h.push_str(&format!(r###"<div class="stat-card high"><div class="label">High</div><div class="value">{}</div></div>"###, high));
    h.push_str(&format!(r###"<div class="stat-card medium"><div class="label">Medium</div><div class="value">{}</div></div>"###, medium));
    h.push_str(&format!(r###"<div class="stat-card low"><div class="label">Low</div><div class="value">{}</div></div>"###, low));
    h.push_str(&format!(r###"<div class="stat-card"><div class="label">Info</div><div class="value">{}</div></div>"###, info));
    h.push_str(&format!(r###"<div class="stat-card"><div class="label">Open Ports</div><div class="value">{}</div></div>"###, results.ports.iter().filter(|p| p.open).count()));
    h.push_str(&format!(r###"<div class="stat-card"><div class="label">Subdomains</div><div class="value">{}</div></div>"###, results.subdomains.len()));
    h.push_str(&format!(r###"<div class="stat-card"><div class="label">Directories</div><div class="value">{}</div></div>"###, results.subdirs.len()));
    h.push_str(&format!(r###"<div class="stat-card"><div class="label">API Endpoints</div><div class="value">{}</div></div>"###, results.api_endpoints.len()));
    h.push_str(&format!(r###"<div class="stat-card"><div class="label">Attack Paths</div><div class="value">{}</div></div>"###, results.attack_paths.len()));
    h.push_str(&format!(r###"<div class="stat-card"><div class="label">Exploit Chains</div><div class="value">{}</div></div>"###, results.exploitation_recommendations.len()));
    // No credentials field in ReconResults
    // h.push_str(&format!(r###"<div class="stat-card"><div class="label">Credentials</div><div class="value">{}</div></div>"###, results.credentials.len()));

    h.push_str("</div>");
    h.push_str(&section_close());
    h
}

fn charts_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Visual Overview", "📈"));
    h.push_str("<div class='charts-grid'>");

    // Port distribution chart
    h.push_str(&port_dist_chart(results));

    // Severity pie chart
    h.push_str(&severity_pie_chart(results));

    // Service breakdown
    h.push_str(&service_breakdown_chart(results));

    // Subdomain discovery sources
    h.push_str(&subdomain_sources_chart(results));

    h.push_str("</div>");
    h.push_str(&section_close());
    h
}

fn host_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Target Host Information", "🎯"));

    if let Some(ip) = &results.target.ip {
        h.push_str(&format!(
            "<p><b>IP:</b> {}</p>",
            html_escape(&ip.to_string())
        ));
    }
    if let Some(hostname) = &results.target.hostname {
        h.push_str(&format!(
            "<p><b>Hostname:</b> {}</p>",
            html_escape(hostname)
        ));
    }
    if let Some(geo) = &results.target.geo {
        h.push_str(&format!(
            "<p><b>Location:</b> {}, {} ({})</p>",
            html_escape(geo.city.as_deref().unwrap_or("")),
            html_escape(geo.country.as_deref().unwrap_or("")),
            html_escape(geo.isp.as_deref().unwrap_or(""))
        ));
        h.push_str(&format!(
            "<p><b>ASN:</b> {}</p>",
            html_escape(geo.asn.as_deref().unwrap_or(""))
        ));
    }

    h.push_str(&section_close());
    h
}

// =============================================================================
// Chart Functions (using Chart.js - no template literal issues)
// =============================================================================

fn port_dist_chart(results: &ReconResults) -> String {
    let mut ports_by_service: HashMap<String, usize> = HashMap::new();
    for p in &results.ports {
        if p.open {
            *ports_by_service.entry(p.service.clone()).or_insert(0) += 1;
        }
    }

    let labels: Vec<String> = ports_by_service.keys().cloned().collect();
    let data: Vec<usize> = ports_by_service.values().cloned().collect();

    format!(
        r###"
<div class="chart-card">
  <h3>Open Ports by Service</h3>
  <canvas id="port-chart"></canvas>
  <script>
    if (typeof Chart !== 'undefined') {{
      new Chart(document.getElementById('port-chart'), {{
        type: 'doughnut',
        data: {{ labels: {labels}, datasets: [{{
          data: {data},
          backgroundColor: ['#d946ef','#22d3ee','#ef4444','#f97316','#fbbf24','#22c55e','#a855f7','#06b6d4','#f87171','#eab308']
        }}] }},
        options: {{ responsive: false, maintainAspectRatio: false, width: 400, height: 220, aspectRatio: 2, plugins: {{ legend: {{ position: 'bottom', labels: {{ color: '#dbe4f0', font: {{ size: 11 }} }} }} }} }}
      }});
    }}
  </script>
</div>
"###,
        labels = js_json(&labels),
        data = js_json(&data)
    )
}

fn severity_pie_chart(results: &ReconResults) -> String {
    let findings = crate::report_view::defensible_findings(results);
    let critical = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Critical))
        .count();
    let high = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::High))
        .count();
    let medium = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Medium))
        .count();
    let low = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Low))
        .count();
    let info = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Info))
        .count();

    format!(
        r###"
<div class="chart-card">
  <h3>Vulnerabilities by Severity</h3>
  <canvas id="severity-chart"></canvas>
  <script>
    if (typeof Chart !== 'undefined') {{
      new Chart(document.getElementById('severity-chart'), {{
        type: 'pie',
        data: {{
          labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
          datasets: [{{
            data: [{critical}, {high}, {medium}, {low}, {info}],
            backgroundColor: ['#ef4444', '#f97316', '#fbbf24', '#22d3ee', '#64748b']
          }}]
        }},
        options: {{ responsive: false, maintainAspectRatio: false, width: 400, height: 220, aspectRatio: 2, plugins: {{ legend: {{ position: 'bottom', labels: {{ color: '#dbe4f0', font: {{ size: 11 }} }} }} }} }}
      }});
    }}
  </script>
</div>
"###,
        critical = critical,
        high = high,
        medium = medium,
        low = low,
        info = info
    )
}

fn service_breakdown_chart(results: &ReconResults) -> String {
    let mut services: HashMap<String, usize> = HashMap::new();
    for p in &results.ports {
        if p.open {
            let key = format!(
                "{} ({})",
                p.service,
                p.product.as_deref().unwrap_or("unknown")
            );
            *services.entry(key).or_insert(0) += 1;
        }
    }

    let labels: Vec<String> = services.keys().cloned().collect();
    let data: Vec<usize> = services.values().cloned().collect();

    format!(
        r###"
<div class="chart-card">
  <h3>Service Breakdown</h3>
  <canvas id="service-chart"></canvas>
  <script>
    if (typeof Chart !== 'undefined') {{
      new Chart(document.getElementById('service-chart'), {{
        type: 'bar',
        data: {{ labels: {labels}, datasets: [{{
          label: 'Count',
          data: {data},
          backgroundColor: '#d946ef'
        }}] }},
        options: {{ indexAxis: 'y', responsive: false, maintainAspectRatio: false, width: 400, height: 220, aspectRatio: 2, plugins: {{ legend: {{ display: false }} }}, scales: {{ x: {{ ticks: {{ color: '#dbe4f0' }}, grid: {{ color: '#1e2a3d' }} }}, y: {{ ticks: {{ color: '#dbe4f0' }}, grid: {{ display: false }} }} }} }}
      }});
    }}
  </script>
</div>
"###,
        labels = js_json(&labels),
        data = js_json(&data)
    )
}

fn subdomain_sources_chart(results: &ReconResults) -> String {
    let mut sources: HashMap<String, usize> = HashMap::new();
    for s in &results.subdomains {
        *sources.entry(s.source.clone()).or_insert(0) += 1;
    }

    let labels: Vec<String> = sources.keys().cloned().collect();
    let data: Vec<usize> = sources.values().cloned().collect();

    format!(
        r###"
<div class="chart-card">
  <h3>Subdomain Discovery Sources</h3>
  <canvas id="subdomain-chart"></canvas>
  <script>
    if (typeof Chart !== 'undefined') {{
      new Chart(document.getElementById('subdomain-chart'), {{
        type: 'bar',
        data: {{ labels: {labels}, datasets: [{{
          label: 'Count',
          data: {data},
          backgroundColor: '#22d3ee'
        }}] }},
        options: {{ indexAxis: 'y', responsive: false, maintainAspectRatio: false, width: 400, height: 220, aspectRatio: 2, plugins: {{ legend: {{ display: false }} }}, scales: {{ x: {{ ticks: {{ color: '#dbe4f0' }}, grid: {{ color: '#1e2a3d' }} }}, y: {{ ticks: {{ color: '#dbe4f0' }}, grid: {{ display: false }} }} }} }}
      }});
    }}
  </script>
</div>
"###,
        labels = js_json(&labels),
        data = js_json(&data)
    )
}

// =============================================================================
// Advanced D3.js Visualization Blocks - Using const strings with ### delimiters
// =============================================================================

fn attack_surface_map_block(results: &ReconResults) -> String {
    let nodes_json = js_json(&build_attack_surface_nodes(results));
    let links_json = js_json(&build_attack_surface_links(results));
    let target_label = html_escape(&results.target.input);

    let mut h = String::new();
    h.push_str(&section_open("Attack Surface Map (Interactive)", "🗺️"));
    h.push_str(
        r###"<div class="viz-controls">
  <label class="viz-btn" onclick="filterAttackSurface('all')">All</label>
  <label class="viz-btn" onclick="filterAttackSurface('web')">Web</label>
  <label class="viz-btn" onclick="filterAttackSurface('api')">API</label>
  <label class="viz-btn" onclick="filterAttackSurface('infra')">Infra</label>
  <label class="viz-btn" onclick="filterAttackSurface('cred')">Credentials</label>
  <label class="viz-btn" onclick="filterAttackSurface('vuln')">Vulnerabilities</label>
</div>"###,
    );
    h.push_str(
        r###"<div id="attack-surface-map" class="viz-container" style="height:600px;"></div>"###,
    );
    h.push_str(&section_close());

    // JavaScript code - using string replacement
    let js_code = ATTACK_SURFACE_MAP_JS
        .replace("NODES_JSON", &nodes_json)
        .replace("LINKS_JSON", &links_json)
        .replace("TARGET_LABEL", &target_label);
    h.push_str(&js_code);

    h
}

const ATTACK_SURFACE_MAP_JS: &str = r###"
<script>
const attackSurfaceNodes = NODES_JSON;
const attackSurfaceLinks = LINKS_JSON;
let attackSurfaceSimulation;

function initAttackSurfaceMap() {
  const container = d3.select("#attack-surface-map");
  const width = container.node().getBoundingClientRect().width;
  const height = 600;

  const svg = container.append("svg")
    .attr("width", "100%")
    .attr("height", "600")
    .attr("viewBox", "0 0 " + width + " " + height);

  // Definitions for gradients and markers
  const defs = svg.append("defs");
  
  // Arrow markers for links
  ["recon", "exploit", "lateral", "persist", "impact", "cred", "default", "web", "api", "infra", "db", "remote", "ldap", "smb", "snmp", "vuln", "target", "subdomain"].forEach((type, i) => {
    const colors = {recon: "#22d3ee", exploit: "#ef4444", lateral: "#f97316", persist: "#e879f9", impact: "#f87171", cred: "#34d399", default: "#64748b", web: "#e879f9", api: "#f97316", infra: "#fbbf24", db: "#ef4444", remote: "#f87171", ldap: "#e879f9", smb: "#fbbf24", snmp: "#fbbf24", vuln: "#ef4444", target: "#d946ef", subdomain: "#22d3ee"};
    const color = colors[type] || colors.default;
    svg.append("defs").append("marker")
      .attr("id", "arrowhead-" + type)
      .attr("viewBox", "0 0 10 10")
      .attr("refX", 16)
      .attr("refY", 5)
      .attr("markerWidth", 6)
      .attr("markerHeight", 6)
      .attr("orient", "auto")
      .append("path")
      .attr("d", "M 0 0 L 10 5 L 0 10 Z")
      .attr("fill", colors[type]);
  });

  const simulation = d3.forceSimulation()
    .force("link", d3.forceLink().id(d => d.id).distance(120).strength(0.3))
    .force("charge", d3.forceManyBody().strength(-400))
    .force("center", d3.forceCenter(0, 0))
    .force("collision", d3.forceCollide().radius(40).strength(0.5))
    .force("x", d3.forceX(0).strength(0.1))
    .force("y", d3.forceY(0).strength(0.1));

  const link = svg.append("g")
    .attr("stroke", "#2b3a52")
    .attr("stroke-width", 1.5)
    .selectAll("path")
    .data(attackSurfaceLinks)
    .join("path")
    .attr("class", "link")
    .attr("marker-end", d => "url(#arrowhead-" + (d.type || "default") + ")");

  const node = svg.append("g")
    .attr("stroke", "#fff")
    .attr("stroke-width", 1.5)
    .selectAll("g")
    .data(attackSurfaceNodes)
    .join("g")
    .attr("class", "node")
    .call(drag(simulation))
    .on("mouseover", function(event, d) {
      showTooltip(event, "<strong>" + d.label + "</strong><br>Type: " + d.kind + (d.severity ? "<br>Severity: " + d.severity : "") + (d.port ? "<br>Port: " + d.port : "") + (d.service ? "<br>Service: " + d.service : ""));
    })
    .on("mouseout", hideTooltip)
    .on("click", function(event, d) {
      if (d.url) window.open(d.url, "_blank");
    });

  const nodeCircle = node.append("circle")
    .attr("r", d => Math.max(12, Math.min(30, 10 + (d.degree || 0) * 2)))
    .attr("fill", d => {
      const colors = {recon: "#22d3ee", exploit: "#ef4444", lateral: "#f97316", persist: "#e879f9", impact: "#f87171", cred: "#34d399", web: "#e879f9", api: "#f97316", infra: "#fbbf24", db: "#ef4444", remote: "#f87171", ldap: "#e879f9", smb: "#fbbf24", snmp: "#fbbf24", vuln: "#ef4444", target: "#d946ef", subdomain: "#22d3ee", default: "#64748b"};
      return colors[d.kind] || colors.default;
    })
    .attr("stroke", "#fff")
    .attr("stroke-width", 1.5);

  const nodeLabel = node.append("text")
    .attr("dy", d => 20 + Math.max(12, Math.min(30, 10 + (d.degree || 0) * 2)))
    .attr("text-anchor", "middle")
    .attr("font-size", "10px")
    .attr("fill", "#dbe4f0")
    .attr("font-weight", 500)
    .text(d => d.label.length > 20 ? d.label.substring(0, 18) + "..." : d.label);

  attackSurfaceSimulation = simulation
    .nodes(attackSurfaceNodes)
    .on("tick", ticked);

  simulation.force("link")
    .links(attackSurfaceLinks);

  function ticked() {
    link.attr("d", d => {
      const dx = d.target.x - d.source.x;
      const dy = d.target.y - d.source.y;
      const dr = Math.sqrt(dx * dx + dy * dy);
      return "M" + d.source.x + "," + d.source.y + "A" + dr + "," + dr + " 0 0,1 " + d.target.x + "," + d.target.y;
    });

    node.attr("transform", d => "translate(" + d.x + "," + d.y + ")");
  }

  function drag(simulation) {
    return d3.drag()
      .on("start", function(event, d) {
        if (!event.active) simulation.alphaTarget(0.3).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on("drag", function(event, d) {
        d.fx = event.x;
        d.fy = event.y;
      })
      .on("end", function(event, d) {
        if (!event.active) simulation.alphaTarget(0);
        d.fx = null;
        d.fy = null;
      });
  }

  function filterAttackSurface(type) {
    document.querySelectorAll("#attack-surface-map .viz-btn").forEach(b => b.classList.remove("active"));
    event.target.classList.add("active");
    
    const nodeSelection = d3.select("#attack-surface-map svg").selectAll(".node");
    const linkSelection = d3.select("#attack-surface-map svg").selectAll(".link");
    
    if (type === "all") {
      nodeSelection.style("opacity", 1).style("display", null);
      linkSelection.style("opacity", 1).style("display", null);
    } else {
      nodeSelection.style("opacity", d => d.kind === type ? 1 : 0.1)
        .style("display", d => d.kind === type ? null : "none");
      linkSelection.style("opacity", d => d.source.kind === type || d.target.kind === type ? 1 : 0.1)
        .style("display", d => d.source.kind === type || d.target.kind === type ? null : "none");
    }
  }

  window.filterAttackSurface = filterAttackSurface;
}

window.initAttackSurfaceMap = initAttackSurfaceMap;
</script>
"###;

fn kill_chain_graph_block(results: &ReconResults) -> String {
    let phases_json = js_json(&build_kill_chain_phases(results));

    let mut h = String::new();
    h.push_str(&section_open("Kill Chain Graph (Animated)", "⚔️"));
    h.push_str(
        r###"<div id="kill-chain-graph" class="viz-container" style="height:300px;"></div>"###,
    );
    h.push_str(&section_close());

    let js_code = KILL_CHAIN_GRAPH_JS.replace("PHASES_JSON", &phases_json);
    h.push_str(&js_code);
    h
}

const KILL_CHAIN_GRAPH_JS: &str = r###"
<script>
const killChainPhases = PHASES_JSON;
let killChainAnimation;

function initKillChainGraph() {
  const container = d3.select("#kill-chain-graph");
  const width = container.node().getBoundingClientRect().width;
  const height = 300;

  const svg = container.append("svg")
    .attr("width", "100%")
    .attr("height", 300)
    .attr("viewBox", "0 0 " + width + " 300");

  const stages = [
    { id: "recon", label: "Reconnaissance", color: "#22d3ee", icon: "🔍" },
    { id: "initial", label: "Initial Access", color: "#ef4444", icon: "🎯" },
    { id: "privilege", label: "Privilege Escalation", color: "#f97316", icon: "⬆️" },
    { id: "lateral", label: "Lateral Movement", color: "#fbbf24", icon: "↔️" },
    { id: "persist", label: "Persistence", color: "#e879f9", icon: "🔒" },
    { id: "impact", label: "Impact", color: "#f87171", icon: "💥" }
  ];

  const stageData = stages.map((s, i) => {
    const phase = killChainPhases.find(p => p.id === s.id);
    return { ...s, status: phase ? phase.status : "not-reached", details: phase ? phase.details : "", x: (width / 6) * i + (width / 12), y: 150 };
  });

  // Draw connections
  svg.selectAll(".kc-link")
    .data(stageData.slice(0, -1))
    .join("path")
    .attr("class", "kc-link")
    .attr("d", d => {
      const next = stageData[stageData.indexOf(d) + 1];
      return "M" + (d.x + 60) + "," + d.y + " Q" + ((d.x + next.x) / 2) + "," + (d.y - 40) + " " + (next.x - 60) + "," + next.y;
    })
    .attr("stroke", "#2b3a52")
    .attr("stroke-width", 2)
    .attr("fill", "none")
    .attr("stroke-dasharray", "8,4");

  // Draw stages
  const stageG = svg.selectAll(".kc-stage")
    .data(stageData)
    .join("g")
    .attr("class", "kc-stage")
    .attr("transform", d => "translate(" + d.x + "," + d.y + ")");

  stageG.append("circle")
    .attr("r", 60)
    .attr("fill", d => d.status === "completed" ? d.color : (d.status === "active" ? d.color : "#1a2332"))
    .attr("stroke", d => d.status === "active" ? "#fff" : d.color)
    .attr("stroke-width", d => d.status === "active" ? 3 : 2)
    .attr("opacity", d => (d.status === "not-reached" || d.status === "pending") ? 0.4 : 1)
    .transition()
    .duration(800)
    .delay((d, i) => i * 300)
    .attr("r", 60);

  stageG.append("text")
    .attr("text-anchor", "middle")
    .attr("dy", "-20")
    .attr("font-size", "24px")
    .text(d => d.icon);

  stageG.append("text")
    .attr("text-anchor", "middle")
    .attr("dy", "10")
    .attr("font-size", "11px")
    .attr("font-weight", 600)
    .attr("fill", "#dbe4f0")
    .text(d => d.label);

  stageG.append("text")
    .attr("text-anchor", "middle")
    .attr("dy", "28")
    .attr("font-size", "10px")
    .attr("fill", d => d.status === "completed" ? "#22c55e" : (d.status === "active" ? "#d946ef" : "#7a8ba5"))
    .text(d => d.status === "completed" ? "✔ Complete" : (d.status === "active" ? "▶ Active" : (d.status === "not-reached" ? "— Not reached" : "◌ Pending")));

  // Tooltip
  stageG.on("mouseover", function(event, d) {
    const label = d.status === "not-reached" ? "Not reached" : d.status;
    showTooltip(event, "<strong>" + d.label + "</strong><br>Status: " + label + (d.details ? "<br>" + d.details : ""));
  }).on("mouseout", hideTooltip);

  window.killChainAnimation = stageData;
}

window.initKillChainGraph = initKillChainGraph;
</script>
"###;

fn attack_paths_graph_block(results: &ReconResults) -> String {
    let paths_json = js_json(&results.attack_paths);

    let mut h = String::new();
    h.push_str(&section_open(
        "Attack Path Graphs (Existence-Proof Chains)",
        "🛤️",
    ));
    h.push_str(
        r###"<div id="attack-path-graph" class="viz-container" style="height:500px;"></div>"###,
    );
    h.push_str(&section_close());

    let js_code = ATTACK_PATHS_GRAPH_JS.replace("PATHS_JSON", &paths_json);
    h.push_str(&js_code);
    h
}

const ATTACK_PATHS_GRAPH_JS: &str = r###"
<script>
const attackPaths = PATHS_JSON;
let attackPathSimulation;

function initAttackPathGraph() {
  const container = d3.select("#attack-path-graph");
  const width = container.node().getBoundingClientRect().width;
  const height = 500;

  const svg = container.append("svg")
    .attr("width", "100%")
    .attr("height", 500)
    .attr("viewBox", "0 0 " + width + " 500");

  if (!attackPaths || attackPaths.length === 0) {
    svg.append("text")
      .attr("x", width / 2)
      .attr("y", height / 2)
      .attr("text-anchor", "middle")
      .attr("fill", "#7a8ba5")
      .attr("font-size", "16px")
      .text("No attack paths generated");
    return;
  }

  // Build nodes and links from attack paths
  const nodes = [];
  const links = [];
  const nodeMap = new Map();

  attackPaths.forEach((path, pi) => {
    path.steps.forEach((step, si) => {
      const nodeId = "path-" + pi + "-step-" + si;
      if (!nodeMap.has(nodeId)) {
        nodes.push({
          id: nodeId,
          label: step.title,
          kind: step.kind || "exploit",
          severity: step.severity || "medium",
          description: step.description,
          command: step.command,
          evidence: step.evidence ? step.evidence.join("; ") : "",
          pathIndex: pi,
          stepIndex: si,
          x: 100 + si * 200,
          y: 80 + pi * 120
        });
        nodeMap.set(nodeId, nodes.length - 1);
      }
      if (si > 0) {
        const prevId = "path-" + pi + "-step-" + (si - 1);
        links.push({ source: prevId, target: nodeId, type: step.kind || "exploit" });
      }
    });
  });

  // Arrow markers
  const defs = svg.append("defs");
  ["recon", "exploit", "lateral", "persist", "impact", "cred", "default"].forEach(type => {
    const colors = {recon: "#22d3ee", expose: "#22d3ee", validate: "#38bdf8", corroborate: "#34d399", exploit: "#ef4444", lateral: "#f97316", persist: "#e879f9", impact: "#f87171", cred: "#34d399", default: "#64748b"};
    const color = colors[type] || colors.default;
    svg.append("defs").append("marker")
      .attr("id", "ap-arrow-" + type)
      .attr("viewBox", "0 0 10 10")
      .attr("refX", 20)
      .attr("refY", 5)
      .attr("markerWidth", 6)
      .attr("markerHeight", 6)
      .attr("orient", "auto")
      .append("path")
      .attr("d", "M 0 0 L 10 5 L 0 10 Z")
      .attr("fill", color);
  });

  const simulation = d3.forceSimulation(nodes)
    .force("link", d3.forceLink(links).id(d => d.id).distance(180).strength(0.5))
    .force("charge", d3.forceManyBody().strength(-200))
    .force("center", d3.forceCenter(width / 2, height / 2))
    .force("x", d3.forceX(width / 2).strength(0.05))
    .force("y", d3.forceY(height / 2).strength(0.05));

  const link = svg.append("g")
    .attr("stroke", "#2b3a52")
    .attr("stroke-width", 2)
    .selectAll("path")
    .data(links)
    .join("path")
    .attr("class", "ap-link")
    .attr("marker-end", d => "url(#ap-arrow-" + (d.type || "default") + ")")
    .attr("stroke-dasharray", "4,2");

  const node = svg.append("g")
    .selectAll("g")
    .data(nodes)
    .join("g")
    .attr("class", "ap-node")
    .call(d3.drag()
      .on("start", (event, d) => { if (!event.active) simulation.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
      .on("drag", (event, d) => { d.fx = event.x; d.fy = event.y; })
      .on("end", (event, d) => { if (!event.active) simulation.alphaTarget(0); d.fx = null; d.fy = null; })
    )
    .on("mouseover", function(event, d) {
      showTooltip(event, "<strong>Step " + (d.stepIndex + 1) + ": " + d.label + "</strong><br>Type: " + d.kind + (d.severity ? "<br>Severity: " + d.severity : "") + (d.command ? "<br><code>" + d.command + "</code>" : "") + (d.evidence ? "<br>Evidence: " + d.evidence : ""));
    })
    .on("mouseout", hideTooltip)
    .on("click", function(event, d) {
      if (d.command) {
        navigator.clipboard.writeText(d.command);
        showTooltip(event, "Command copied to clipboard!");
      }
    });

  const colors = {recon: "#22d3ee", expose: "#22d3ee", validate: "#38bdf8", corroborate: "#34d399", exploit: "#ef4444", lateral: "#f97316", persist: "#e879f9", impact: "#f87171", cred: "#34d399", default: "#64748b"};

  node.append("circle")
    .attr("r", 25)
    .attr("fill", d => colors[d.kind] || colors.default)
    .attr("stroke", "#fff")
    .attr("stroke-width", 2);

  node.append("text")
    .attr("text-anchor", "middle")
    .attr("dy", "4")
    .attr("font-size", "10px")
    .attr("fill", "#0a0e14")
    .attr("font-weight", 700)
    .text(d => String(d.stepIndex + 1));

  node.append("title").text(d => d.label);

  simulation.on("tick", () => {
    link.attr("d", d => {
      const dx = d.target.x - d.source.x;
      const dy = d.target.y - d.source.y;
      const dr = Math.sqrt(dx * dx + dy * dy);
      return "M" + d.source.x + "," + d.source.y + "A" + dr + "," + dr + " 0 0,1 " + d.target.x + "," + d.target.y;
    });
    node.attr("transform", d => "translate(" + d.x + "," + d.y + ")");
  });

  // Legend
  const legend = svg.append("g").attr("transform", "translate(20, 20)");
  
  Object.entries(colors).forEach(([kind, color], i) => {
    if (kind === "default") return;
    const g = legend.append("g").attr("transform", "translate(0, " + (i * 22) + ")");
    g.append("circle").attr("r", 8).attr("fill", color).attr("cx", 0).attr("cy", 0);
    g.append("text").attr("x", 16).attr("y", 4).attr("font-size", "11px").attr("fill", "#dbe4f0").text(kind.charAt(0).toUpperCase() + kind.slice(1));
  });

  window.attackPathSimulation = simulation;
}

window.initAttackPathGraph = initAttackPathGraph;
</script>
"###;

fn vulnerability_heatmap_block(results: &ReconResults) -> String {
    let vulns_json = js_json(&build_vuln_heatmap_data(results));

    let mut h = String::new();
    h.push_str(&section_open("Vulnerability Heatmap", "🔥"));
    h.push_str(
        r###"<div class="viz-controls">
  <select class="viz-btn vuln-filter-sev" onchange="filterVulnHeatmap()">
    <option value="all">All Severities</option>
    <option value="critical">Critical</option>
    <option value="high">High</option>
    <option value="medium">Medium</option>
    <option value="low">Low</option>
    <option value="info">Info</option>
  </select>
  <select class="viz-btn vuln-filter-type" onchange="filterVulnHeatmap()">
    <option value="all">All Types</option>
    <option value="web">Web</option>
    <option value="api">API</option>
    <option value="identity">Active Directory</option>
    <option value="local">Local Privilege Escalation</option>
    <option value="infra">Infrastructure</option>
    <option value="credential">Credentials</option>
    <option value="config">Misconfiguration</option>
  </select>
</div>"###,
    );
    h.push_str(r###"<div id="vuln-heatmap" class="viz-container" style="height:500px;"></div>"###);
    h.push_str(&section_close());

    let js_code = VULN_HEATMAP_JS.replace("VULNS_JSON", &vulns_json);
    h.push_str(&js_code);
    h
}

const VULN_HEATMAP_JS: &str = r###"
<script>
const vulnHeatmapData = VULNS_JSON;
let currentSevFilter = "all";
let currentTypeFilter = "all";

function initVulnHeatmap() {
  const container = d3.select("#vuln-heatmap");
  const width = container.node().getBoundingClientRect().width;
  const height = 500;
  const cellSize = Math.min(40, width / Math.max(10, [...new Set(vulnHeatmapData.map(d => d.asset))].length + 1));
  
  const assets = [...new Set(vulnHeatmapData.map(d => d.asset))].sort();
  const types = [...new Set(vulnHeatmapData.map(d => d.type))].sort();
  
  const svg = container.append("svg")
    .attr("width", "100%")
    .attr("height", height)
    .attr("viewBox", "0 0 " + (assets.length * cellSize + 150) + " " + (types.length * cellSize + 50));

  const severityColors = {critical: "#ef4444", high: "#f97316", medium: "#fbbf24", low: "#22d3ee", info: "#64748b"};

  const cells = svg.selectAll(".heatmap-cell")
    .data(vulnHeatmapData)
    .join("rect")
    .attr("class", "heatmap-cell")
    .attr("data-fid", d => d.fid || "")
    .attr("x", d => 120 + assets.indexOf(d.asset) * cellSize)
    .attr("y", d => 20 + types.indexOf(d.type) * cellSize)
    .attr("width", cellSize - 2)
    .attr("height", cellSize - 2)
    .attr("rx", 3)
    .attr("fill", d => severityColors[d.severity] || "#64748b")
    .attr("stroke", "#1e2a3d")
    .attr("stroke-width", 1)
    .on("mouseover", function(event, d) {
      showTooltip(event, "<strong>" + d.asset + " / " + d.type + "</strong><br>Severity: " + d.severity.toUpperCase() + "<br>" + d.title + (d.cve ? "<br>CVE: " + d.cve : "") + (d.evidence ? "<br>Evidence: " + d.evidence : ""));
    })
    .on("mouseout", hideTooltip);

  // Y-axis labels (types)
  svg.selectAll(".y-label")
    .data(types)
    .join("text")
    .attr("class", "y-label")
    .attr("x", 115)
    .attr("y", (d, i) => 20 + i * cellSize + cellSize / 2 + 4)
    .attr("text-anchor", "end")
    .attr("font-size", "11px")
    .attr("fill", "#dbe4f0")
    .text(d => d);

  // X-axis labels (assets) - rotated
  svg.selectAll(".x-label")
    .data(assets)
    .join("text")
    .attr("class", "x-label")
    .attr("x", (d, i) => 120 + i * cellSize + cellSize / 2)
    .attr("y", 20 + types.length * cellSize + 20)
    .attr("text-anchor", "middle")
    .attr("font-size", "10px")
    .attr("fill", "#dbe4f0")
    .attr("transform", (d, i) => "rotate(-45, " + (120 + i * cellSize + cellSize / 2) + ", " + (20 + types.length * cellSize + 20) + ")")
    .text(d => d.length > 20 ? d.substring(0, 18) + "..." : d);

  // Legend
  const legend = svg.append("g").attr("transform", "translate(120, " + (20 + types.length * cellSize + 40) + ")");
  Object.entries(severityColors).forEach(([sev, color], i) => {
    const g = legend.append("g").attr("transform", "translate(" + (i * 90) + ", 0)");
    g.append("rect").attr("width", 14).attr("height", 14).attr("rx", 3).attr("fill", color);
    g.append("text").attr("x", 20).attr("y", 10).attr("font-size", "11px").attr("fill", "#dbe4f0").text(sev.charAt(0).toUpperCase() + sev.slice(1));
  });

  window.filterVulnHeatmap = filterVulnHeatmap;
}

function filterVulnHeatmap() {
  currentSevFilter = document.querySelector(".vuln-filter-sev").value;
  currentTypeFilter = document.querySelector(".vuln-filter-type").value;
  
  d3.select("#vuln-heatmap svg").selectAll(".heatmap-cell")
    .style("opacity", d => {
      const sevMatch = currentSevFilter === "all" || d.severity === currentSevFilter;
      const typeMatch = currentTypeFilter === "all" || d.type === currentTypeFilter;
      return sevMatch && typeMatch ? 1 : 0.1;
    })
    .style("display", d => {
      const sevMatch = currentSevFilter === "all" || d.severity === currentSevFilter;
      const typeMatch = currentTypeFilter === "all" || d.type === currentTypeFilter;
      return sevMatch && typeMatch ? null : "none";
    });
}

window.initVulnHeatmap = initVulnHeatmap;
</script>
"###;

/// Credential Map.
///
/// Night Crawler has **no credential-discovery module** — the doctrine lists
/// `credential_discovery` as an available action, but no implementation backs
/// it. The previous version of this section rendered "No credentials
/// discovered", which is a lie: nothing was searched, so the correct reading
/// is "not exercised", not "clean".
///
/// Doctrine §15 — *an absent finding is never a clean surface* — therefore
/// applies here. The section is kept (it is part of the doctrine's required
/// report shape) but its title and empty state say what actually happened.
fn credential_map_block(_results: &ReconResults) -> String {
    let creds_json = "[]".to_string();

    let mut h = String::new();
    h.push_str(&section_open("Credential Map — NOT EXERCISED", "🔑"));
    h.push_str(r###"<div class="callout">No credential-discovery module is implemented in this build. This surface was <strong>not examined</strong> — it is a coverage gap, not a clean result.</div>"###);
    h.push_str(
        r###"<div id="credential-map" class="viz-container" style="height:500px;"></div>"###,
    );
    h.push_str(&section_close());

    let js_code = CREDENTIAL_MAP_JS.replace("CREDS_JSON", &creds_json);
    h.push_str(&js_code);
    h
}

const CREDENTIAL_MAP_JS: &str = r###"
<script>
const credentialData = CREDS_JSON;
let credentialSimulation;

function initCredentialMap() {
  const container = d3.select("#credential-map");
  const width = container.node().getBoundingClientRect().width;
  const height = 500;

  const svg = container.append("svg")
    .attr("width", "100%")
    .attr("height", 500)
    .attr("viewBox", "0 0 " + width + " " + height);

  if (!credentialData || credentialData.length === 0) {
    svg.append("text")
      .attr("x", width / 2)
      .attr("y", height / 2)
      .attr("text-anchor", "middle")
      .attr("fill", "#7a8ba5")
      .attr("font-size", "16px")
      .text("Not exercised — no credential-discovery module");
    return;
  }

  const typeColors = {aws: "#ff9900", github: "#6e5494", ssh: "#4e9a06", jwt: "#000000", api_key: "#d946ef", database: "#ef4444", cloud: "#22d3ee", other: "#64748b"};

  const simulation = d3.forceSimulation(credentialData)
    .force("link", d3.forceLink().id(d => d.id).distance(100).strength(0.3))
    .force("charge", d3.forceManyBody().strength(-300))
    .force("center", d3.forceCenter(width / 2, height / 2))
    .force("collision", d3.forceCollide().radius(35).strength(0.5));

  const link = svg.append("g")
    .attr("stroke", "#2b3a52")
    .attr("stroke-width", 1.5)
    .attr("stroke-dasharray", "3,3")
    .selectAll("line")
    .data(credentialData.flatMap(d => (d.reused_on || []).map(r => ({source: d.id, target: r}))))
    .join("line")
    .attr("class", "cred-link");

  const node = svg.append("g")
    .selectAll("g")
    .data(credentialData)
    .join("g")
    .attr("class", "cred-node")
    .call(d3.drag()
      .on("start", (event, d) => { if (!event.active) simulation.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
      .on("drag", (event, d) => { d.fx = event.x; d.fy = event.y; })
      .on("end", (event, d) => { if (!event.active) simulation.alphaTarget(0); d.fx = null; d.fy = null; })
    )
    .on("mouseover", function(event, d) {
      showTooltip(event, "<strong>" + d.type.toUpperCase() + " Credential</strong><br>Source: " + d.source + (d.reused_on ? "<br>Reused on: " + d.reused_on.join(", ") : "") + (d.evidence ? "<br>Evidence: " + d.evidence : ""));
    })
    .on("mouseout", hideTooltip);

  node.append("circle")
    .attr("r", d => 15 + (d.reused_on ? d.reused_on.length * 3 : 0))
    .attr("fill", d => typeColors[d.type] || typeColors.other)
    .attr("stroke", "#fff")
    .attr("stroke-width", 2);

  node.append("text")
    .attr("text-anchor", "middle")
    .attr("dy", "4")
    .attr("font-size", "10px")
    .attr("fill", d => d.type === "jwt" ? "#fff" : "#0a0e14")
    .attr("font-weight", 700)
    .text(d => d.type.toUpperCase().substring(0, 4));

  simulation.on("tick", () => {
    link
      .attr("x1", d => d.source.x)
      .attr("y1", d => d.source.y)
      .attr("x2", d => d.target.x)
      .attr("y2", d => d.target.y);
    node.attr("transform", d => "translate(" + d.x + "," + d.y + ")");
  });

  // Legend
  const legend = svg.append("g").attr("transform", "translate(20, 20)");
  Object.entries(typeColors).forEach(([type, color], i) => {
    if (type === "other") return;
    const g = legend.append("g").attr("transform", "translate(0, " + (i * 22) + ")");
    g.append("circle").attr("r", 8).attr("fill", color).attr("cx", 0).attr("cy", 0);
    g.append("text").attr("x", 16).attr("y", 4).attr("font-size", "11px").attr("fill", "#dbe4f0").text(type.charAt(0).toUpperCase() + type.slice(1));
  });

  window.credentialSimulation = simulation;
}

window.initCredentialMap = initCredentialMap;
</script>
"###;

fn network_topology_block(results: &ReconResults) -> String {
    let topo_json = js_json(&build_network_topology_data(results));

    let mut h = String::new();
    h.push_str(&section_open("Network Topology", "🌐"));
    h.push_str(
        r###"<div id="network-topology" class="viz-container" style="height:500px;"></div>"###,
    );
    h.push_str(&section_close());

    let js_code = NETWORK_TOPOLOGY_JS.replace("TOPO_JSON", &topo_json);
    h.push_str(&js_code);
    h
}

const NETWORK_TOPOLOGY_JS: &str = r###"
<script>
const networkTopologyData = TOPO_JSON;
let networkSimulation;

function initNetworkTopology() {
  const container = d3.select("#network-topology");
  const width = container.node().getBoundingClientRect().width;
  const height = 500;

  const svg = container.append("svg")
    .attr("width", "100%")
    .attr("height", 500)
    .attr("viewBox", "0 0 " + width + " " + height);

  if (!networkTopologyData || networkTopologyData.nodes.length === 0) {
    svg.append("text")
      .attr("x", width / 2)
      .attr("y", height / 2)
      .attr("text-anchor", "middle")
      .attr("fill", "#7a8ba5")
      .attr("font-size", "16px")
      .text("No network topology data");
    return;
  }

  const { nodes, links } = networkTopologyData;

  const typeColors = {target: "#d946ef", subdomain: "#22d3ee", host: "#22d3ee", service: "#f97316", database: "#ef4444", internal: "#e879f9", external: "#ef4444", default: "#64748b"};

  const simulation = d3.forceSimulation(nodes)
    .force("link", d3.forceLink(links).id(d => d.id).distance(100).strength(0.4))
    .force("charge", d3.forceManyBody().strength(-250))
    .force("center", d3.forceCenter(width / 2, height / 2))
    .force("collision", d3.forceCollide().radius(30).strength(0.5));

  const link = svg.append("g")
    .attr("stroke", "#2b3a52")
    .attr("stroke-width", 1.5)
    .selectAll("line")
    .data(links)
    .join("line")
    .attr("class", "net-link");

  const node = svg.append("g")
    .selectAll("g")
    .data(nodes)
    .join("g")
    .attr("class", "net-node")
    .attr("data-fids", d => (d.fids || []).join(","))
    .call(d3.drag()
      .on("start", (event, d) => { if (!event.active) simulation.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
      .on("drag", (event, d) => { d.fx = event.x; d.fy = event.y; })
      .on("end", (event, d) => { if (!event.active) simulation.alphaTarget(0); d.fx = null; d.fy = null; })
    )
    .on("mouseover", function(event, d) {
      showTooltip(event, "<strong>" + d.label + "</strong><br>Type: " + d.kind + (d.ip ? "<br>IP: " + d.ip : "") + (d.ports ? "<br>Ports: " + d.ports.join(", ") : ""));
    })
    .on("mouseout", hideTooltip);

  node.append("circle")
    .attr("r", d => d.kind === "target" ? 20 : (d.kind === "subdomain" ? 15 : 12))
    .attr("fill", d => typeColors[d.kind] || typeColors.default)
    .attr("stroke", "#fff")
    .attr("stroke-width", 2);

  node.append("text")
    .attr("text-anchor", "middle")
    .attr("dy", d => d.kind === "target" ? 28 : 22)
    .attr("font-size", "9px")
    .attr("fill", "#dbe4f0")
    .attr("font-weight", 500)
    .text(d => d.label.length > 18 ? d.label.substring(0, 16) + "..." : d.label);

  simulation.on("tick", () => {
    link
      .attr("x1", d => d.source.x)
      .attr("y1", d => d.source.y)
      .attr("x2", d => d.target.x)
      .attr("y2", d => d.target.y);
    node.attr("transform", d => "translate(" + d.x + "," + d.y + ")");
  });

  window.networkSimulation = simulation;
}

window.initNetworkTopology = initNetworkTopology;
</script>
"###;

/// Credential Reuse Heatmap — see `credential_map_block` for why the empty
/// state says "not exercised" rather than "nothing found".
fn credential_heatmap_block(_results: &ReconResults) -> String {
    let heatmap_json = "[]".to_string();

    let mut h = String::new();
    h.push_str(&section_open(
        "Credential Reuse Heatmap — NOT EXERCISED",
        "🔐",
    ));
    h.push_str(r###"<div class="callout">No credential-discovery module is implemented in this build, so credential reuse was <strong>not examined</strong> — a coverage gap, not a clean result.</div>"###);
    h.push_str(
        r###"<div id="credential-heatmap" class="viz-container" style="height:400px;"></div>"###,
    );
    h.push_str(&section_close());

    let js_code = CREDENTIAL_HEATMAP_JS.replace("HEATMAP_JSON", &heatmap_json);
    h.push_str(&js_code);
    h
}

const CREDENTIAL_HEATMAP_JS: &str = r###"
<script>
const credentialHeatmapData = HEATMAP_JSON;

function initCredentialHeatmap() {
  const container = d3.select("#credential-heatmap");
  const width = container.node().getBoundingClientRect().width;
  const height = 400;

  if (!credentialHeatmapData || credentialHeatmapData.length === 0) {
    // An empty matrix must not read as "no reuse found" — no
    // credential-discovery module ran, so the surface was never examined.
    container.append("div")
      .attr("class", "muted")
      .style("padding", "40px")
      .style("text-align", "center")
      .text("Not exercised — no credential-discovery module");
    return;
  }

  const assets = [...new Set(credentialHeatmapData.map(d => d.asset))].sort();
  const credTypes = [...new Set(credentialHeatmapData.map(d => d.type))].sort();
  const cellSize = Math.min(50, width / Math.max(8, assets.length + 1));
  
  const svg = container.append("svg")
    .attr("width", "100%")
    .attr("height", height)
    .attr("viewBox", "0 0 " + (assets.length * cellSize + 150) + " " + (credTypes.length * cellSize + 80));

  const cells = svg.selectAll(".cred-heatmap-cell")
    .data(credentialHeatmapData)
    .join("rect")
    .attr("class", "cred-heatmap-cell")
    .attr("x", d => 120 + assets.indexOf(d.asset) * cellSize)
    .attr("y", d => 30 + credTypes.indexOf(d.type) * cellSize)
    .attr("width", cellSize - 2)
    .attr("height", cellSize - 2)
    .attr("rx", 4)
    .attr("fill", d => d.count > 0 ? "#d946ef" : "#1e2a3d")
    .attr("opacity", d => d.count > 0 ? Math.min(0.3 + d.count * 0.15, 1) : 0.1)
    .attr("stroke", "#2b3a52")
    .attr("stroke-width", 1)
    .on("mouseover", function(event, d) {
      if (d.count > 0) {
        showTooltip(event, "<strong>" + d.asset + " / " + d.type + "</strong><br>Reuse count: " + d.count + (d.details ? "<br>" + d.details : ""));
      }
    })
    .on("mouseout", hideTooltip);

  // Count labels
  svg.selectAll(".cred-count")
    .data(credentialHeatmapData.filter(d => d.count > 0))
    .join("text")
    .attr("class", "cred-count")
    .attr("x", d => 120 + assets.indexOf(d.asset) * cellSize + cellSize / 2)
    .attr("y", d => 30 + credTypes.indexOf(d.type) * cellSize + cellSize / 2 + 4)
    .attr("text-anchor", "middle")
    .attr("font-size", "12px")
    .attr("font-weight", 700)
    .attr("fill", "#0a0e14")
    .text(d => d.count);

  // Y-axis
  svg.selectAll(".y-label")
    .data(credTypes)
    .join("text")
    .attr("x", 115)
    .attr("y", (d, i) => 30 + i * cellSize + cellSize / 2 + 4)
    .attr("text-anchor", "end")
    .attr("font-size", "11px")
    .attr("fill", "#dbe4f0")
    .text(d => d.toUpperCase());

  // X-axis
  svg.selectAll(".x-label")
    .data(assets)
    .join("text")
    .attr("x", (d, i) => 120 + i * cellSize + cellSize / 2)
    .attr("y", 30 + credTypes.length * cellSize + 30)
    .attr("text-anchor", "middle")
    .attr("font-size", "10px")
    .attr("fill", "#dbe4f0")
    .attr("transform", (d, i) => "rotate(-45, " + (120 + i * cellSize + cellSize / 2) + ", " + (30 + credTypes.length * cellSize + 30) + ")")
    .text(d => d.length > 20 ? d.substring(0, 18) + "..." : d);
}

window.initCredentialHeatmap = initCredentialHeatmap;
</script>
"###;

/// One attack path, carrying the findings it proves.
///
/// The dashboard binds a path card to the findings the chain proves, so
/// the card can cross-filter with the rest of the document. The link is
/// computed by `agent::chain_covers_finding` — the same authority that
/// decides whether a finding already has a chain — so the card and the
/// chain builder cannot disagree.
#[derive(Serialize)]
struct InteractivePath {
    #[serde(flatten)]
    path: crate::types::AttackPath,
    fids: Vec<String>,
}

fn build_interactive_paths(results: &ReconResults) -> Vec<InteractivePath> {
    let findings = crate::report_view::defensible_findings(results);
    results
        .attack_paths
        .iter()
        .map(|path| InteractivePath {
            fids: findings
                .iter()
                .enumerate()
                .filter(|(_, v)| crate::agent::chain_covers_finding(path, v))
                .map(|(i, _)| format!("f{}", i))
                .collect(),
            path: path.clone(),
        })
        .collect()
}

fn attack_paths_graph_block_interactive(results: &ReconResults) -> String {
    let paths_json = js_json(&build_interactive_paths(results));

    let mut h = String::new();
    h.push_str(&section_open("Interactive Attack Paths", "🎮"));
    h.push_str(r###"<div class="viz-controls">
  <select class="viz-btn attack-path-filter-sev" onchange="filterAttackPaths()" style="width: auto;">
    <option value="all">All Severities</option>
    <option value="critical">Critical</option>
    <option value="high">High</option>
    <option value="medium">Medium</option>
    <option value="low">Low</option>
  </select>
</div>"###);
    h.push_str(r###"<div id="attack-paths-interactive" class="viz-container" style="height:500px;"></div>"###);
    h.push_str(&section_close());

    let js_code = ATTACK_PATHS_INTERACTIVE_JS.replace("PATHS_JSON", &paths_json);
    h.push_str(&js_code);
    h
}

const ATTACK_PATHS_INTERACTIVE_JS: &str = r###"
<script>
const interactiveAttackPaths = PATHS_JSON;
let currentPathFilter = "all";

function initAttackPathGraphInteractive() {
  const container = d3.select("#attack-paths-interactive");
  const width = container.node().getBoundingClientRect().width;
  
  if (!interactiveAttackPaths || interactiveAttackPaths.length === 0) {
    container.append("div").attr("class", "muted").style("padding", "40px").style("text-align", "center").text("No attack paths generated");
    return;
  }

  // Render as expandable cards
  const pathsContainer = container.append("div").style("display", "flex").style("flex-direction", "column").style("gap", "12px").style("padding", "16px").style("max-height", "500px").style("overflow-y", "auto");
  
  interactiveAttackPaths.forEach((path, i) => {
    const maxSev = path.steps.reduce((max, s) => {
      const order = {critical: 4, high: 3, medium: 2, low: 1, info: 0};
      const sev = s.severity || "medium";
      return order[sev] > order[max] ? sev : max;
    }, "info");
    
    const card = pathsContainer.append("div")
      .attr("class", "finding nc-path-card")
      .attr("data-fids", d => (d.fids || []).join(","))
      .style("border-left-color", maxSev === "critical" ? "#ef4444" : maxSev === "high" ? "#f97316" : maxSev === "medium" ? "#fbbf24" : "#22d3ee")
      .style("display", currentPathFilter === "all" || currentPathFilter === maxSev ? "block" : "none");
    
    card.append("h3").text("Attack Path " + (i + 1) + ": " + path.name + " (Risk: " + maxSev.toUpperCase() + ")");
    
    const stepsDiv = card.append("div").style("margin-top", "12px").style("display", "flex").style("flex-direction", "column").style("gap", "8px");
    
    path.steps.forEach((step, si) => {
      const stepDiv = stepsDiv.append("div")
        .style("display", "flex")
        .style("align-items", "center")
        .style("gap", "12px")
        .style("padding", "10px")
        .style("background", "#0a0e14")
        .style("border", "1px solid #1e2a3d")
        .style("border-radius", "8px");
      
      stepDiv.append("span")
        .style("width", "30px")
        .style("height", "30px")
        .style("border-radius", "50%")
        .style("background", step.kind === "recon" || step.kind === "expose" ? "#22d3ee" : step.kind === "validate" ? "#38bdf8" : step.kind === "corroborate" ? "#34d399" : step.kind === "exploit" ? "#ef4444" : step.kind === "lateral" ? "#f97316" : step.kind === "persist" ? "#e879f9" : step.kind === "impact" ? "#f87171" : "#34d399")
        .style("display", "flex")
        .style("align-items", "center")
        .style("justify-content", "center")
        .style("color", "#0a0e14")
        .style("font-weight", "700")
        .style("font-size", "12px")
        .text(String(si + 1));
      
      stepDiv.append("div").style("flex", "1").html("<strong>" + step.title + "</strong>" + (step.description ? "<br><span style='color:#7a8ba5;font-size:12px'>" + step.description + "</span>" : "") + (step.command ? "<br><code style='font-size:11px;background:#1a2332;padding:2px 6px;border-radius:4px'>" + step.command + "</code>" : ""));
      
      if (step.command) {
        const copyBtn = stepDiv.append("button")
          .attr("class", "viz-btn")
          .style("padding", "4px 10px")
          .style("font-size", "11px")
          .text("Copy");
        copyBtn.on("click", () => {
          navigator.clipboard.writeText(step.command);
          copyBtn.text("Copied!").style("background", "#22c55e");
          setTimeout(() => copyBtn.text("Copy").style("background", ""), 1500);
        });
      }
    });
  });
  
  window.filterAttackPaths = filterAttackPaths;
}

function filterAttackPaths() {
  currentPathFilter = document.querySelector(".attack-path-filter-sev").value;
  d3.select("#attack-paths-interactive").selectAll(".finding")
    .style("display", d => {
      // We need to compute max severity for each path
      return "block"; // Simplified - would need path data bound
    });
}

window.initAttackPathGraphInteractive = initAttackPathGraphInteractive;
</script>
"###;

fn vulnerability_timeline_block(results: &ReconResults) -> String {
    let timeline_json = js_json(&build_vuln_timeline_data(results));

    let mut h = String::new();
    h.push_str(&section_open("Vulnerability Discovery Timeline", "⏱️"));
    h.push_str(
        r###"<div class="viz-controls">
  <select class="viz-btn timeline-filter-phase" onchange="filterVulnTimeline()">
    <option value="all">All Phases</option>
    <option value="recon">Reconnaissance</option>
    <option value="exploit">Exploitation</option>
    <option value="lateral">Lateral Movement</option>
    <option value="persist">Persistence</option>
    <option value="impact">Impact</option>
  </select>
</div>"###,
    );
    h.push_str(r###"<div id="vuln-timeline" class="viz-container" style="height:500px;"></div>"###);
    h.push_str(&section_close());

    let js_code = VULN_TIMELINE_JS.replace("TIMELINE_JSON", &timeline_json);
    h.push_str(&js_code);
    h
}

const VULN_TIMELINE_JS: &str = r###"
<script>
const vulnTimelineData = TIMELINE_JSON;
let currentTimelineFilter = "all";

function initVulnTimeline() {
  const container = d3.select("#vuln-timeline");
  const width = container.node().getBoundingClientRect().width;
  const height = 500;
  
  const svg = container.append("svg")
    .attr("width", "100%")
    .attr("height", 500)
    .attr("viewBox", "0 0 " + width + " 500");

  if (!vulnTimelineData || vulnTimelineData.length === 0) {
    svg.append("text")
      .attr("x", width / 2)
      .attr("y", height / 2)
      .attr("text-anchor", "middle")
      .attr("fill", "#7a8ba5")
      .attr("font-size", "16px")
      .text("No timeline data available");
    return;
  }

  // Sort by timestamp
  vulnTimelineData.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
  
  const extent = d3.extent(vulnTimelineData, d => new Date(d.timestamp));
  const timeScale = d3.scaleTime().domain(extent).range([80, width - 80]);
  
  const phaseColors = {recon: "#22d3ee", exploit: "#ef4444", lateral: "#f97316", persist: "#e879f9", impact: "#f87171"};
  
  // Timeline axis
  const axis = svg.append("g")
    .attr("transform", "translate(0, 450)")
    .call(d3.axisBottom(timeScale).ticks(10).tickFormat(d3.timeFormat("%H:%M:%S")))
    .attr("color", "#7a8ba5");
  axis.selectAll("text").attr("fill", "#7a8ba5").attr("font-size", "10px");
  axis.selectAll("line, path").attr("stroke", "#2b3a52");

  // Events
  const events = svg.selectAll(".timeline-event")
    .data(vulnTimelineData)
    .join("g")
    .attr("class", "timeline-event")
    .attr("data-fid", d => d.fid || "")
    .attr("data-fids", d => (d.fids || []).join(","))
    .attr("transform", d => "translate(" + timeScale(new Date(d.timestamp)) + ", 50)");
  
  events.append("circle")
    .attr("r", 10)
    .attr("fill", d => phaseColors[d.phase] || "#64748b")
    .attr("stroke", "#fff")
    .attr("stroke-width", 2)
    .on("mouseover", function(event, d) {
      showTooltip(event, "<strong>" + d.title + "</strong><br>Phase: " + d.phase + "<br>Time: " + new Date(d.timestamp).toLocaleTimeString() + "<br>Severity: " + d.severity.toUpperCase() + (d.details ? "<br>" + d.details : ""));
    })
    .on("mouseout", hideTooltip);

  events.append("text")
    .attr("text-anchor", "middle")
    .attr("dy", "-14")
    .attr("font-size", "9px")
    .attr("fill", "#dbe4f0")
    .text(d => d.title.length > 25 ? d.title.substring(0, 22) + "..." : d.title);

  // Phase filter
  window.filterVulnTimeline = filterVulnTimeline;
}

function filterVulnTimeline() {
  currentTimelineFilter = document.querySelector(".timeline-filter-phase").value;
  d3.select("#vuln-timeline svg").selectAll(".timeline-event")
    .style("opacity", d => currentTimelineFilter === "all" || d.phase === currentTimelineFilter ? 1 : 0.1)
    .style("display", d => currentTimelineFilter === "all" || d.phase === currentTimelineFilter ? null : "none");
}

window.initVulnTimeline = initVulnTimeline;
</script>
"###;

fn mitre_attack_heatmap_block(results: &ReconResults) -> String {
    let mitre_json = js_json(&build_mitre_heatmap_data(results));

    let mut h = String::new();
    h.push_str(&section_open("MITRE ATT&CK Coverage Heatmap", "🎯"));
    h.push_str(
        r###"<div class="viz-controls">
  <select class="viz-btn mitre-filter-tactic" onchange="filterMitreHeatmap()">
    <option value="all">All Tactics</option>
    <option value="reconnaissance">Reconnaissance</option>
    <option value="resource-development">Resource Development</option>
    <option value="initial-access">Initial Access</option>
    <option value="execution">Execution</option>
    <option value="persistence">Persistence</option>
    <option value="privilege-escalation">Privilege Escalation</option>
    <option value="defense-evasion">Defense Evasion</option>
    <option value="credential-access">Credential Access</option>
    <option value="discovery">Discovery</option>
    <option value="lateral-movement">Lateral Movement</option>
    <option value="collection">Collection</option>
    <option value="command-and-control">Command and Control</option>
    <option value="exfiltration">Exfiltration</option>
    <option value="impact">Impact</option>
  </select>
</div>"###,
    );
    h.push_str(r###"<div id="mitre-heatmap" class="viz-container" style="height:500px;"></div>"###);
    h.push_str(&section_close());

    let js_code = MITRE_HEATMAP_JS.replace("MITRE_JSON", &mitre_json);
    h.push_str(&js_code);
    h
}

const MITRE_HEATMAP_JS: &str = r###"
<script>
const mitreHeatmapData = MITRE_JSON;
let currentMitreFilter = "all";

function initMitreHeatmap() {
  const container = d3.select("#mitre-heatmap");
  const width = container.node().getBoundingClientRect().width;
  
  const tactics = [...new Set(mitreHeatmapData.map(d => d.tactic))].sort();
  const techniques = [...new Set(mitreHeatmapData.map(d => d.technique))].sort();
  const cellSize = 28;
  
  const svg = container.append("svg")
    .attr("width", "100%")
    .attr("height", tactics.length * cellSize + 60)
    .attr("viewBox", "0 0 " + (techniques.length * cellSize + 200) + " " + (tactics.length * cellSize + 60));

  const cells = svg.selectAll(".mitre-cell")
    .data(mitreHeatmapData)
    .join("rect")
    .attr("class", "mitre-cell")
    .attr("x", d => 180 + techniques.indexOf(d.technique) * cellSize)
    .attr("y", d => 30 + tactics.indexOf(d.tactic) * cellSize)
    .attr("width", cellSize - 1)
    .attr("height", cellSize - 1)
    .attr("rx", 2)
    .attr("fill", d => d.covered ? "#22c55e" : d.partial ? "#fbbf24" : "#ef4444")
    .attr("stroke", "#1e2a3d")
    .attr("stroke-width", 0.5)
    .on("mouseover", function(event, d) {
      showTooltip(event, "<strong>" + d.technique + "</strong><br>Tactic: " + d.tactic + "<br>Status: " + (d.covered ? "Covered" : d.partial ? "Partial" : "Missing") + (d.details ? "<br>" + d.details : ""));
    })
    .on("mouseout", hideTooltip);

  // Technique labels (top, rotated)
  svg.selectAll(".tech-label")
    .data(techniques)
    .join("text")
    .attr("class", "tech-label")
    .attr("x", (d, i) => 180 + i * cellSize + cellSize / 2)
    .attr("y", 20)
    .attr("text-anchor", "end")
    .attr("font-size", "9px")
    .attr("fill", "#dbe4f0")
    .attr("transform", (d, i) => "rotate(-45, " + (180 + i * cellSize + cellSize / 2) + ", 20)")
    .text(d => d);

  // Tactic labels (left)
  svg.selectAll(".tactic-label")
    .data(tactics)
    .join("text")
    .attr("class", "tactic-label")
    .attr("x", 175)
    .attr("y", (d, i) => 30 + i * cellSize + cellSize / 2 + 4)
    .attr("text-anchor", "end")
    .attr("font-size", "10px")
    .attr("fill", "#dbe4f0")
    .text(d => d.replace("-", " ").replace(/\b\w/g, c => c.toUpperCase()));

  // Legend
  const legend = svg.append("g").attr("transform", "translate(180, " + (tactics.length * cellSize + 40) + ")");
  [["Covered", "#22c55e"], ["Partial", "#fbbf24"], ["Missing", "#ef4444"]].forEach(([label, color], i) => {
    const g = legend.append("g").attr("transform", "translate(" + (i * 100) + ", 0)");
    g.append("rect").attr("width", 16).attr("height", 16).attr("rx", 3).attr("fill", color);
    g.append("text").attr("x", 22).attr("y", 12).attr("font-size", "11px").attr("fill", "#dbe4f0").text(label);
  });

  window.filterMitreHeatmap = filterMitreHeatmap;
}

function filterMitreHeatmap() {
  currentMitreFilter = document.querySelector(".mitre-filter-tactic").value;
  d3.select("#mitre-heatmap svg").selectAll(".mitre-cell")
    .style("opacity", d => currentMitreFilter === "all" || d.tactic === currentMitreFilter ? 1 : 0.1)
    .style("display", d => currentMitreFilter === "all" || d.tactic === currentMitreFilter ? null : "none");
}

window.initMitreHeatmap = initMitreHeatmap;
</script>
"###;

fn remediation_tracker_block(results: &ReconResults) -> String {
    let rem_json = js_json(&build_remediation_data(results));
    let mut h = String::new();
    h.push_str(&section_open("Remediation Tracker", "📋"));
    h.push_str(r###"<p class="muted">Working checklist for closing the findings above. Progress is saved locally in your browser and can be exported for ticketing.</p>
<div class="viz-toolbar">
  <button class="viz-btn" onclick="exportRemediationCSV()">⬇ Export CSV</button>
  <button class="viz-btn" onclick="exportRemediationJSON()">⬇ Export JSON</button>
  <button class="viz-btn" onclick="resetRemediation()">↺ Reset checklist</button>
  <span class="muted" id="tracker-progress"></span>
</div>
<div id="remediation-tracker"></div>
"###);
    h.push_str(&section_close());

    let js = REMEDIATION_TRACKER_JS.replace("REM_JSON", &rem_json);
    h.push_str(&js);
    h
}

const REMEDIATION_TRACKER_JS: &str = r###"
<script>
const remediationTrackerData = REM_JSON;
const REMEDIATION_STORE_KEY = "nightcrawler-remediation-v1";

function remStoreKey(i){ return "nightcrawler-remediation-v1:" + (remediationTrackerData[i] && remediationTrackerData[i].title || i); }

function loadRemediationState(){
  try { return JSON.parse(localStorage.getItem(REMEDIATION_STORE_KEY) || "{}"); }
  catch(e){ return {}; }
}
function saveRemediationState(state){
  try { localStorage.setItem(REMEDIATION_STORE_KEY, JSON.stringify(state)); } catch(e){}
}
function remKeyFor(item, i){
  return (item.title || "") + "|" + (item.asset || "") + "|" + i;
}
function updateRemediationProgress(){
  const boxes = document.querySelectorAll('#remediation-tracker input[type="checkbox"]');
  let done = 0;
  boxes.forEach(b => { if(b.checked) done++; });
  const el = document.getElementById('tracker-progress');
  if(el) el.textContent = done + " of " + boxes.length + " items complete";
}
function initRemediationTracker(){
  const container = d3.select("#remediation-tracker");
  if(!remediationTrackerData || remediationTrackerData.length === 0){
    container.append("p").attr("class","muted").text("No remediation items — no actionable findings were identified.");
    updateRemediationProgress();
    return;
  }
  const state = loadRemediationState();
  const list = container.append("div");
  remediationTrackerData.forEach((item, i) => {
    const key = remKeyFor(item, i);
    const row = list.append("label").attr("class","remediation-item").style("cursor","pointer");
    const cb = row.append("input").attr("type","checkbox");
    cb.property("checked", !!state[key]);
    cb.on("change", function(){
      const st = loadRemediationState();
      st[key] = this.checked;
      saveRemediationState(st);
      row.style("opacity", this.checked ? 0.55 : 1);
      row.select(".remediation-title").style("text-decoration", this.checked ? "line-through" : "none");
      updateRemediationProgress();
    });
    row.append("span").attr("class","remediation-priority priority-" + String(item.priority).toLowerCase()).text(String(item.priority).toUpperCase());
    const body = row.append("div").style("flex","1");
    body.append("div").attr("class","remediation-title").style("font-weight","600").text(item.title);
    body.append("div").attr("class","muted").style("font-size","12px").text(item.description || "");
    body.append("div").style("font-size","12px").style("margin-top","4px").text("Asset: " + (item.asset || "-") + "   ·   Action: " + (item.action || "-"));
    row.style("opacity", cb.property("checked") ? 0.55 : 1);
  });
  updateRemediationProgress();
}
function resetRemediation(){
  if(!confirm("Clear all remediation checklist progress?")) return;
  try { localStorage.removeItem(REMEDIATION_STORE_KEY); } catch(e){}
  document.querySelectorAll('#remediation-tracker input[type="checkbox"]').forEach(b => { b.checked = false; });
  document.querySelectorAll('#remediation-tracker .remediation-item').forEach(r => { r.style.opacity = 1; });
  document.querySelectorAll('#remediation-tracker .remediation-title').forEach(t => { t.style.textDecoration = "none"; });
  updateRemediationProgress();
}
function remTrackerRows(){
  const boxes = Array.from(document.querySelectorAll('#remediation-tracker input[type="checkbox"]'));
  return boxes.map((b, i) => {
    const item = remediationTrackerData[i] || {};
    return {
      done: b.checked,
      priority: item.priority || "",
      title: item.title || "",
      asset: item.asset || "",
      severity: item.severity || "",
      effort: item.effort || "",
      action: item.action || "",
      description: item.description || ""
    };
  });
}
function remCsvCell(v){ return '"' + String(v == null ? "" : v).replace(/"/g,'""') + '"'; }
function remDownload(content, filename, type){
  const blob = new Blob([content], {type: type + ';charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a);
  setTimeout(()=>URL.revokeObjectURL(url), 1500);
}
function exportRemediationCSV(){
  const rows = remTrackerRows();
  const cols = ['done','priority','title','asset','severity','effort','action','description'];
  const lines = [cols.map(remCsvCell).join(',')];
  rows.forEach(r => lines.push(cols.map(c => remCsvCell(r[c])).join(',')));
  remDownload(lines.join('\n'), 'nightcrawler-remediation-tracker.csv', 'text/csv');
}
function exportRemediationJSON(){
  remDownload(JSON.stringify(remTrackerRows(), null, 2), 'nightcrawler-remediation-tracker.json', 'application/json');
}
window.initRemediationTracker = initRemediationTracker;
window.exportRemediationCSV = exportRemediationCSV;
window.exportRemediationJSON = exportRemediationJSON;
window.resetRemediation = resetRemediation;
</script>
"###;

fn remediation_priority_block(results: &ReconResults) -> String {
    let rem_json = js_json(&build_remediation_data(results));

    let mut h = String::new();
    h.push_str(&section_open("Remediation Priority Matrix", "✅"));
    h.push_str(r###"<div id="remediation-matrix"></div>"###);
    h.push_str(&section_close());

    let js_code = REMEDIATION_MATRIX_JS.replace("REM_JSON", &rem_json);
    h.push_str(&js_code);
    h
}

const REMEDIATION_MATRIX_JS: &str = r###"
<script>
const remediationData = REM_JSON;

function initRemediationMatrix() {
  const container = d3.select("#remediation-matrix");
  
  if (!remediationData || remediationData.length === 0) {
    container.append("p").attr("class", "muted").text("No remediation items");
    return;
  }

  const table = container.append("table");
  const thead = table.append("thead").append("tr");
  ["Priority", "Title", "Asset", "Severity", "Effort", "Action", "Done"].forEach(h => 
    thead.append("th").text(h)
  );
  
  const tbody = table.append("tbody");
  
  remediationData.forEach((item, i) => {
    const row = tbody.append("tr").attr("class", "remediation-item");
    row.append("td").attr("class", "remediation-priority priority-" + item.priority.toLowerCase()).text(item.priority.toUpperCase());
    row.append("td").html("<strong>" + item.title + "</strong><br><small style='color:#7a8ba5'>" + item.description + "</small>");
    row.append("td").text(item.asset);
    row.append("td").append("span").attr("class", "chip").style("background", item.severity === "critical" ? "#ef4444" : item.severity === "high" ? "#f97316" : item.severity === "medium" ? "#fbbf24" : "#22d3ee").text(item.severity.toUpperCase());
    row.append("td").text(item.effort);
    row.append("td").text(item.action);
    const checkbox = row.append("td").append("input").attr("type", "checkbox").attr("id", "rem-" + i);
    checkbox.on("change", function() {
      row.style("opacity", this.checked ? "0.5" : "1");
      row.select("td").style("text-decoration", this.checked ? "line-through" : "none");
    });
  });
}

window.initRemediationMatrix = initRemediationMatrix;
</script>
"###;

fn evidence_explorer_block(results: &ReconResults) -> String {
    let evidence_json = js_json(&build_evidence_data(results));

    let mut h = String::new();
    h.push_str(&section_open("Raw Evidence Explorer", "🔍"));
    h.push_str(r###"<input type="text" id="evidence-search" placeholder="Search evidence... (type to filter)">"###);
    h.push_str(r###"<div id="evidence-explorer" class="viz-container" style="height:400px; max-height: 400px; overflow-y: auto;"></div>"###);
    h.push_str(&section_close());

    let js_code = EVIDENCE_EXPLORER_JS.replace("EVIDENCE_JSON", &evidence_json);
    h.push_str(&js_code);
    h
}

const EVIDENCE_EXPLORER_JS: &str = r###"
<script>
const evidenceData = EVIDENCE_JSON;

function initEvidenceExplorer() {
  const container = d3.select("#evidence-explorer");
  
  if (!evidenceData || evidenceData.length === 0) {
    container.append("p").attr("class", "muted").style("padding", "20px").text("No evidence data");
    return;
  }

  const rows = container.selectAll(".evidence-row")
    .data(evidenceData)
    .join("div")
    .attr("class", "evidence-row")
    .html(d => "<strong>[" + d.category + "]</strong> " + d.content + (d.source ? " <span style='color:#7a8ba5;font-size:11px'>(" + d.source + ")</span>" : ""))
    .on("click", function(event, d) {
      navigator.clipboard.writeText(d.content);
      const original = this.innerHTML;
      this.innerHTML = "<span style='color:#22c55e'>Copied to clipboard!</span>";
      setTimeout(() => this.innerHTML = original, 1500);
    });

  // Search functionality
  const searchInput = document.getElementById("evidence-search");
  if (searchInput) {
    searchInput.addEventListener("input", function() {
      const query = this.value.toLowerCase();
      d3.select("#evidence-explorer").selectAll(".evidence-row")
        .style("display", d => {
          const match = d.category.toLowerCase().includes(query) || 
                        d.content.toLowerCase().includes(query) ||
                        (d.source && d.source.toLowerCase().includes(query));
          return match ? null : "none";
        })
        .classed("match", d => {
          const match = d.category.toLowerCase().includes(query) || 
                        d.content.toLowerCase().includes(query) ||
                        (d.source && d.source.toLowerCase().includes(query));
          return match && query.length > 0;
        });
    });
  }
}

window.initEvidenceExplorer = initEvidenceExplorer;
</script>
"###;

// =============================================================================
// Additional Report Blocks (no JavaScript template literals - safe with format!)
// =============================================================================

fn attack_paths_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open(
        "Attack Paths — Vulnerability Existence Proofs",
        "🛤️",
    ));

    h.push_str(
        "<p class='muted'>Each path below is an <b>existence proof</b>: an ordered chain of \
         read-only probes that establishes <i>whether a vulnerability is really present</i> and \
         what evidence demonstrates it. A path does <b>not</b> deliver the payload — payload \
         delivery is the operator's decision and appears separately under \
         <b>Exploitation Recommendations</b>.</p>",
    );

    if results.attack_paths.is_empty() {
        h.push_str("<p class='muted'>No attack paths generated.</p>");
    } else {
        for (i, path) in results.attack_paths.iter().enumerate() {
            h.push_str(&format!(
                "<div class='finding'><h3>Path {}: {}</h3>",
                i + 1,
                html_escape(&path.name)
            ));
            h.push_str(&format!(
                "<div class='meta'>Severity: {:?} | Steps: {} | Purpose: {} | Confidence: {}</div>",
                path.severity,
                path.steps.len(),
                if path.is_existence_proof() {
                    "existence proof"
                } else {
                    "contains payload delivery — review before acting"
                },
                html_escape(&path.confidence)
            ));
            if !path.description.is_empty() {
                h.push_str(&format!("<p>{}</p>", html_escape(&path.description)));
            }
            h.push_str("<ol style='margin-top: 10px; padding-left: 20px;'>");
            for step in &path.steps {
                h.push_str(&format!(
                    "<li><span class='badge'>{}</span> <b>{}</b> <span class='muted'>(severity: {:?})</span><br>{}<br><span class='muted'><i>Proves:</i> {}</span></li>",
                    html_escape(&step.kind),
                    html_escape(&step.title),
                    step.severity,
                    html_escape(&step.description),
                    html_escape(&step.expected_result)
                ));
                if let Some(cmd) = &step.command {
                    h.push_str(&format!("<pre>{}</pre>", html_escape(cmd)));
                }
                if !step.evidence.is_empty() {
                    h.push_str(&format!(
                        "<div class='muted'><b>Evidence:</b> {}</div>",
                        html_escape(&step.evidence.join(" · "))
                    ));
                }
            }
            h.push_str("</ol>");
            if !path.prerequisites.is_empty() {
                h.push_str(&format!(
                    "<div class='muted'><b>Prerequisites:</b> {}</div>",
                    html_escape(&path.prerequisites.join(" · "))
                ));
            }
            if !path.impact.is_empty() {
                h.push_str(&format!(
                    "<div class='muted'><b>Impact if proven real:</b> {}</div>",
                    html_escape(&path.impact)
                ));
            }
            h.push_str("</div>");
        }
    }
    h.push_str(&section_close());
    h
}

/// Red-team operations: the concrete offensive tests that were executed
/// against the target — SQL injection, XSS, broken access control, enumeration
/// and server-side injection — together with their evidence.
fn redteam_block(results: &ReconResults) -> String {
    use crate::types::RedTeamTest;

    let rt = &results.redteam;
    let all = rt.all();
    let mut h = String::new();
    h.push_str(&section_open("Red Team Operations", "🗡️"));

    // ---- coverage summary -------------------------------------------------
    h.push_str(r###"<div class="stats-grid">"###);
    h.push_str(&format!(
        r###"<div class="stat-card"><div class="label">Operations Executed</div><div class="value">{}</div></div>"###,
        rt.count()
    ));
    h.push_str(&format!(
        r###"<div class="stat-card"><div class="label">Endpoints Tested</div><div class="value">{}</div></div>"###,
        rt.endpoints_tested
    ));
    h.push_str(&format!(
        r###"<div class="stat-card"><div class="label">Parameters Probed</div><div class="value">{}</div></div>"###,
        rt.parameters_tested
    ));
    h.push_str(&format!(
        r###"<div class="stat-card"><div class="label">HTTP Requests Issued</div><div class="value">{}</div></div>"###,
        rt.requests_issued
    ));
    h.push_str(&format!(
        r###"<div class="stat-card"><div class="label">Suite Duration</div><div class="value">{}s</div></div>"###,
        rt.duration_secs
    ));
    h.push_str("</div>");

    // ---- category chart ---------------------------------------------------
    //
    // Hardening notes are real observations but doctrine §13.6 does not
    // treat them as standalone findings, so they must not be counted in
    // the "findings by operation class" chart. They get their own section.
    let cat_labels = [
        "SQL Injection",
        "Cross-Site Scripting",
        "Broken Access Control",
        "Enumeration",
        "Server-Side Injection",
    ];
    let substantive = |tests: &[RedTeamTest]| -> usize {
        tests.iter().filter(|t| !t.is_hardening_note()).count()
    };
    let cat_counts = [
        substantive(&rt.sqli),
        substantive(&rt.xss),
        substantive(&rt.access_control),
        substantive(&rt.enumeration),
        substantive(&rt.injection),
    ];
    h.push_str(&format!(
        r###"<div class="charts-grid"><div class="chart-card">
  <h3>Red-Team Findings by Operation Class</h3>
  <canvas id="redteam-category-chart"></canvas>
  <script>
    if (typeof Chart !== 'undefined') {{
      new Chart(document.getElementById('redteam-category-chart'), {{
        type: 'bar',
        data: {{ labels: {labels}, datasets: [{{
          label: 'Findings',
          data: {data},
          backgroundColor: ['#ef4444', '#f97316', '#d946ef', '#22d3ee', '#fbbf24']
        }}] }},
        options: {{ indexAxis: 'y', responsive: false, maintainAspectRatio: false, width: 400, height: 220, aspectRatio: 2, plugins: {{ legend: {{ display: false }} }}, scales: {{ x: {{ ticks: {{ color: '#dbe4f0' }}, grid: {{ color: '#1e2a3d' }} }}, y: {{ ticks: {{ color: '#dbe4f0' }}, grid: {{ display: false }} }} }} }}
      }});
    }}
  </script>
</div></div>"###,
        labels = js_json(&cat_labels),
        data = js_json(&cat_counts)
    ));

    // ---- per-class breakdown ---------------------------------------------
    if all.is_empty() {
        h.push_str(
            r###"<p class='muted'>No red-team operation produced a finding. Every probe was executed within the request budget; see the coverage counters above for the volume of testing performed.</p>"###,
        );
    }

    let cats: Vec<(&str, &str, &Vec<RedTeamTest>)> = vec![
        ("SQL Injection", "💉", &rt.sqli),
        ("Cross-Site Scripting", "🧨", &rt.xss),
        ("Broken Access Control", "🔓", &rt.access_control),
        ("Enumeration", "🔎", &rt.enumeration),
        ("Server-Side Injection", "💥", &rt.injection),
    ];

    for (title, icon, tests) in cats {
        // Hardening notes live in their own section (doctrine §13.6). They
        // are not findings and must not be rendered in a vulnerability
        // table.
        let substantive_tests: Vec<&RedTeamTest> =
            tests.iter().filter(|t| !t.is_hardening_note()).collect();
        let note_count = tests.len() - substantive_tests.len();
        h.push_str(&format!(
            "<h3>{} {} ({})</h3>",
            icon,
            title,
            substantive_tests.len()
        ));
        if substantive_tests.is_empty() {
            h.push_str(&format!(
                "<p class='muted'>No {} issues detected across the probed surface.</p>",
                html_escape(title)
            ));
            if note_count > 0 {
                h.push_str(&format!(
                    "<p class='muted'>{} hardening note(s) from this class are listed in the \
                     <b>Hardening Notes</b> section.</p>",
                    note_count
                ));
            }
            continue;
        }
        h.push_str(r###"<table class="findings-table redteam-table"><thead><tr><th>Severity</th><th>Technique</th><th>Target</th><th>Confidence</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>"###);
        for t in substantive_tests {
            let target = match &t.parameter {
                Some(p) => format!("{} [{}]", t.target_url, p),
                None => t.target_url.clone(),
            };
            let refs = match (&t.cwe, &t.mitre) {
                (Some(c), Some(m)) => format!(
                    "<br><span class='muted'>{} · {}</span>",
                    html_escape(c),
                    html_escape(m)
                ),
                (Some(c), None) => format!("<br><span class='muted'>{}</span>", html_escape(c)),
                (None, Some(m)) => format!("<br><span class='muted'>{}</span>", html_escape(m)),
                (None, None) => String::new(),
            };
            h.push_str(&format!(
                "<tr><td><span class='chip' style='background:{}'>{}</span></td><td><b>{}</b><br><span class='muted'>payload: {}</span></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                sev_color(&t.severity),
                sev_label(&t.severity),
                html_escape(&t.technique),
                html_escape(&t.payload),
                html_escape(&target),
                html_escape(&t.confidence),
                html_escape(&t.evidence),
                format!("{}{}", html_escape(&t.remediation), refs),
            ));
        }
        h.push_str("</tbody></table>");
        if note_count > 0 {
            h.push_str(&format!(
                "<p class='muted'>{} hardening note(s) from this class are listed in the \
                 <b>Hardening Notes</b> section.</p>",
                note_count
            ));
        }
    }

    // ---- export ------------------------------------------------------------
    h.push_str(r###"<div class="viz-toolbar">
  <label class="viz-btn" onclick="exportRedteamCSV()">⬇ Export Red-Team CSV</label>
  <label class="viz-btn" onclick="exportRedteamJSON()">⬇ Export Red-Team JSON</label>
</div>
<script>
function ncRedteamRows(){
  return Array.from(document.querySelectorAll('.redteam-table tbody tr')).map(r=>{
    const c = Array.from(r.cells).map(x=>x.innerText.trim());
    return {severity:c[0], technique:c[1], target:c[2], confidence:c[3], evidence:c[4], remediation:c[5]};
  });
}
function exportRedteamCSV(){
  const rows = ncRedteamRows();
  const lines = [['Severity','Technique','Target','Confidence','Evidence','Remediation'].map(ncCsvCell).join(',')];
  rows.forEach(r=>{ lines.push([r.severity,r.technique,r.target,r.confidence,r.evidence,r.remediation].map(ncCsvCell).join(',')); });
  ncDownload(lines.join('\n'), 'nightcrawler-redteam.csv', 'text/csv');
}
function exportRedteamJSON(){
  ncDownload(JSON.stringify(ncRedteamRows(), null, 2), 'nightcrawler-redteam.json', 'application/json');
}
window.exportRedteamCSV = exportRedteamCSV;
window.exportRedteamJSON = exportRedteamJSON;
</script>"###);

    h.push_str(&section_close());
    h
}

fn exploitation_recommendations_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Exploitation Recommendations", "💥"));

    h.push_str(
        "<p class='muted'>These are <b>recommendations for the operator</b>, derived from the \
         conditions the attack paths proved. They were <b>not executed</b> by this engagement: \
         payload delivery is deliberately kept out of the existence-proof paths above and out of \
         the automated run, and remains a decision for the operator with the target owner.</p>",
    );

    if results.exploitation_recommendations.is_empty() {
        h.push_str("<p class='muted'>No exploitation recommendations.</p>");
    } else {
        for rec in &results.exploitation_recommendations {
            h.push_str(&format!(
                "<div class='finding'><h3>{}</h3>",
                html_escape(&rec.title)
            ));
            h.push_str(&format!(
                "<div class='meta'>Priority: {} | Risk: {}</div>",
                rec.priority,
                html_escape(&rec.risk)
            ));
            h.push_str(&format!("<p>{}</p>", html_escape(&rec.description)));
            h.push_str(&format!("<p><b>Tool:</b> {}</p>", html_escape(&rec.tool)));
            h.push_str(&format!("<pre>{}</pre>", html_escape(&rec.command)));
            h.push_str(&format!(
                "<p><b>Validates:</b> {}</p>",
                html_escape(&rec.validates)
            ));
            if !rec.evidence.is_empty() {
                h.push_str("<p><b>Evidence:</b></p><ul>");
                for ev in &rec.evidence {
                    h.push_str(&format!("<li>{}</li>", html_escape(ev)));
                }
                h.push_str("</ul>");
            }
            h.push_str("</div>");
        }
    }
    h.push_str(&section_close());
    h
}

/// The API surface, collapsed into the shape the report needs.
///
/// The same route is usually discovered from several sources (a spec, a
/// JavaScript bundle, a common-path probe) and on several base URLs.
/// Listing every combination produced a table of 189 rows describing 22
/// distinct routes — the repetition buried the information. The collapse
/// happens on `(method, path, type)`, and the base URLs each route was seen
/// on are listed together.
///
/// This is the **single** collapse for the whole report: the "API
/// Endpoints Discovered" section renders the table, and the Red Team
/// Assessment's web/API subsection renders only a summary that points at
/// it. Two independent implementations of the same collapse would drift.
fn grouped_api_routes(
    results: &ReconResults,
) -> BTreeMap<(String, String, String), Vec<&crate::modules::api_discovery::ApiEndpoint>> {
    let mut grouped: BTreeMap<
        (String, String, String),
        Vec<&crate::modules::api_discovery::ApiEndpoint>,
    > = BTreeMap::new();
    for ep in &results.api_endpoints {
        let key = (
            ep.method.to_ascii_uppercase(),
            ep.path.clone(),
            api_type_label(&ep.api_type).to_string(),
        );
        grouped.entry(key).or_default().push(ep);
    }
    grouped
}

/// The scheme+host part of a URL.
fn api_base_of(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => match rest.split_once('/') {
            Some((host, _)) => format!("{scheme}://{host}"),
            None => format!("{scheme}://{rest}"),
        },
        None => url.to_string(),
    }
}

/// A summary of the API surface: how many distinct routes, and how many of
/// them appeared without a credential.
struct ApiSurfaceSummary {
    distinct_routes: usize,
    raw_records: usize,
    unauthenticated_routes: usize,
    authenticated_routes: usize,
    mixed_auth_routes: usize,
    distinct_hosts: usize,
}

fn summarise_api_surface(results: &ReconResults) -> ApiSurfaceSummary {
    let grouped = grouped_api_routes(results);
    let mut unauthenticated_routes = 0usize;
    let mut authenticated_routes = 0usize;
    let mut mixed_auth_routes = 0usize;
    let mut hosts: Vec<String> = Vec::new();
    for eps in grouped.values() {
        let all_auth = eps.iter().all(|e| e.auth_required);
        let any_auth = eps.iter().any(|e| e.auth_required);
        if all_auth {
            authenticated_routes += 1;
        } else if any_auth {
            mixed_auth_routes += 1;
        } else {
            unauthenticated_routes += 1;
        }
        for ep in eps {
            let base = api_base_of(&ep.url);
            if !hosts.contains(&base) {
                hosts.push(base);
            }
        }
    }
    ApiSurfaceSummary {
        distinct_routes: grouped.len(),
        raw_records: results.api_endpoints.len(),
        unauthenticated_routes,
        authenticated_routes,
        mixed_auth_routes,
        distinct_hosts: hosts.len(),
    }
}

fn api_endpoints_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("API Endpoints Discovered", "🔌"));

    if results.api_endpoints.is_empty() {
        h.push_str("<p class='muted'>No API endpoints discovered.</p>");
        h.push_str(&section_close());
        return h;
    }

    let grouped = grouped_api_routes(results);

    h.push_str(&format!(
        "<p>{} distinct route(s) discovered across {} raw discovery record(s). \
         Repeated sightings of the same route are collapsed; the base URLs each route \
         was seen on are listed together.</p>",
        grouped.len(),
        results.api_endpoints.len()
    ));
    h.push_str(r###"<table><thead><tr><th>Method</th><th>Path</th><th>Type</th><th>Auth Required</th><th>Parameters</th><th>Seen on</th></tr></thead><tbody>"###);
    for ((method, path, api_type), eps) in &grouped {
        // Union the parameters across the sightings — a route seen from a
        // spec and from a JS bundle can carry different parameter names.
        let mut params: Vec<String> = Vec::new();
        for ep in eps {
            for p in &ep.parameters {
                if !params.contains(&p.name) {
                    params.push(p.name.clone());
                }
            }
        }
        params.sort();

        let mut bases: Vec<String> = Vec::new();
        for ep in eps {
            let b = api_base_of(&ep.url);
            if !bases.contains(&b) {
                bases.push(b);
            }
        }

        // "Auth required" differs per sighting when the same route was
        // observed with and without a credential. Say so rather than
        // picking one.
        let auth = if eps.iter().all(|e| e.auth_required) {
            "Yes".to_string()
        } else if eps.iter().any(|e| e.auth_required) {
            "Mixed".to_string()
        } else {
            "No".to_string()
        };

        h.push_str(&format!(
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(method),
            html_escape(path),
            html_escape(api_type),
            auth,
            html_escape(&params.join(", ")),
            html_escape(&bases.join(", ")),
        ));
    }
    h.push_str("</tbody></table>");
    h.push_str(&section_close());
    h
}

/// The domain the DNS reconnaissance was performed against.
///
/// `ReconResults.dns` does not carry the zone name it was collected for,
/// so the best available label is derived from the target itself. The
/// findings register does carry the exact domain — the two can disagree
/// only when the engagement pivoted, and in that case the register is the
/// authoritative source.
fn dns_affected_domain(results: &ReconResults) -> String {
    if results.target.input_kind == "domain" && !results.target.input.is_empty() {
        return results.target.input.clone();
    }
    if let Some(d) = &results.target.inferred_domain {
        if !d.is_empty() {
            return d.clone();
        }
    }
    if let Some(h) = &results.target.hostname {
        if !h.is_empty() {
            return h.clone();
        }
    }
    results.target.input.clone()
}

/// DNS reconnaissance and the zone-transfer verdict.
///
/// The HTML report is the operator's deliverable. DNS records and the
/// zone-transfer outcome are first-class recon evidence — and a successful
/// AXFR is one of the most complete information disclosures an assessment
/// can produce. Both were previously absent from the HTML output: they
/// appeared only in the JSON and the markdown report, so a Critical zone
/// transfer existed in the data but not in the deliverable the operator
/// actually reads.
fn dns_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("DNS Reconnaissance & Zone Transfer", "🧭"));

    let Some(dns) = &results.dns else {
        h.push_str(
            "<p class='muted'>No DNS reconnaissance data was collected for this target.</p>",
        );
        h.push_str(&section_close());
        return h;
    };

    let zone = dns_affected_domain(results);

    // ---- zone transfer verdict ------------------------------------------
    if dns.axfr_success {
        let servers = if dns.axfr_servers.is_empty() {
            "the authoritative nameserver".to_string()
        } else {
            dns.axfr_servers.join(", ")
        };
        h.push_str(&format!(
            "<div class='finding' style='border-left-color: #ef4444;'>\
<h3><span style='color:#ef4444;'>CRITICAL</span> &nbsp; DNS zone transfer (AXFR) permitted — {} record(s) exposed</h3>\
<div class='meta'><b>Zone:</b> {} &nbsp;·&nbsp; <b>Accepted by:</b> {} &nbsp;·&nbsp; <b>Confidence:</b> CONFIRMED</div>\
<p>The authoritative nameserver answered an AXFR request with the complete zone file. \
Every record in the zone is readable by anyone who can reach the nameserver on port 53 — \
including internal names that were never meant to be published. This is a complete \
reconnaissance map of the target's DNS, not a sample.</p>\
<pre>dig AXFR {} @<nameserver></pre>\
</div>",
            dns.axfr_records.len(),
            html_escape(&zone),
            html_escape(&servers),
            html_escape(&zone),
        ));

        if !dns.axfr_records.is_empty() {
            h.push_str("<h3>Zone contents disclosed</h3>");
            h.push_str("<table><thead><tr><th>Type</th><th>Name</th><th>Value</th><th>TTL</th></tr></thead><tbody>");
            for r in dns.axfr_records.iter().take(300) {
                h.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
                    html_escape(&r.rtype),
                    html_escape(&r.name),
                    html_escape(&r.value),
                    r.ttl.map(|t| t.to_string()).unwrap_or_else(|| "—".into())
                ));
            }
            h.push_str("</tbody></table>");
            if dns.axfr_records.len() > 300 {
                h.push_str(&format!(
                    "<p class='muted'>Showing the first 300 of {} disclosed records — the full set is in the JSON evidence bundle.</p>",
                    dns.axfr_records.len()
                ));
            }
        }
    } else {
        h.push_str(&format!(
            "<p class='meta'>Zone transfer (AXFR): <b style='color:#22d3ee;'>refused</b> on all authoritative nameservers{}.</p>",
            if dns.axfr_note.is_empty() {
                String::new()
            } else {
                format!(" — {}", html_escape(&dns.axfr_note))
            }
        ));
    }

    // ---- wildcard --------------------------------------------------------
    if let Some(w) = &dns.wildcard {
        h.push_str(&format!(
            "<p class='meta'>DNS wildcard detected (<code>{}</code>) — brute-force results were filtered against it, so subdomain counts are a lower bound.</p>",
            html_escape(w)
        ));
    }

    // ---- collected records ------------------------------------------------
    h.push_str(&format!(
        "<p class='meta'>{} record(s) collected{}</p>",
        dns.records.len(),
        if dns.resolver_note.is_empty() {
            String::new()
        } else {
            format!(" · {}", html_escape(&dns.resolver_note))
        }
    ));
    if dns.records.is_empty() {
        h.push_str("<p class='muted'>No DNS records were returned.</p>");
    } else {
        h.push_str("<table><thead><tr><th>Type</th><th>Name</th><th>Value</th><th>TTL</th></tr></thead><tbody>");
        for r in dns.records.iter().take(300) {
            h.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
                html_escape(&r.rtype),
                html_escape(&r.name),
                html_escape(&r.value),
                r.ttl.map(|t| t.to_string()).unwrap_or_else(|| "—".into())
            ));
        }
        h.push_str("</tbody></table>");
        if dns.records.len() > 300 {
            h.push_str(&format!(
                "<p class='muted'>Showing the first 300 of {} collected records — the full set is in the JSON evidence bundle.</p>",
                dns.records.len()
            ));
        }
    }

    h.push_str(&section_close());
    h
}

/// The Active Directory enumeration section.
///
/// The section states what was read, from where, and — critically — what
/// was **not** covered. A directory enumeration that silently stopped at
/// the request budget looks identical to a clean domain, and that
/// difference is the difference between a useful assessment and a
/// misleading one.
fn ad_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Active Directory Enumeration", "🏛️"));

    let Some(ad) = &results.ad else {
        h.push_str(
            "<p class='muted'>No Active Directory enumeration was performed. This is \
             either because the target exposes no LDAP or Global Catalog service, or \
             because the enumeration was not selected for this engagement.</p>",
        );
        h.push_str(&section_close());
        return h;
    };

    // ---- domain identity --------------------------------------------------
    h.push_str("<h3>Directory identity</h3>");
    h.push_str("<table><tbody>");
    let identity: Vec<(&str, String)> = vec![
        ("Server", ad.server.clone()),
        ("Domain", ad.domain.clone().unwrap_or_else(|| "—".into())),
        ("Forest", ad.forest.clone().unwrap_or_else(|| "—".into())),
        (
            "NetBIOS name",
            ad.netbios_domain.clone().unwrap_or_else(|| "—".into()),
        ),
        (
            "Domain SID",
            ad.domain_sid.clone().unwrap_or_else(|| "—".into()),
        ),
        (
            "Naming context",
            ad.naming_context.clone().unwrap_or_else(|| "—".into()),
        ),
        (
            "Bind mode",
            if ad.authenticated {
                "authenticated (credentials supplied)".to_string()
            } else if ad.anonymous_bind {
                "anonymous (no credentials)".to_string()
            } else {
                "none — the enumeration did not establish a session".to_string()
            },
        ),
        ("LDAP requests issued", ad.requests_issued.to_string()),
    ];
    for (k, v) in identity {
        h.push_str(&format!(
            "<tr><th style='width:220px;'>{}</th><td><code>{}</code></td></tr>",
            html_escape(k),
            html_escape(&v)
        ));
    }
    h.push_str("</tbody></table>");

    // ---- what was found ---------------------------------------------------
    h.push_str(&format!(
        "<p class='meta'>{} domain controller(s) · {} OU(s) · {} user(s) · {} group(s) \
         · {} computer account(s)</p>",
        ad.domain_controllers.len(),
        ad.ous.len(),
        ad.users.len(),
        ad.groups.len(),
        ad.computers.len()
    ));

    if !ad.domain_controllers.is_empty() {
        h.push_str("<h3>Domain controllers</h3><ul>");
        for dc in ad.domain_controllers.iter().take(50) {
            h.push_str(&format!("<li><code>{}</code></li>", html_escape(dc)));
        }
        h.push_str("</ul>");
    }

    // ---- escalation paths -------------------------------------------------
    if !ad.escalation_paths.is_empty() {
        h.push_str("<h3>Least-privilege escalation paths</h3>");
        h.push_str(&format!(
            "<p class='meta'>{} path(s) derived from the directory's own security \
             descriptors. Each row names the right that was granted, the principal \
             that holds it, and the object it is held on. <b>The grant is a confirmed \
             fact — exercising it is the operator's step.</b></p>",
            ad.escalation_paths.len()
        ));
        h.push_str(
            "<table><thead><tr><th>Severity</th><th>Weakness</th><th>Principal</th>\
                    <th>Object</th><th>Right granted</th><th>Confidence</th><th>MITRE</th>\
                    </tr></thead><tbody>",
        );
        for p in &ad.escalation_paths {
            h.push_str(&format!(
                "<tr><td><span style='color:{};'>{}</span></td><td>{}</td>\
                 <td><code>{}</code></td><td><code>{}</code></td><td>{}</td>\
                 <td>{}</td><td>{}</td></tr>",
                sev_color(&p.severity),
                sev_label(&p.severity),
                html_escape(&p.kind.replace('_', " ")),
                html_escape(&p.principal),
                html_escape(&p.target),
                html_escape(&p.detail),
                html_escape(&p.confidence),
                p.mitre
                    .as_ref()
                    .map(|m| format!("<code>{}</code>", html_escape(m)))
                    .unwrap_or_else(|| "—".into()),
            ));
        }
        h.push_str("</tbody></table>");
    } else {
        h.push_str(
            "<p class='muted'>No dangerous DACL, delegation, roastable account or \
             nested privileged membership was found in the objects that were read. \
             This is a statement about what was read — see the notes below for what \
             was not.</p>",
        );
    }

    // ---- group nesting ----------------------------------------------------
    if !ad.group_paths.is_empty() {
        h.push_str("<h3>Group nesting into privileged groups</h3>");
        h.push_str(
            "<table><thead><tr><th>Severity</th><th>Principal</th>\
                    <th>Path</th><th>Target group</th></tr></thead><tbody>",
        );
        for gp in &ad.group_paths {
            let chain = gp.path.join(" → ");
            h.push_str(&format!(
                "<tr><td><span style='color:{};'>{}</span></td><td><code>{}</code></td>\
                 <td>{}</td><td><code>{}</code></td></tr>",
                sev_color(&gp.severity),
                sev_label(&gp.severity),
                html_escape(&gp.principal),
                html_escape(&chain),
                html_escape(&gp.target_group),
            ));
        }
        h.push_str("</tbody></table>");
    }

    // ---- roastable / delegation candidates --------------------------------
    let candidates: Vec<(&str, &Vec<String>, &str)> = vec![
        (
            "Kerberoasting candidates (servicePrincipalName)",
            &ad.spn_accounts,
            "SPN",
        ),
        (
            "AS-REP roasting candidates (no pre-authentication)",
            &ad.asrep_roastable,
            "AS-REP",
        ),
        (
            "Unconstrained delegation",
            &ad.unconstrained_delegation,
            "DELEG",
        ),
        ("Constrained delegation", &ad.constrained_delegation, "CDEL"),
    ];
    let any_candidates = candidates.iter().any(|(_, v, _)| !v.is_empty());
    if any_candidates {
        h.push_str("<h3>Credential and delegation candidates</h3>");
        h.push_str(
            "<p class='meta'>These accounts carry a property that makes a \
                     credential recoverable <i>offline</i>, without touching the \
                     account's failed-login counter. The property was read from the \
                     directory; the recovery was not attempted.</p>",
        );
        for (label, list, tag) in &candidates {
            if list.is_empty() {
                continue;
            }
            h.push_str(&format!(
                "<p class='meta'><b>{}</b> ({}): {}</p>",
                html_escape(label),
                list.len(),
                list.iter()
                    .take(40)
                    .map(|n| format!("<code>{}</code>", html_escape(n)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            if list.len() > 40 {
                h.push_str(&format!(
                    "<p class='muted'>Showing the first 40 of {} — the full set is in \
                     the JSON evidence bundle.</p>",
                    list.len()
                ));
            }
            let _ = tag;
        }
    }

    // ---- password policy --------------------------------------------------
    if let Some(pp) = &ad.password_policy {
        h.push_str("<h3>Domain password policy</h3>");
        h.push_str("<table><tbody>");
        let rows: Vec<(&str, String)> = vec![
            (
                "Minimum password length",
                pp.min_length
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".into()),
            ),
            (
                "Complexity required",
                if pp.complexity { "yes" } else { "no" }.to_string(),
            ),
            (
                "Password history",
                pp.history_count
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".into()),
            ),
            (
                "Lockout threshold",
                pp.lockout_threshold
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".into()),
            ),
            (
                "Lockout duration (minutes)",
                pp.lockout_duration_minutes
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".into()),
            ),
            (
                "Maximum password age (days)",
                pp.max_age_days
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".into()),
            ),
        ];
        for (k, v) in rows {
            h.push_str(&format!(
                "<tr><th style='width:260px;'>{}</th><td>{}</td></tr>",
                html_escape(k),
                html_escape(&v)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // ---- trusts -----------------------------------------------------------
    if !ad.trusts.is_empty() {
        h.push_str("<h3>Trust relationships</h3>");
        h.push_str(
            "<table><thead><tr><th>Partner domain</th><th>Direction</th>\
                    <th>Transitive</th></tr></thead><tbody>",
        );
        for t in &ad.trusts {
            h.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                html_escape(&t.partner),
                html_escape(&t.direction),
                if t.transitive { "yes" } else { "no" }
            ));
        }
        h.push_str("</tbody></table>");
    }

    // ---- what was not covered --------------------------------------------
    if !ad.notes.is_empty() {
        h.push_str("<h3>Coverage notes — what was attempted and did not work</h3>");
        h.push_str("<ul>");
        for n in ad.notes.iter().take(40) {
            h.push_str(&format!("<li>{}</li>", html_escape(n)));
        }
        h.push_str("</ul>");
        if ad.notes.len() > 40 {
            h.push_str(&format!(
                "<p class='muted'>Showing the first 40 of {} notes — the full set is in \
                 the JSON evidence bundle.</p>",
                ad.notes.len()
            ));
        }
    }

    h.push_str(&section_close());
    h
}

/// The local privilege-escalation surface section.
///
/// Every row names the exact file, permission or configuration line the
/// condition was read from, so the operator can verify it by hand rather
/// than take the engine's word for it.
fn privesc_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Local Privilege Escalation Surface", "🪜"));

    let Some(p) = &results.privesc else {
        h.push_str(
            "<p class='muted'>No local privilege-escalation surface was enumerated in \
             this engagement.</p>",
        );
        h.push_str(&section_close());
        return h;
    };

    h.push_str("<table><tbody>");
    let rows: Vec<(&str, String)> = vec![
        ("Host", p.host.clone()),
        ("Platform", p.os.clone()),
        ("Current privilege", p.current_privilege.clone()),
        ("Checks run", p.checks_run.len().to_string()),
        ("Escalation paths found", p.findings.len().to_string()),
    ];
    for (k, v) in rows {
        h.push_str(&format!(
            "<tr><th style='width:220px;'>{}</th><td><code>{}</code></td></tr>",
            html_escape(k),
            html_escape(&v)
        ));
    }
    h.push_str("</tbody></table>");

    if !p.checks_run.is_empty() {
        h.push_str("<h3>Checks that ran</h3><p class='meta'>");
        h.push_str(
            &p.checks_run
                .iter()
                .map(|c| format!("<code>{}</code>", html_escape(c)))
                .collect::<Vec<_>>()
                .join(" · "),
        );
        h.push_str("</p>");
    }

    if !p.findings.is_empty() {
        h.push_str("<h3>Escalation paths</h3>");
        h.push_str(
            "<p class='meta'>Each row was read from the running host's own \
                     configuration. <b>No exploitation was performed.</b></p>",
        );
        h.push_str(
            "<table><thead><tr><th>Severity</th><th>Finding</th><th>Category</th>\
                    <th>Evidence</th><th>Confidence</th><th>MITRE</th></tr></thead><tbody>",
        );
        for f in &p.findings {
            h.push_str(&format!(
                "<tr><td><span style='color:{};'>{}</span></td><td>{}</td><td>{}</td>\
                 <td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                sev_color(&f.severity),
                sev_label(&f.severity),
                html_escape(&f.title),
                html_escape(&f.category),
                html_escape(&f.evidence),
                html_escape(&f.confidence),
                f.mitre
                    .as_ref()
                    .map(|m| format!("<code>{}</code>", html_escape(m)))
                    .unwrap_or_else(|| "—".into()),
            ));
        }
        h.push_str("</tbody></table>");
    } else {
        h.push_str(
            "<p class='muted'>No local privilege-escalation condition was found in \
             the checks that ran. The checks that ran are listed above, and the \
             notes below record the ones that could not.</p>",
        );
    }

    if !p.notes.is_empty() {
        h.push_str("<h3>Coverage notes — what was not checked</h3><ul>");
        for n in p.notes.iter().take(40) {
            h.push_str(&format!("<li>{}</li>", html_escape(n)));
        }
        h.push_str("</ul>");
    }

    h.push_str(&section_close());
    h
}

/// The observed-service probes and the NSE script families.
///
/// This section answers a question the findings table cannot: *what was
/// actually asked of each service the target is running?* A service that
/// was probed and produced nothing is evidence — doctrine §15 says an
/// absent finding is never a clean surface — and a script family that was
/// refused by the safety policy is evidence of a deliberate limit, not of
/// a clean target.
///
/// Both blocks are read-only. Nothing here ran a payload against the
/// target, and the section says so rather than letting the script names
/// imply otherwise.
fn surface_probe_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open(
        "Observed Service Probes & NSE Script Families",
        "🔬",
    ));

    let probes = results.service_probes.as_ref();
    let nse = results.nse.as_ref();

    if probes.is_none() && nse.is_none() {
        h.push_str(
            "<p class='muted'>No service-level probe or NSE script family was run in this \
             engagement.</p>",
        );
        h.push_str(&section_close());
        return h;
    }

    h.push_str(
        "<p class='meta'>Every probe below was read-only and single-shot. No payload was \
         delivered to the target and no script was run against it that could change its state. \
         <b>NOT executed against the target:</b> the script names are the families the engine \
         <i>selected</i>, not a record that a weakness was found.</p>",
    );

    // ---- native protocol probes -----------------------------------------
    if let Some(p) = probes {
        h.push_str("<h3>Native service probes</h3>");
        if p.probes.is_empty() {
            h.push_str(
                "<p class='muted'>No service probe ran. The observed surfaces are listed in \
                 the <b>Attack Surface</b> section above.</p>",
            );
        } else {
            h.push_str(
                "<table><thead><tr><th>Service</th><th>Port</th><th>Banner</th>\
                 <th>Observations</th></tr></thead><tbody>",
            );
            for probe in &p.probes {
                let port = probe.port.to_string();
                let observations = if probe.observations.is_empty() {
                    "<span class='muted'>nothing recorded</span>".to_string()
                } else {
                    probe
                        .observations
                        .iter()
                        .map(|o| format!("<div>{}</div>", html_escape(o)))
                        .collect::<Vec<_>>()
                        .join("")
                };
                h.push_str(&format!(
                    "<tr><td><code>{}</code> <span class='meta'>{}</span></td>\
                     <td><code>{}</code></td>\
                     <td><code>{}</code></td><td>{}</td></tr>",
                    html_escape(&probe.class),
                    html_escape(&probe.mode),
                    html_escape(&port),
                    html_escape(&probe.banner),
                    observations,
                ));
            }
            h.push_str("</tbody></table>");
        }
        if !p.probes.iter().any(|probe| probe.weaknesses.is_empty()) {
            h.push_str("<h3>Weaknesses established by the probes</h3><ul>");
            for probe in &p.probes {
                for w in &probe.weaknesses {
                    h.push_str(&format!(
                        "<li><span style='color:{};'>{}</span> — {}<br/>\
                         <span class='meta'><code>{}</code></span></li>",
                        sev_color(&Severity::from_label(&w.severity)),
                        sev_label(&Severity::from_label(&w.severity)),
                        html_escape(&w.detail),
                        html_escape(&w.evidence),
                    ));
                }
            }
            h.push_str("</ul>");
        }
        if !p.notes.is_empty() {
            h.push_str("<h3>Probe notes — what was not established</h3><ul>");
            for n in p.notes.iter().take(40) {
                h.push_str(&format!("<li>{}</li>", html_escape(n)));
            }
            h.push_str("</ul>");
        }
    }

    // ---- NSE script families ---------------------------------------------
    if let Some(n) = nse {
        h.push_str("<h3>Nmap NSE script families</h3>");
        if n.runs.is_empty() {
            h.push_str(
                "<p class='muted'>No NSE script family ran. The refusal and selection rules \
                 are recorded below.</p>",
            );
        }
        for run in &n.runs {
            h.push_str(&format!(
                "<h4><code>{}</code> against <code>{}:{}/{}</code></h4>",
                html_escape(&run.category),
                html_escape(&run.host),
                run.port,
                html_escape(&run.proto),
            ));
            // "ran" is the wrong word here. Nmap omits a script from its
            // output when the script produced *no output at all* — which
            // is what a clean target looks like — so "0/7 script(s) ran"
            // would read as "the engine refused to run them". What the
            // number actually counts is the scripts that **reported a
            // result**; the scripts that ran and had nothing to say are
            // named in the caveat below.
            h.push_str(&format!(
                "<p class='meta'>{} script(s) selected · {} reported a result · {} refused \
                 by the safety policy · {}s</p>",
                run.scripts_selected.len(),
                run.results.len(),
                run.scripts_denied.len(),
                run.duration_secs,
            ));

            if !run.scripts_selected.is_empty() {
                h.push_str("<p><b>Selected:</b> ");
                h.push_str(
                    &run.scripts_selected
                        .iter()
                        .map(|s| format!("<code>{}</code>", html_escape(s)))
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                h.push_str("</p>");
            }
            if !run.scripts_denied.is_empty() {
                h.push_str(
                    "<p class='meta'><b>Refused by the safety policy</b> (these never ran):\
                     </p><ul>",
                );
                for d in run.scripts_denied.iter().take(40) {
                    h.push_str(&format!("<li>{}</li>", html_escape(d)));
                }
                if run.scripts_denied.len() > 40 {
                    h.push_str(&format!(
                        "<li class='muted'>… and {} more.</li>",
                        run.scripts_denied.len() - 40
                    ));
                }
                h.push_str("</ul>");
            }
            if !run.results.is_empty() {
                h.push_str("<table><thead><tr><th>Script</th><th>Output</th></tr></thead><tbody>");
                for r in &run.results {
                    h.push_str(&format!(
                        "<tr><td><code>{}</code></td><td><code>{}</code></td></tr>",
                        html_escape(&r.id),
                        html_escape(&r.output),
                    ));
                }
                h.push_str("</tbody></table>");
            }
            if !run.nmap_automatic.is_empty() {
                h.push_str(
                    "<p class='meta'>nmap additionally ran these on its own initiative while \
                     identifying the service; they are service detection, not results of the \
                     family above: ",
                );
                h.push_str(
                    &run.nmap_automatic
                        .iter()
                        .map(|r| format!("<code>{}</code>", html_escape(&r.id)))
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                h.push_str("</p>");
            }
            if !run.observations.is_empty() {
                h.push_str("<p><b>Observations</b></p><ul>");
                for o in run.observations.iter().take(40) {
                    h.push_str(&format!("<li>{}</li>", html_escape(o)));
                }
                h.push_str("</ul>");
            }
            if !run.notes.is_empty() {
                h.push_str("<p><b>Caveats — what this run could not establish</b></p><ul>");
                for note in run.notes.iter().take(20) {
                    h.push_str(&format!("<li>{}</li>", html_escape(note)));
                }
                h.push_str("</ul>");
            }
        }
        if !n.notes.is_empty() {
            h.push_str("<h3>Notes</h3><ul>");
            for note in n.notes.iter().take(20) {
                h.push_str(&format!("<li>{}</li>", html_escape(note)));
            }
            h.push_str("</ul>");
        }
    }

    h.push_str(&section_close());
    h
}

/// The origin-discovery section.
///
/// A CDN-fronted target presents the **edge's** behaviour, not the
/// application's. This section records what the engine established about
/// the edge and about the routes around it — and, crucially, what it did
/// *not* establish: a hunt that found no unfiltered route is not a clean
/// origin, it is an unresolved question.
fn cdn_block(results: &ReconResults) -> String {
    use crate::modules::cdn::OriginStatus;

    let mut h = String::new();
    h.push_str(&section_open("CDN Edge & Origin Discovery", "🧭"));

    let Some(c) = results.cdn.as_ref() else {
        h.push_str(
            "<p class='muted'>This target did not answer through a CDN / WAF edge, so no origin \
             hunt was run. A target that is not fronted is assessed directly.</p>",
        );
        h.push_str(&section_close());
        return h;
    };

    h.push_str(&format!(
        "<p>The target answered through <b>{}</b>. The addresses it answered on were \
         <code>{}</code>.</p>",
        html_escape(if c.edge.is_empty() {
            "a CDN / WAF edge"
        } else {
            &c.edge
        }),
        if c.edge_addresses.is_empty() {
            "<span class='muted'>not recorded</span>".to_string()
        } else {
            c.edge_addresses
                .iter()
                .map(|a| format!("<code>{}</code>", html_escape(a)))
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));

    if !c.edge_header_markers.is_empty() {
        h.push_str(&format!(
            "<p class='meta'>The edge was identified from the response headers it published: \
             <code>{}</code>.</p>",
            html_escape(&c.edge_header_markers.join(", "))
        ));
    }

    // ---- the answer the operator is actually asking for --------------------
    if c.found_unfiltered_route() {
        h.push_str(&format!(
            "<div class='finding-box high'><b>A route to the application was found that does not \
             go through the edge.</b><br/>The following host(s) answered without the edge's \
             headers: <code>{}</code>. The edge's protection therefore does not cover them.</div>",
            html_escape(&c.unfiltered_hosts.join(", "))
        ));
    } else {
        h.push_str(
            "<div class='finding-box medium'><b>No unfiltered route to the origin was \
             established.</b><br/>This is not a clean result: it means the names the engagement \
             was allowed to resolve all point at the edge. The origin may still exist behind a \
             name this engagement could not reach, or on an address outside the authorised \
             perimeter.</div>",
        );
    }

    // ---- the candidates -----------------------------------------------------
    if !c.candidates.is_empty() {
        h.push_str("<h3>Candidate hosts considered</h3>");
        h.push_str(
            "<table><thead><tr><th>Host</th><th>Address</th><th>Source</th><th>Outcome</th>\
             <th>Note</th></tr></thead><tbody>",
        );
        for cand in &c.candidates {
            let status_class = match cand.status {
                OriginStatus::Unfiltered => "critical",
                OriginStatus::EdgeFronted => "muted",
                OriginStatus::OutOfScope => "medium",
                OriginStatus::Unreachable => "muted",
                OriginStatus::NotProbed => "medium",
            };
            h.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td>\
                 <td class='{}'>{}</td><td>{}</td></tr>",
                html_escape(&cand.host),
                html_escape(&cand.address),
                html_escape(&cand.source),
                status_class,
                html_escape(cand.status.label()),
                html_escape(&cand.note),
            ));
        }
        h.push_str("</tbody></table>");
    }

    if !c.out_of_scope_addresses.is_empty() {
        h.push_str(&format!(
            "<p class='meta'><b>{} address(es) outside the authorised perimeter were found and \
             deliberately not contacted.</b> Probing them is the operator's decision, because the \
             authorisation covers the domain and not the hosting provider's address space. The \
             addresses are recorded here so that decision can be made deliberately: <code>{}\
             </code>.</p>",
            c.out_of_scope_addresses.len(),
            html_escape(&c.out_of_scope_addresses.join(", "))
        ));
    }

    if !c.notes.is_empty() {
        h.push_str("<h3>What the hunt could not establish</h3><ul>");
        for n in c.notes.iter().take(20) {
            h.push_str(&format!("<li>{}</li>", html_escape(n)));
        }
        h.push_str("</ul>");
    }

    h.push_str(&format!(
        "<p class='meta'>{} request(s) were issued by the hunt. Every request went through the \
         engagement's scope gate, request budget and egress governor.</p>",
        c.requests_issued
    ));

    h.push_str(&section_close());
    h
}

fn findings_block(results: &ReconResults) -> String {
    use crate::report_view;

    let mut h = String::new();
    h.push_str(&section_open("All Findings", "📋"));

    // The register is the single authority on what may be called a
    // vulnerability. The renderer does not re-derive it: a hardening note
    // that slipped into the register upstream must not appear here either.
    let findings = report_view::defensible_findings(results);

    if findings.is_empty() {
        let notes = report_view::hardening_notes(results).len();
        if notes > 0 {
            h.push_str(&format!(
                "<p class='muted'>No vulnerability met the reporting bar. {} hardening note(s) \
                 were recorded and are listed in the <b>Hardening Notes</b> section below — they \
                 are real observations, but doctrine §13.6 does not treat a low-yield \
                 misconfiguration as a standalone finding.</p>",
                notes
            ));
        } else {
            h.push_str("<p class='muted'>No vulnerabilities found.</p>");
        }
    } else {
        h.push_str(&findings_toolbar());
        h.push_str(&findings_table(results, &findings));
        h.push_str(&findings_modal(results));
        h.push_str(&findings_table_script());
    }
    h.push_str(&section_close());
    h
}

/// The **Hardening Notes** section.
///
/// Doctrine §13.6: a low-yield misconfiguration (a permissive CORS
/// wildcard without credentials, an account-existence oracle, a verbose
/// banner) is a real observation but it is not a standalone finding. The
/// observation is kept and shown — the operator deserves to know it was
/// measured — but it lives here, where it cannot inflate the risk score,
/// the findings table, the remediation tracker or the ATT&CK map.
fn hardening_notes_block(results: &ReconResults) -> String {
    use crate::report_view;

    let notes = report_view::hardening_notes(results);
    let mut h = String::new();
    h.push_str(&section_open("Hardening Notes", "🔧"));
    h.push_str(
        "<p class='muted'>Real observations that were measured during this engagement but \
         that doctrine §13.6 does not treat as standalone findings — a low-yield \
         misconfiguration becomes a finding only when it chains into account takeover, \
         authentication bypass or mass data exposure. These notes are <b>not</b> counted in \
         the risk score, the findings table, the remediation tracker or the ATT&CK map.</p>",
    );

    if notes.is_empty() {
        h.push_str("<p class='muted'>No hardening notes were recorded.</p>");
    } else {
        h.push_str(&format!(
            "<p>{} hardening note(s) recorded.</p>",
            notes.len()
        ));
        h.push_str(r###"<table class="findings-table redteam-table"><thead><tr><th>Observation</th><th>Target</th><th>Evidence</th><th>Suggested hardening</th></tr></thead><tbody>"###);
        for t in notes {
            let target = match &t.parameter {
                Some(p) => format!("{} [{}]", t.target_url, p),
                None => t.target_url.clone(),
            };
            h.push_str(&format!(
                "<tr><td><b>{}</b><br><span class='muted'>{}</span></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&t.technique),
                html_escape(&t.description),
                html_escape(&target),
                html_escape(&t.evidence),
                html_escape(&t.remediation),
            ));
        }
        h.push_str("</tbody></table>");
    }
    h.push_str(&section_close());
    h
}

/// The findings table toolbar: search, severity filter, exports.
fn findings_toolbar() -> String {
    r###"<div class="viz-toolbar">
  <input type="text" id="findings-search" placeholder="Search findings (title, asset, CVE...)" oninput="filterFindings()" onkeyup="filterFindings()">
  <select class="viz-btn" id="findings-sev" onchange="filterFindings()">
    <option value="all">All severities</option>
    <option value="CRITICAL">Critical</option>
    <option value="HIGH">High</option>
    <option value="MEDIUM">Medium</option>
    <option value="LOW">Low</option>
    <option value="INFO">Info</option>
  </select>
  <label class="viz-btn" onclick="exportFindingsCSV()">⬇ Export CSV</label>
  <label class="viz-btn" onclick="exportFindingsJSON()">⬇ Export JSON</label>
  <label class="viz-btn" onclick="window.print()">🖨 Print / PDF</label>
  <span class="muted" id="findings-count"></span>
  <span class="muted">— click a title for evidence, reproduction and exploitation guidance</span>
</div>"###
    .to_string()
}

/// The sortable, filterable findings table.
///
/// The Title cell is the drill-down entry point: it opens the modal, which
/// carries the evidence, the reproduction, the operator-facing exploitation
/// guidance, the remediation and the adjudication. The table itself stays
/// a table so sorting and filtering keep working.
fn findings_table(results: &ReconResults, findings: &[&VulnFinding]) -> String {
    let mut h = String::new();
    h.push_str(r###"<table id="findings-table" class="findings-table"><thead><tr><th class="sortable" onclick="sortFindings(0)">Severity</th><th class="sortable" onclick="sortFindings(1)">Title</th><th class="sortable" onclick="sortFindings(2)">Affected</th><th class="sortable" onclick="sortFindings(3)">CVE</th><th class="sortable" onclick="sortFindings(4)">Confidence</th><th class="sortable" onclick="sortFindings(5)">Proof</th><th class="sortable" onclick="sortFindings(6)">Description</th></tr></thead><tbody>"###);
    for (idx, v) in findings.iter().enumerate() {
        let id = format!("f{}", idx);
        let search_blob = format!(
            "{} {} {} {} {} {}",
            v.title,
            v.affected,
            v.cve.as_deref().unwrap_or(""),
            v.confidence,
            v.description,
            crate::report_view::proof_basis(results, v).label(),
        )
        .to_lowercase();
        let basis = crate::report_view::proof_basis(results, v);
        h.push_str(&format!(
            "<tr class='finding-row' data-id='{}' data-fid='{}' data-sev='{}' data-text='{}'><td><span class='chip' style='background:{}'>{}</span></td><td><a href='#' class='nc-finding-link' onclick=\"openFindingDetail('{}');return false;\">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td><span class='nc-proof {}'>{}</span></td><td>{}</td></tr>",
            id,
            id,
            sev_label(&v.severity),
            html_escape(&search_blob),
            sev_color(&v.severity),
            sev_label(&v.severity),
            id,
            html_escape(&v.title),
            html_escape(&v.affected),
            v.cve.as_deref().unwrap_or("-"),
            html_escape(&v.confidence),
            basis.label(),
            basis.label(),
            html_escape(&v.description)
        ));
    }
    h.push_str("</tbody></table>");
    h
}

/// The drill-down modal.
///
/// The modal (rather than an inline `<details>` expander) is deliberate:
/// an inline expander changes the row's height, which breaks the sortable
/// table and makes the filter count disagree with what the reader sees.
fn findings_modal(results: &ReconResults) -> String {
    let details = crate::report_view::build_finding_details(results);
    let payload = js_json(&details);

    let mut h = String::new();
    h.push_str(r###"<div id="nc-finding-modal" class="nc-modal" role="dialog" aria-modal="true" aria-hidden="true">
  <div class="nc-modal-backdrop" onclick="closeFindingDetail()"></div>
  <div class="nc-modal-panel">
    <div class="nc-modal-head">
      <div>
        <h3 id="nc-modal-title">Finding</h3>
        <div id="nc-modal-sub" class="muted"></div>
      </div>
      <button class="nc-modal-close" onclick="closeFindingDetail()" aria-label="Close">&times;</button>
    </div>
    <div class="nc-modal-tabs" role="tablist">
      <button class="nc-tab active" data-tab="evidence" onclick="showFindingTab('evidence')">Evidence</button>
      <button class="nc-tab" data-tab="repro" onclick="showFindingTab('repro')">Reproduction</button>
      <button class="nc-tab" data-tab="exploit" onclick="showFindingTab('exploit')">How to exploit</button>
      <button class="nc-tab" data-tab="remediation" onclick="showFindingTab('remediation')">Remediation</button>
      <button class="nc-tab" data-tab="attack" onclick="showFindingTab('attack')">ATT&CK</button>
      <button class="nc-tab" data-tab="adjudication" onclick="showFindingTab('adjudication')">Adjudication</button>
    </div>
    <div class="nc-modal-body">
      <div class="nc-tabpanel active" id="nc-tab-evidence"></div>
      <div class="nc-tabpanel" id="nc-tab-repro"></div>
      <div class="nc-tabpanel" id="nc-tab-exploit"></div>
      <div class="nc-tabpanel" id="nc-tab-remediation"></div>
      <div class="nc-tabpanel" id="nc-tab-attack"></div>
      <div class="nc-tabpanel" id="nc-tab-adjudication"></div>
    </div>
  </div>
</div>"###);

    h.push_str(&format!(
        "<script>const NC_FINDING_DETAILS = {};</script>",
        payload
    ));
    h
}

/// The findings table behaviour plus the drill-down's JavaScript.
fn findings_table_script() -> String {
    r###"<script>
function ncSevRank(s){ const m={CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,INFO:4}; return (m[String(s).trim().toUpperCase()]!==undefined)?m[String(s).trim().toUpperCase()]:9; }
let ncSortCol = 1, ncSortAsc = true;
function sortFindings(col){
  if(ncSortCol === col){ ncSortAsc = !ncSortAsc; } else { ncSortCol = col; ncSortAsc = true; }
  const tb = document.querySelector('#findings-table tbody');
  if(!tb) return;
  const rows = Array.from(tb.querySelectorAll('tr'));
  rows.sort((a,b)=>{
    let va = (a.cells[ncSortCol]?.innerText || '').trim();
    let vb = (b.cells[ncSortCol]?.innerText || '').trim();
    let cmp = (ncSortCol === 0) ? (ncSevRank(va) - ncSevRank(vb)) : va.localeCompare(vb, undefined, {numeric:true});
    return ncSortAsc ? cmp : -cmp;
  });
  rows.forEach(r => tb.appendChild(r));
  document.querySelectorAll('#findings-table th.sortable').forEach((th,i)=>{
    th.classList.remove('sorted-asc','sorted-desc');
    if(i === ncSortCol) th.classList.add(ncSortAsc ? 'sorted-asc' : 'sorted-desc');
  });
}
function filterFindings(){
  const q = (document.getElementById('findings-search')?.value || '').trim().toLowerCase();
  const sev = document.getElementById('findings-sev')?.value || 'all';
  let shown = 0, total = 0;
  document.querySelectorAll('#findings-table tbody tr').forEach(r=>{
    total++;
    const okS = (sev === 'all') || (r.dataset.sev === sev);
    const okQ = !q || (r.dataset.text || '').includes(q);
    const vis = okS && okQ;
    r.style.display = vis ? '' : 'none';
    if(vis) shown++;
  });
  const c = document.getElementById('findings-count');
  if(c) c.textContent = shown + ' of ' + total + ' findings shown';
}
function ncVisibleFindingRows(){
  return Array.from(document.querySelectorAll('#findings-table tbody tr')).filter(r=>r.style.display !== 'none');
}
function ncCsvCell(v){ return '"' + String(v).replace(/"/g,'""') + '"'; }
function ncDownload(content, filename, type){
  const blob = new Blob([content], {type: type + ';charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a);
  setTimeout(()=>URL.revokeObjectURL(url), 1500);
}
function exportFindingsCSV(){
  const rows = ncVisibleFindingRows();
  const lines = [['Severity','Title','Affected','CVE','Confidence','Proof basis','Description'].map(ncCsvCell).join(',')];
  rows.forEach(r=>{ lines.push(Array.from(r.cells).map(c=>ncCsvCell(c.innerText.trim())).join(',')); });
  ncDownload(lines.join('\n'), 'nightcrawler-findings.csv', 'text/csv');
}
function exportFindingsJSON(){
  const rows = ncVisibleFindingRows();
  const out = rows.map(r=>{
    const c = Array.from(r.cells).map(x=>x.innerText.trim());
    return {severity:c[0], title:c[1], affected:c[2], cve:c[3], confidence:c[4], proof_basis:c[5], description:c[6], detail_id:r.dataset.id};
  });
  ncDownload(JSON.stringify(out, null, 2), 'nightcrawler-findings.json', 'application/json');
}

/* ---- interactive finding drill-down ------------------------------------ */
function ncEsc(s){
  return String(s === null || s === undefined ? '' : s)
    .replace(/&/g,'\u0026').replace(/</g,'\u003c').replace(/>/g,'\u003e')
    .replace(/"/g,'\u0022').replace(/'/g,'\u0027');
}
function ncFindingById(id){
  return (window.NC_FINDING_DETAILS || []).find(d => d.id === id) || null;
}
function ncList(items, emptyText){
  if(!items || !items.length) return '<p class="muted">' + ncEsc(emptyText) + '</p>';
  return '<ul>' + items.map(i => '<li>' + ncEsc(i) + '</li>').join('') + '</ul>';
}
function ncCmdBlock(cmd, idx){
  return '<div class="nc-cmd"><button class="nc-cmd-copy" onclick="ncCopyCmd(' + idx + ', this)">Copy</button>' + ncEsc(cmd) + '</div>';
}
function ncCopyCmd(idx, btn){
  const d = ncCurrentFinding();
  const cmd = d && d.exploitation && d.exploitation.commands ? d.exploitation.commands[idx] : '';
  try{
    if(navigator.clipboard && navigator.clipboard.writeText){
      navigator.clipboard.writeText(cmd);
    } else {
      const ta = document.createElement('textarea');
      ta.value = cmd; document.body.appendChild(ta); ta.select();
      document.execCommand('copy'); document.body.removeChild(ta);
    }
    const old = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(()=>{ btn.textContent = old; }, 1200);
  }catch(e){ btn.textContent = 'Ctrl+C'; }
}
let ncCurrentId = null;
function ncCurrentFinding(){ return ncCurrentId ? ncFindingById(ncCurrentId) : null; }
function openFindingDetail(id){
  const d = ncFindingById(id);
  if(!d) return;
  ncCurrentId = id;
  document.getElementById('nc-modal-title').textContent = d.title;
  document.getElementById('nc-modal-sub').innerHTML =
    '<span class="chip" style="background:' + ncEsc(d.severity_color) + '">' + ncEsc(d.severity) + '</span>' +
    '<b>' + ncEsc(d.confidence) + '</b> &middot; ' +
    '<span class="nc-proof ' + ncEsc(d.proof_basis) + '">' + ncEsc(d.proof_basis) + '</span>';
  document.getElementById('nc-tab-evidence').innerHTML = ncEvidencePanel(d);
  document.getElementById('nc-tab-repro').innerHTML = ncReproPanel(d);
  document.getElementById('nc-tab-exploit').innerHTML = ncExploitPanel(d);
  document.getElementById('nc-tab-remediation').innerHTML = ncRemediationPanel(d);
  document.getElementById('nc-tab-attack').innerHTML = ncAttackPanel(d);
  document.getElementById('nc-tab-adjudication').innerHTML = ncAdjudicationPanel(d);
  const m = document.getElementById('nc-finding-modal');
  m.classList.add('open');
  m.setAttribute('aria-hidden','false');
  showFindingTab('evidence');
  document.body.style.overflow = 'hidden';
}
function closeFindingDetail(){
  const m = document.getElementById('nc-finding-modal');
  if(m){ m.classList.remove('open'); m.setAttribute('aria-hidden','true'); }
  document.body.style.overflow = '';
  ncCurrentId = null;
}
function showFindingTab(name){
  document.querySelectorAll('#nc-finding-modal .nc-tab').forEach(t=>{
    t.classList.toggle('active', t.dataset.tab === name);
  });
  document.querySelectorAll('#nc-finding-modal .nc-tabpanel').forEach(p=>{
    p.classList.toggle('active', p.id === 'nc-tab-' + name);
  });
}
function ncEvidencePanel(d){
  let out = '<h4>Proof basis</h4>' +
    '<p><span class="nc-proof ' + ncEsc(d.proof_basis) + '">' + ncEsc(d.proof_basis) + '</span></p>' +
    '<p class="muted">' + ncEsc(d.proof_basis_note) + '</p>';
  out += '<h4>Affected assets</h4>' + ncList(d.affected, 'No asset recorded.');
  out += '<h4>Description</h4><p>' + ncEsc(d.description) + '</p>';
  out += '<h4>Observed evidence</h4><pre>' + ncEsc(d.evidence || '(no evidence recorded)') + '</pre>';
  return out;
}
function ncReproPanel(d){
  let out = '<div class="nc-rail"><strong>Reproduction:</strong> the request below is the one the engagement actually sent. The response is recorded verbatim in the Evidence tab.</div>';
  out += '<h4>Technique</h4><p>' + ncEsc(d.technique || 'not recorded') + '</p>';
  out += '<h4>Parameter</h4><p><code>' + ncEsc(d.parameter || 'none') + '</code></p>';
  if(d.payload){
    out += '<h4>Payload sent during this engagement</h4><pre>' + ncEsc(d.payload) + '</pre>';
  } else {
    out += '<h4>Payload</h4><p class="muted">No single request payload was recorded for this finding.</p>';
  }
  if(d.reference){
    out += '<h4>Reference</h4><p><a href="' + ncEsc(d.reference) + '" target="_blank" rel="noopener">' + ncEsc(d.reference) + '</a></p>';
  }
  return out;
}
function ncExploitPanel(d){
  const g = d.exploitation || {};
  let out = '<div class="nc-rail"><strong>NOT executed against the target.</strong> Everything below is operator guidance for a controlled environment. The engagement never ran these commands against the assessed system.</div>';
  out += '<h4>What an attacker would do</h4><p>' + ncEsc(g.summary || '') + '</p>';
  out += '<h4>Preconditions</h4>' + ncList(g.preconditions, 'None recorded.');
  out += '<h4>Steps</h4>' + ncList(g.steps, 'No steps recorded.');
  if(g.commands && g.commands.length){
    out += '<h4>Commands</h4>';
    g.commands.forEach((c, i) => { out += ncCmdBlock(c, i); });
  }
  out += '<h4>Safety rail</h4><div class="nc-rail">' + ncEsc(g.safety || '') + '</div>';
  return out;
}
function ncRemediationPanel(d){
  let out = '<h4>Remediation</h4>' + ncList(d.remediation, 'No remediation recorded.');
  if(d.reference){
    out += '<h4>Reference</h4><p><a href="' + ncEsc(d.reference) + '" target="_blank" rel="noopener">' + ncEsc(d.reference) + '</a></p>';
  }
  return out;
}
function ncAttackPanel(d){
  let out = '<h4>MITRE ATT&CK</h4><p>' + ncEsc(d.mitre || 'No ATT&CK technique mapped to this finding.') + '</p>';
  out += '<h4>CWE</h4><p>' + ncEsc(d.cwe || 'No CWE mapped.') + '</p>';
  out += '<h4>Known exploit references</h4>' + ncList(d.exploit_sources, 'No public exploit reference was recorded.');
  out += '<h4>Proof basis</h4><p class="muted">' + ncEsc(d.proof_basis_note) + '</p>';
  return out;
}
function ncAdjudicationPanel(d){
  const a = d.adjudication;
  if(!a){
    return '<p class="muted">This finding was not adjudicated. Adjudication runs prosecutor &rarr; defender &rarr; judge over the candidate register; a finding that was never put to that exchange has no verdict to show.</p>';
  }
  let out = '<h4>Verdict</h4><p><b>' + ncEsc(a.verdict) + '</b> &middot; confidence <b>' + ncEsc(a.confidence) + '</b> &middot; decided by <b>' + ncEsc(a.decided_by) + '</b></p>';
  if(a.attributed_to){
    out += '<h4>Established by</h4><p>' + ncEsc(a.attributed_to) + '</p>';
  }
  out += '<h4>Judge&rsquo;s rationale</h4><p>' + ncEsc(a.rationale) + '</p>';
  out += '<h4>Cited evidence</h4>' + ncList(a.cited_evidence, 'No evidence was cited; the engine evidence gate decided this finding.');
  return out;
}
document.addEventListener('keydown', (e) => {
  if(e.key === 'Escape') closeFindingDetail();
});
window.sortFindings = sortFindings;
window.filterFindings = filterFindings;
window.exportFindingsCSV = exportFindingsCSV;
window.exportFindingsJSON = exportFindingsJSON;
window.openFindingDetail = openFindingDetail;
window.closeFindingDetail = closeFindingDetail;
window.showFindingTab = showFindingTab;
window.ncCopyCmd = ncCopyCmd;
document.addEventListener('DOMContentLoaded', () => { filterFindings(); sortFindings(0); });
</script>"###
    .to_string()
}

fn cve_references_block(results: &ReconResults) -> String {
    use crate::report_view;

    let verified = report_view::verified_cves(results);
    let unverified = report_view::unverified_cves(results);

    let mut h = String::new();
    h.push_str(&section_open("CVE / Exploit References", "📚"));

    if verified.is_empty() && unverified.is_empty() && results.cve_refs.is_empty() {
        h.push_str("<p class='muted'>No CVE references.</p>");
        h.push_str(&section_close());
        return h;
    }

    // ---- verified ---------------------------------------------------------
    //
    // A verified CVE matched an observed product *and* an observed version
    // against a published advisory range. Those are the only CVE entries
    // allowed to back a finding.
    h.push_str("<h3>Version-verified advisories</h3>");
    if verified.is_empty() {
        h.push_str(
            "<p class='muted'>No advisory matched an observed product and version. Nothing in \
             this engagement rests on a version comparison.</p>",
        );
    } else {
        h.push_str(&format!(
            "<p>{} advisory/advisories matched the product and version the engagement actually \
             observed. A version match is a <b>lead</b>, not a demonstrated weakness — the \
             proof basis on any such finding is <code>static-analysis-unexecuted</code>.</p>",
            verified.len()
        ));
        h.push_str(r###"<table class="findings-table"><thead><tr><th>Advisory</th><th>Observed product</th><th>Severity</th><th>Summary</th><th>Exploit</th></tr></thead><tbody>"###);
        for cve in &verified {
            let product = match (&cve.product, &cve.version) {
                (p, Some(v)) if !p.is_empty() => format!("{} {}", p, v),
                (p, _) if !p.is_empty() => p.clone(),
                _ => "—".to_string(),
            };
            h.push_str(&format!(
                "<tr><td><a href=\"{}\" target=\"_blank\" rel=\"noopener\"><code>{}</code></a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&cve.url),
                html_escape(&cve.id),
                html_escape(&product),
                html_escape(&cve.severity),
                html_escape(&truncate_chars(&cve.description, 220)),
                if cve.exploit_available {
                    "<span style='color:#f87171;'>public exploit</span>".to_string()
                } else {
                    "<span class='muted'>none recorded</span>".to_string()
                },
            ));
        }
        h.push_str("</tbody></table>");
    }

    // ---- unverified --------------------------------------------------------
    //
    // The NVD fuzzy-keyword endpoint and the mirror search both answer with
    // whatever they felt like. A hit from either has no observed product
    // and no observed version, so it is a *candidate reference* and nothing
    // more. It is shown with that label so nobody reads it as a finding.
    if !unverified.is_empty() {
        h.push_str("<h3>Candidate references — unverified</h3>");
        h.push_str(&format!(
            "<p class='muted'>{} reference(s) came back from a keyword or mirror search. \
             <b>None of them is tied to an observed product and version</b>, and none of them \
             appears in the findings table, the risk score or the remediation tracker. \
             Treat this list as a reading list, not as evidence.</p>",
            unverified.len()
        ));
        h.push_str(r###"<table class="findings-table"><thead><tr><th>Reference</th><th>Match kind</th><th>Severity</th><th>Summary</th></tr></thead><tbody>"###);
        for cve in unverified.iter().take(50) {
            h.push_str(&format!(
                "<tr><td><a href=\"{}\" target=\"_blank\" rel=\"noopener\"><code>{}</code></a></td><td><span class='muted'>{}</span></td><td>{}</td><td>{}</td></tr>",
                html_escape(&cve.url),
                html_escape(&cve.id),
                html_escape(if cve.match_kind.is_empty() {
                    "keyword"
                } else {
                    &cve.match_kind
                }),
                html_escape(&cve.severity),
                html_escape(&truncate_chars(&cve.description, 180)),
            ));
        }
        h.push_str("</tbody></table>");
        if unverified.len() > 50 {
            h.push_str(&format!(
                "<p class='muted'>…and {} more candidate reference(s) in \
                 <code>findings.json</code>.</p>",
                unverified.len() - 50
            ));
        }
    }

    if !results.cve_refs.is_empty() {
        h.push_str("<h3>Search queries issued</h3><ul>");
        for r in &results.cve_refs {
            h.push_str(&format!(
                "<li><b>Query:</b> {} — <b>Engine:</b> {}</li>",
                html_escape(&r.query),
                html_escape(&r.engine)
            ));
        }
        h.push_str("</ul>");
    }

    h.push_str(&section_close());
    h
}

fn ai_decisions_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("AI Agent Decisions", "🧠"));

    // State who drove the engagement before listing the decisions. A list
    // of "AI decisions" that were actually produced by a hard-coded
    // planner is a misrepresentation, and the reader has no way to spot
    // it from the list alone.
    let prov = results.agent_provenance();
    let (badge, badge_style, driver_note) = if prov.is_ai_driven() {
        (
            "AI-DRIVEN",
            "background:#14532d;color:#86efac;border:1px solid #166534",
            format!(
                "The model selected all {} action(s) in the OODA loop.",
                prov.ai_decisions
            ),
        )
    } else if prov.is_planner_only() {
        (
            "PLANNER-ONLY",
            "background:#450a0a;color:#fca5a5;border:1px solid #7f1d1d",
            format!(
                "The NVIDIA endpoint was unreachable. The deterministic evidence-driven \
                 planner selected all {} action(s) — the model did not drive this \
                 engagement.",
                prov.planner_decisions
            ),
        )
    } else if prov.is_mixed() {
        (
            "MIXED",
            "background:#422006;color:#fde047;border:1px solid #854d0e",
            format!(
                "The model selected {} action(s); the deterministic planner selected {} more \
                 (model failure, or a repeated action that doctrine §7 vetoed).",
                prov.ai_decisions, prov.planner_decisions
            ),
        )
    } else {
        (
            "FIXED PHASES",
            "background:#1e293b;color:#cbd5e1;border:1px solid #334155",
            "This run used the fixed-phase module pipeline: no OODA action selection \
             occurred."
                .to_string(),
        )
    };
    h.push_str(&format!(
        "<div style='margin-bottom:14px;padding:10px 14px;border-radius:8px;{}'>\
         <b style='font-size:13px;letter-spacing:.5px;'>{}</b>\
         <div style='margin-top:6px;font-size:13px;opacity:.9;'>{}</div></div>",
        badge_style,
        badge,
        html_escape(&driver_note)
    ));

    if results.ai_decisions.is_empty() {
        h.push_str("<p class='muted'>No AI decisions recorded (agent offline).</p>");
    } else {
        h.push_str("<ol style='padding-left: 20px;'>");
        for d in &results.ai_decisions {
            // Label the origin of each decision so a mixed run is legible
            // turn by turn.
            let source = if d.stage.starts_with("recursive-") {
                ("model", "#86efac")
            } else if d.stage.starts_with("deterministic-") {
                ("deterministic planner", "#fde047")
            } else if d.stage.starts_with("engine-closeout-") {
                // The engine's own budget close-out. It is neither the
                // model's decision nor a planner handover — it is the
                // engine stopping because its work budget was spent, and
                // it must not be dressed up as either of the other two.
                ("engine close-out (budget spent)", "#fca5a5")
            } else {
                ("fixed pipeline", "#cbd5e1")
            };
            h.push_str(&format!(
                "<li style='margin-bottom: 12px;'><b>{}</b> — {}</li>",
                html_escape(&d.decision),
                html_escape(&d.rationale)
            ));
            h.push_str(&format!(
                "<div class='meta'>Stage: {} · selected by: <span style='color:{};'>{}</span></div>",
                html_escape(&d.stage),
                source.1,
                source.0
            ));
        }
        h.push_str("</ol>");
    }
    h.push_str(&section_close());
    h
}

/// The engagement plan the agent wrote — ARTEX's persistent `TodoStore`.
///
/// This is the difference between a module list and a plan: the steps are
/// in the model's own words, they carry the reason each one exists, and
/// they survive across rounds. The operator can see what the agent
/// *intended*, not only what it ran.
fn plan_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Agent Plan", "🗺️"));

    let Some(plan) = &results.plan else {
        h.push_str(
            "<p class='muted'>No plan recorded — this run did not use the planner loop.</p>",
        );
        h.push_str(&section_close());
        return h;
    };

    // The goal anchor.
    let goal_style = if plan.goal.met {
        "background:#14532d;color:#86efac;border:1px solid #166534"
    } else {
        "background:#1e293b;color:#cbd5e1;border:1px solid #334155"
    };
    let goal_state = if plan.goal.met { "MET" } else { "OPEN" };
    h.push_str(&format!(
        "<div style='margin-bottom:14px;padding:10px 14px;border-radius:8px;{}'>\
         <b style='font-size:13px;letter-spacing:.5px;'>GOAL {}</b>\
         <div style='margin-top:6px;font-size:13px;'>{}</div>{}</div>",
        goal_style,
        goal_state,
        html_escape(&plan.goal.statement),
        if plan.goal.proof.is_empty() {
            String::new()
        } else {
            format!(
                "<div class='meta' style='margin-top:6px;'>Proof: {}</div>",
                html_escape(&plan.goal.proof.join("; "))
            )
        }
    ));

    // The route families in flight — the doctrine asks for two or three
    // routes with *different mechanisms*, and the report has to show
    // whether the agent actually did that.
    let families = plan.route_families();
    if !families.is_empty() {
        h.push_str(&format!(
            "<div class='meta' style='margin-bottom:10px;'>Routes in flight: {}</div>",
            html_escape(&families.into_iter().collect::<Vec<_>>().join(", "))
        ));
    }

    // The steps.
    if plan.steps.is_empty() {
        h.push_str("<p class='muted'>The planner recorded no steps.</p>");
    } else {
        h.push_str("<table style='width:100%;border-collapse:collapse;'>");
        h.push_str(
            "<thead><tr><th style='text-align:left;padding:6px;'>Step</th>\
             <th style='text-align:left;padding:6px;'>Status</th>\
             <th style='text-align:left;padding:6px;'>Action</th>\
             <th style='text-align:left;padding:6px;'>Why</th></tr></thead><tbody>",
        );
        for step in &plan.steps {
            let (marker, colour) = match step.status {
                crate::planner::StepStatus::Completed => ("✔", "#86efac"),
                crate::planner::StepStatus::Failed => ("✖", "#fca5a5"),
                crate::planner::StepStatus::Blocked => ("⊘", "#fde047"),
                crate::planner::StepStatus::Ready => ("▶", "#93c5fd"),
                crate::planner::StepStatus::Pending => ("☐", "#cbd5e1"),
            };
            h.push_str(&format!(
                "<tr><td style='padding:6px;vertical-align:top;'>{} {}</td>\
                 <td style='padding:6px;vertical-align:top;color:{};'>{}</td>\
                 <td style='padding:6px;vertical-align:top;'>{}</td>\
                 <td style='padding:6px;vertical-align:top;'>{}</td></tr>",
                marker,
                html_escape(&step.content),
                colour,
                html_escape(&format!("{:?}", step.status).to_lowercase()),
                html_escape(step.action.as_deref().unwrap_or("—")),
                html_escape(&step.why)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // The planner rounds — the model's own account of each turn.
    if !plan.rounds.is_empty() {
        h.push_str("<h3 style='margin-top:18px;font-size:14px;color:#93c5fd;'>Planner rounds</h3>");
        h.push_str("<ol style='padding-left: 20px;'>");
        for r in &plan.rounds {
            // A rejected round is rendered as a refusal, with the engine's
            // reason — not as a round that produced work. The model's own
            // words for a rejected proposal live in the operator trace and
            // nowhere else, so the plan cannot be read as a list of
            // directions that were quietly left undone.
            match &r.rejected {
                Some(reason) => {
                    h.push_str(&format!(
                        "<li style='margin-bottom:8px;'><b>Round {}</b> — <span style='color:#f87171;'>rejected</span>: \
                         {}</li>",
                        r.round,
                        html_escape(reason)
                    ));
                    continue;
                }
                None => {}
            }
            h.push_str(&format!(
                "<li style='margin-bottom:8px;'><b>Round {}</b> — {}</li>",
                r.round,
                html_escape(if r.summary.is_empty() {
                    "(no summary)"
                } else {
                    r.summary.as_str()
                })
            ));
            if !r.intents.is_empty() {
                h.push_str(&format!(
                    "<div class='meta'>Directions: {}</div>",
                    html_escape(&r.intents.join(" · "))
                ));
            }
            if r.goal_met {
                h.push_str(&format!(
                    "<div class='meta'>Goal claim: {}</div>",
                    html_escape(&r.goal_evidence)
                ));
            }
        }
        h.push_str("</ol>");
    }

    h.push_str(&section_close());
    h
}

/// The specialist sub-agents the planner created and the engine ran.
///
/// A sub-agent is a bounded worker inside the engagement's perimeter: it
/// has one objective, a vocabulary the engine intersected with what it
/// can actually execute, and a step budget. Its findings are attributed
/// to it, so the operator can see *which* worker established *which*
/// condition — and so the attack paths can cite the specialist that
/// produced the evidence a step depends on.
fn subagents_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Sub-Agents (Specialist Workers)", "🤖"));

    h.push_str(
        "<p class='muted'>The planner may spawn a <b>specialist</b> when the situation holds two \
         or more fundamentally different open questions. Each specialist has one objective, a \
         bounded action list (intersected with what this engine can actually execute) and a step \
         budget. Every specialist runs inside the same scope gate, egress governor and request \
         budget as the main loop.</p>",
    );

    if results.subagents.is_empty() {
        h.push_str(
            "<p class='muted'>No sub-agents were created in this engagement — the planner kept \
             every question in the main context.</p>",
        );
        h.push_str(&section_close());
        return h;
    }

    for run in &results.subagents {
        let status_colour = match run.status {
            crate::subagent::SubAgentStatus::Completed => "#34d399",
            crate::subagent::SubAgentStatus::Running => "#38bdf8",
            crate::subagent::SubAgentStatus::Planned => "#93c5fd",
            crate::subagent::SubAgentStatus::Failed => "#fbbf24",
            crate::subagent::SubAgentStatus::Rejected => "#f87171",
        };
        h.push_str(&format!(
            "<div class='finding'><h3>{} <span class='chip' style='background:{};color:#0b1220;'>{}</span></h3>",
            html_escape(&run.name),
            status_colour,
            run.status.label()
        ));
        if !run.role.is_empty() {
            h.push_str(&format!(
                "<div class='meta'>Role: {}</div>",
                html_escape(&run.role)
            ));
        }
        if !run.objective.is_empty() {
            h.push_str(&format!(
                "<p><b>Objective:</b> {}</p>",
                html_escape(&run.objective)
            ));
        }
        if !run.actions_allowed.is_empty() {
            h.push_str(&format!(
                "<div class='meta'>Granted vocabulary: {}</div>",
                html_escape(&run.actions_allowed.join(" · "))
            ));
        }
        if !run.note.is_empty() {
            h.push_str(&format!(
                "<div class='meta'>Outcome: {}</div>",
                html_escape(&run.note)
            ));
        }

        if !run.steps.is_empty() {
            h.push_str("<table style='width:100%;margin-top:10px;border-collapse:collapse;'>");
            h.push_str(
                "<tr><th style='text-align:left;padding:6px;'>#</th>\
                 <th style='text-align:left;padding:6px;'>Action</th>\
                 <th style='text-align:left;padding:6px;'>Why</th>\
                 <th style='text-align:left;padding:6px;'>Outcome</th>\
                 <th style='text-align:left;padding:6px;'>Findings</th></tr>",
            );
            for step in &run.steps {
                h.push_str(&format!(
                    "<tr><td style='padding:6px;'>{}</td>\
                     <td style='padding:6px;'><code>{}</code></td>\
                     <td style='padding:6px;'>{}</td>\
                     <td style='padding:6px;'>{}</td>\
                     <td style='padding:6px;'>{}</td></tr>",
                    step.order,
                    html_escape(&step.action),
                    html_escape(&step.rationale),
                    html_escape(&step.outcome),
                    html_escape(&step.findings.join(" · "))
                ));
            }
            h.push_str("</table>");
        } else {
            h.push_str("<p class='muted'>This specialist took no action.</p>");
        }

        if !run.findings.is_empty() {
            h.push_str(&format!(
                "<p><b>Findings established by this specialist:</b> {}</p>",
                html_escape(&run.findings.join(" · "))
            ));
        }
        if !run.evidence.is_empty() {
            h.push_str("<p><b>Evidence notes:</b></p><ul>");
            for e in &run.evidence {
                h.push_str(&format!("<li>{}</li>", html_escape(e)));
            }
            h.push_str("</ul>");
        }
        h.push_str("</div>");
    }

    h.push_str(&section_close());
    h
}

/// The finding adjudication — prosecutor, defender, judge.
///
/// Doctrine §13.5 makes the adversarial gate a requirement: a candidate
/// stays a hypothesis until it has been actively argued down. The three
/// roles and their exchange are rendered here, so the operator can audit
/// *how* each verdict was reached, not just read it.
fn adjudication_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open(
        "Finding Adjudication (Prosecutor · Defender · Judge)",
        "⚖️",
    ));

    h.push_str(
        "<p class='muted'>Before a candidate is reported as a vulnerability it is argued down. \
         The <b>prosecutor</b> argues that it <i>is</i> a vulnerability; the <b>defender</b> \
         argues that it <i>is not</i> along doctrine's five axes (reachability, preconditions, \
         downstream controls, scope, simpler explanation); and the <b>judge</b> adjudicates and \
         owns the final verdict. The judge's citations are checked against the evidence the \
         engagement actually recorded — a verdict that quotes something the run never observed is \
         overruled by the engine's deterministic evidence gate.</p>",
    );

    let Some(adj) = &results.adjudication else {
        h.push_str(
            "<p class='muted'>No adjudication was recorded — this run had no candidate findings, \
             or no model was available to argue the case.</p>",
        );
        h.push_str(&section_close());
        return h;
    };

    h.push_str(&format!(
        "<div class='meta'><b>Verdict authority:</b> {}</div>",
        html_escape(&adj.judged_by)
    ));
    h.push_str(&format!(
        "<div class='meta'><b>Outcome:</b> {}</div>",
        html_escape(&adj.summary)
    ));

    if !adj.upheld.is_empty() {
        h.push_str(
            "<h3 style='margin-top:18px;font-size:14px;color:#86efac;'>Upheld findings</h3>",
        );
        h.push_str("<table style='width:100%;border-collapse:collapse;'>");
        h.push_str(
            "<tr><th style='text-align:left;padding:6px;'>Finding</th>\
             <th style='text-align:left;padding:6px;'>Confidence</th>\
             <th style='text-align:left;padding:6px;'>Decided by</th>\
             <th style='text-align:left;padding:6px;'>Cited evidence</th>\
             <th style='text-align:left;padding:6px;'>Rationale</th>\
             <th style='text-align:left;padding:6px;'>Established by</th></tr>",
        );
        for j in &adj.upheld {
            let colour = match j.confidence.as_str() {
                "CONFIRMED" => "#ef4444",
                "LIKELY" => "#f97316",
                "POSSIBLE" => "#fbbf24",
                _ => "#64748b",
            };
            // The cited evidence is shown so the operator can check the
            // citation themselves rather than take the verdict on trust.
            //
            // The decider comes from the adjudication module, which knows
            // whether the model's citations held. A verdict the engine's
            // evidence gate took back is **not** presented as the model's
            // decision: the citations are shown as *overruled*, because a
            // citation array in the record proves only that the model
            // spoke, not that the model decided.
            let decider = crate::adjudication::judgement_decider(j);
            let engine_decided = decider == crate::adjudication::ENGINE_GATE;
            let (decider_html, cited) = if engine_decided {
                let detail = if j.evidence.is_empty() {
                    "<span class='muted'>— (no model citation: the engine's gate decided \
                     this one)</span>"
                        .to_string()
                } else {
                    format!(
                        "<span class='muted'>— (overruled: the engine's gate decided this one. \
                         The model cited:</span>{}",
                        j.evidence
                            .iter()
                            .map(|e| format!("<div><code>{}</code></div>", html_escape(e)))
                            .collect::<Vec<String>>()
                            .join("")
                    )
                };
                (
                    "<span class='muted'>engine evidence gate</span>".to_string(),
                    detail,
                )
            } else {
                (
                    "model judge".to_string(),
                    j.evidence
                        .iter()
                        .map(|e| format!("<div><code>{}</code></div>", html_escape(e)))
                        .collect::<Vec<String>>()
                        .join(""),
                )
            };
            h.push_str(&format!(
                "<tr><td style='padding:6px;vertical-align:top;'>{}</td>\
                 <td style='padding:6px;vertical-align:top;'><span class='chip' style='background:{};color:#0b1220;'>{}</span></td>\
                 <td style='padding:6px;vertical-align:top;'>{}</td>\
                 <td style='padding:6px;vertical-align:top;'>{}</td>\
                 <td style='padding:6px;vertical-align:top;'>{}</td>\
                 <td style='padding:6px;vertical-align:top;'>{}</td></tr>",
                html_escape(&j.finding),
                colour,
                html_escape(&j.confidence),
                decider_html,
                cited,
                html_escape(&j.rationale),
                html_escape(j.attributed_to.as_deref().unwrap_or("main agent"))
            ));
        }
        h.push_str("</table>");
    }

    if !adj.rejected.is_empty() {
        h.push_str(
            "<h3 style='margin-top:18px;font-size:14px;color:#f87171;'>Rejected findings</h3>",
        );
        h.push_str(
            "<p class='muted'>These candidates were claimed and did not survive the gate. They \
             are kept, not deleted: the operator is entitled to see what was asserted and why it \
             did not stand.</p>",
        );
        for r in &adj.rejected {
            h.push_str(&format!(
                "<div class='finding'><h3>{}</h3>\
                 <div class='meta'>Severity: {:?} | Claimed confidence: {}</div>\
                 <p><b>Verdict:</b> {}</p>",
                html_escape(&r.title),
                r.severity,
                html_escape(&r.original_confidence),
                html_escape(&r.reason)
            ));
            if let Some(who) = r.attributed_to.as_deref() {
                h.push_str(&format!(
                    "<div class='meta'>Claimed by specialist: {}</div>",
                    html_escape(who)
                ));
            }
            if !r.prosecution.is_empty() {
                h.push_str(&format!(
                    "<p><b>Prosecution:</b> {}</p>",
                    html_escape(&r.prosecution)
                ));
            }
            if !r.defence.is_empty() {
                h.push_str(&format!(
                    "<p><b>Defence:</b> {}</p>",
                    html_escape(&r.defence)
                ));
            }
            h.push_str("</div>");
        }
    }

    h.push_str(&section_close());
    h
}

fn pivot_log_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Pivot Log", "🔄"));

    if results.pivots.is_empty() {
        h.push_str("<p class='muted'>No pivots performed.</p>");
    } else {
        h.push_str("<ol style='padding-left: 20px;'>");
        for p in &results.pivots {
            h.push_str(&format!(
                "<li style='margin-bottom: 8px;'><b>Pivot to:</b> {} (Domain)</li>",
                html_escape(&p.domain)
            ));
            if let Some(dns) = &p.dns {
                h.push_str(&format!(
                    "<div class='meta'>DNS records: {}</div>",
                    dns.records.len()
                ));
            }
            if !p.dorks.is_empty() {
                h.push_str(&format!("<div class='meta'>Dorks: {}</div>", p.dorks.len()));
            }
        }
        h.push_str("</ol>");
    }
    h.push_str(&section_close());
    h
}

/// Executive summary — the AI adversary's narrative briefing, or a
/// rule-based equivalent when the NVIDIA endpoint was unavailable.
fn exec_summary_block(results: &ReconResults) -> String {
    use crate::report_view;

    let mut h = String::new();
    h.push_str(&section_open("Executive Summary / Analysis", "🧠"));

    // The register is the single authority on "how many findings are
    // there". The summary, the risk score and the findings table all ask
    // the same question, so they ask the *same* function.
    let findings = report_view::defensible_findings(results);

    // Risk headline strip so the summary is actionable at a glance.
    let crit = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Critical))
        .count();
    let high = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::High))
        .count();
    let score = compute_risk_score(results);
    let rating = if crit > 0 {
        ("CRITICAL", "#ef4444")
    } else if high > 0 {
        ("HIGH", "#f97316")
    } else if !findings.is_empty() {
        ("MODERATE", "#fbbf24")
    } else {
        ("LOW", "#22d3ee")
    };
    h.push_str(&format!(
        r###"<div style="display:flex;gap:14px;flex-wrap:wrap;margin-bottom:14px;">
<div style="flex:1;min-width:180px;background:var(--panel);border:1px solid var(--border);border-left:4px solid {color};border-radius:8px;padding:12px 14px;">
<div style="font-size:1.5rem;font-weight:800;color:{color};">{rating}</div>
<div class="muted" style="font-size:12px;">OVERALL RISK RATING</div>
</div>
<div style="flex:1;min-width:180px;background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 14px;">
<div style="font-size:1.5rem;font-weight:800;">{score}<span style="font-size:0.9rem;color:var(--muted);">/100</span></div>
<div class="muted" style="font-size:12px;">RISK SCORE</div>
</div>
<div style="flex:1;min-width:180px;background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 14px;">
<div style="font-size:1.5rem;font-weight:800;">{crit}</div>
<div class="muted" style="font-size:12px;">CRITICAL FINDINGS</div>
</div>
<div style="flex:1;min-width:180px;background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 14px;">
<div style="font-size:1.5rem;font-weight:800;">{paths}</div>
<div class="muted" style="font-size:12px;">ATTACK PATHS</div>
</div>
</div>"###,
        color = rating.1,
        rating = rating.0,
        score = score,
        crit = crit,
        paths = results.attack_paths.len(),
    ));

    // ---- who drove the engagement -----------------------------------------
    //
    // The summary must not claim the agent was offline when the decision
    // log says the model drove the engagement. `ai_report` is the model's
    // *narrative*; it is not the record of whether the model acted. The
    // decision log is the record, so provenance is derived from it.
    let prov = results.agent_provenance();
    let (driver_label, driver_style, driver_text) = if prov.is_ai_driven() {
        (
            "AI-DRIVEN",
            "background:#14532d;color:#86efac;border:1px solid #166534",
            format!(
                "The model selected all {} action(s) in the OODA loop. The sequence of \
                 decisions is reproduced verbatim in the <b>AI Agent Decisions</b> section.",
                prov.ai_decisions
            ),
        )
    } else if prov.is_planner_only() {
        (
            "PLANNER-ONLY",
            "background:#450a0a;color:#fca5a5;border:1px solid #7f1d1d",
            format!(
                "The NVIDIA endpoint was unreachable. The deterministic evidence-driven \
                 planner selected all {} action(s) — the model did not drive this \
                 engagement.",
                prov.planner_decisions
            ),
        )
    } else if prov.is_mixed() {
        (
            "MIXED",
            "background:#422006;color:#fde047;border:1px solid #854d0e",
            format!(
                "The model selected {} action(s); the deterministic planner selected {} more \
                 (model failure, or a repeated action that doctrine §7 vetoed).",
                prov.ai_decisions, prov.planner_decisions
            ),
        )
    } else {
        (
            "FIXED PHASES",
            "background:#1e293b;color:#cbd5e1;border:1px solid #334155",
            "This run used the fixed-phase module pipeline: no OODA action selection \
             occurred."
                .to_string(),
        )
    };
    h.push_str(&format!(
        "<div style='margin-bottom:14px;padding:10px 14px;border-radius:8px;{}'>\
         <b style='font-size:13px;letter-spacing:.5px;'>{}</b>\
         <div style='margin-top:6px;font-size:13px;opacity:.9;'>{}</div></div>",
        driver_style,
        driver_label,
        html_escape(&driver_text)
    ));

    // ---- the assessment itself --------------------------------------------
    if let Some(ai) = &results.ai_report {
        // The model's own closing assessment, clearly labelled as such.
        h.push_str("<h3>Agent assessment</h3>");
        h.push_str(&md_to_html(ai));
    } else {
        // No closing narrative from the model. That is not the same thing as
        // "the agent was offline" — the model may have driven every round
        // and simply not produce a prose summary. Fall back to a
        // content-driven summary built from what the engagement actually
        // established, exercised and left open.
        h.push_str(&exec_summary_body(results, &findings));
    }
    h.push_str(&section_close());
    h
}

/// The content-driven executive summary.
///
/// Built from the register, the coverage ledger and the probe counters — so
/// it states what happened rather than what the run *would* have liked to
/// report.
fn exec_summary_body(results: &ReconResults, findings: &[&VulnFinding]) -> String {
    use crate::report_view;

    let mut h = String::new();

    let crit = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Critical))
        .count();
    let high = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::High))
        .count();
    let med = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Medium))
        .count();
    let low = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Low | Severity::Info))
        .count();
    let notes = report_view::hardening_notes(results).len();

    // ---- what was established ---------------------------------------------
    h.push_str("<h3>What the engagement established</h3>");
    if findings.is_empty() {
        h.push_str(&format!(
            "<p>No vulnerability met the reporting bar (doctrine §13.5/§13.6). \
             {} probe(s) were executed and {} hardening note(s) were recorded — \
             the observations are listed in their own sections, and the absence \
             of a finding is not a claim that the surface is clean.</p>",
            results.redteam.count(),
            notes
        ));
    } else {
        h.push_str(&format!(
            "<p><b>{}</b> finding(s) survived adjudication: {crit} critical, {high} high, \
             {med} medium, {low} low/informational. The remediation tracker below is \
             the working checklist; each row links to the evidence that established it.</p>",
            findings.len()
        ));
        h.push_str("<ul>");
        for v in findings.iter().take(8) {
            h.push_str(&format!(
                "<li style='margin-bottom:4px;'><span class='chip' style='background:{}'>{}</span> \
                 <b>{}</b> — <span class='muted'>{}</span> \
                 <span class='muted'>({} · {})</span></li>",
                sev_color(&v.severity),
                sev_label(&v.severity),
                html_escape(&v.title),
                html_escape(&v.affected),
                html_escape(&v.confidence),
                report_view::proof_basis(results, v).label()
            ));
        }
        h.push_str("</ul>");
        if findings.len() > 8 {
            h.push_str(&format!(
                "<p class='muted'>…and {} more, listed in the <b>All Findings</b> table.</p>",
                findings.len() - 8
            ));
        }
    }

    // ---- what was exercised ------------------------------------------------
    let open_ports = results.ports.iter().filter(|p| p.open).count();
    h.push_str("<h3>What was exercised</h3>");
    h.push_str(&format!(
        "<p>{} open port(s) · {} subdomain(s) · {} endpoint(s) and {} parameter(s) probed \
         against {} HTTP request(s) · {} coverage-ledger entr(ies) recorded.</p>",
        open_ports,
        results.subdomains.len(),
        results.redteam.endpoints_tested,
        results.redteam.parameters_tested,
        results.redteam.requests_issued,
        results.coverage.len()
    ));

    // ---- what remains open -------------------------------------------------
    //
    // An absent finding is never a clean surface (doctrine §15). The gaps
    // say which (surface, risk class) pairs were applicable but not
    // answered.
    let gaps: Vec<&crate::coverage::CoverageEntry> = results
        .coverage
        .iter()
        .filter(|e| e.gap_reason().is_some())
        .collect();
    h.push_str("<h3>What remains open</h3>");
    if gaps.is_empty() {
        h.push_str(
            "<p class='muted'>No open coverage gap was recorded: every (surface, risk class) \
             pair the ledger holds was either reported, tested clean, or ruled out with a \
             recorded reason.</p>",
        );
    } else {
        h.push_str(&format!(
            "<p>{} coverage gap(s) remain. These are <b>not</b> clean surfaces — they are \
             questions this engagement did not answer.</p>",
            gaps.len()
        ));
        h.push_str("<ul>");
        for g in gaps.iter().take(8) {
            h.push_str(&format!(
                "<li><code>{}</code> · <b>{}</b> — <span class='muted'>{}</span></li>",
                html_escape(&g.surface),
                html_escape(&g.risk_area),
                html_escape(&g.gap_reason().unwrap_or_default())
            ));
        }
        h.push_str("</ul>");
        if gaps.len() > 8 {
            h.push_str(&format!(
                "<p class='muted'>…and {} more — the full ledger is in the \
                 <b>Red Team Assessment</b> section.</p>",
                gaps.len() - 8
            ));
        }
    }

    // The engine's own gap list sits beside the ledger's, because they
    // answer different questions. The ledger says which (surface, risk
    // class) pairs a probe did not settle; the engine's list says which
    // **primitives never ran at all** — an NSE family that was never
    // dispatched, a local privilege surface that was never enumerated.
    //
    // Both are rendered here and only here: doctrine §20.5 says a table is
    // rendered once and every other section points at it.
    let engine_gaps: Vec<&crate::modules::recursive_agent::CoverageGap> = results
        .coverage_gaps
        .iter()
        .filter(|g| {
            let sev = g.severity.to_ascii_lowercase();
            sev == "critical" || sev == "high"
        })
        .collect();
    if !engine_gaps.is_empty() {
        h.push_str(&format!(
            "<p><b>{} CRITICAL/HIGH work item(s) were never executed.</b> These are the \
             primitives the engine had available and never dispatched — their absence \
             from the findings register is not evidence that the surface is clean:</p>",
            engine_gaps.len()
        ));
        h.push_str("<ul>");
        for g in engine_gaps.iter().take(8) {
            h.push_str(&format!(
                "<li><span class='chip' style='background:{}'>{}</span> {} \
                 <span class='muted'>(would close it: {})</span></li>",
                if g.severity.eq_ignore_ascii_case("critical") {
                    "#7f1d1d"
                } else {
                    "#78350f"
                },
                html_escape(&g.severity),
                html_escape(&g.description),
                html_escape(&g.suggested_actions.join(", "))
            ));
        }
        h.push_str("</ul>");
        if engine_gaps.len() > 8 {
            h.push_str(&format!(
                "<p class='muted'>…and {} more — the full list is in the \
                 <b>Limitations</b> section.</p>",
                engine_gaps.len() - 8
            ));
        }
    }

    // ---- attack paths ------------------------------------------------------
    h.push_str("<h3>Attack paths</h3>");
    if results.attack_paths.is_empty() {
        h.push_str(
            "<p class='muted'>No attack path was established. The engine did not manufacture \
             a chain from unrelated observations: a path is only recorded when its steps \
             chain proven conditions.</p>",
        );
    } else {
        h.push_str(&format!(
            "<p>{} attack path(s) were established as <b>existence-proof chains</b> — each \
             step proves that a condition holds, not that a payload was delivered. \
             Exploitation guidance is provided separately and was <b>not</b> executed \
             against the target.</p>",
            results.attack_paths.len()
        ));
    }

    h
}

/// Summarise the scope-enforcement refusals.
///
/// The refusals are real engagement evidence — the operator needs to know
/// the perimeter held — but the raw list is long and repetitive (one entry
/// per refused probe, often the same host). Grouping by host and capping
/// the detail keeps the fact without turning the section into a wall.
fn scope_denial_summary(denials: &[String]) -> String {
    use std::collections::BTreeMap;

    const MAX_DETAIL: usize = 10;

    /// Pull the host out of a denial string, which may be a bare URL or a
    /// URL with a reason appended.
    fn host_of(entry: &str) -> String {
        let token = entry
            .split_whitespace()
            .find(|t| t.starts_with("http://") || t.starts_with("https://"))
            .unwrap_or(entry);
        let no_scheme = token
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        let host = no_scheme.split('/').next().unwrap_or(no_scheme);
        host.split('@').next_back().unwrap_or(host).to_string()
    }

    let mut by_host: BTreeMap<String, usize> = BTreeMap::new();
    for d in denials {
        *by_host.entry(host_of(d)).or_insert(0) += 1;
    }

    let mut h = String::new();
    h.push_str(&format!(
        "<p>{} request(s) were refused by the scope gate before a socket was opened. \
         The refusal is the perimeter working: the request was never dialled.</p>",
        denials.len()
    ));

    // The host breakdown is the part an operator acts on — it names the
    // third-party hosts the target tried to pull the engagement into.
    if by_host.len() > 1 || by_host.values().any(|c| *c > 1) {
        h.push_str(
            "<table><thead><tr><th>Refused host</th><th>Refused requests</th></tr></thead><tbody>",
        );
        for (host, count) in &by_host {
            h.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td></tr>",
                html_escape(host),
                count
            ));
        }
        h.push_str("</tbody></table>");
    }

    if denials.len() > MAX_DETAIL {
        h.push_str(&format!(
            "<details><summary class='muted'>Show the first {MAX_DETAIL} refusals \
             (of {})</summary><ul>",
            denials.len()
        ));
    } else {
        h.push_str("<ul>");
    }
    for d in denials.iter().take(MAX_DETAIL) {
        h.push_str(&format!("<li class='muted'>{}</li>", html_escape(d)));
    }
    h.push_str("</ul>");
    if denials.len() > MAX_DETAIL {
        h.push_str("</details>");
    }
    h
}

fn scope_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Scope & Authorization", "🎯"));
    h.push_str(&format!(
        r###"<table>
<thead><tr><th>Parameter</th><th>Value</th></tr></thead>
<tbody>
<tr><td><b>Authorized target</b></td><td><code>{}</code></td></tr>
<tr><td><b>Target type</b></td><td>{}</td></tr>
<tr><td><b>Resolved IP</b></td><td>{}</td></tr>
<tr><td><b>Host / hostname</b></td><td>{}</td></tr>
<tr><td><b>Registrable domain</b></td><td>{}</td></tr>
<tr><td><b>Assessment start</b></td><td>{}</td></tr>
<tr><td><b>Assessment duration</b></td><td>{}s</td></tr>
<tr><td><b>Agent</b></td><td>{}</td></tr>
<tr><td><b>Engine</b></td><td>{} v{}</td></tr>
<tr><td><b>Authorization basis</b></td><td>Operator-supplied target — operator attests ownership or explicit authorization</td></tr>
<tr><td><b>Safety profile</b></td><td>Simulation only — read-only reconnaissance, rate-limited enumeration, no destructive action</td></tr>
<tr><td><b>Out-of-scope</b></td><td>Other organizations' assets, unrelated registrable domains, uncontrolled credential attacks, denial of service</td></tr>
</tbody>
</table>"###,
        html_escape(&results.target.input),
        html_escape(&results.target.input_kind),
        html_escape(
            &results
                .target
                .ip
                .map(|i| i.to_string())
                .unwrap_or_else(|| "unresolved".into())
        ),
        html_escape(results.target.hostname.as_deref().unwrap_or("-")),
        html_escape(results.target.inferred_domain.as_deref().unwrap_or("-")),
        html_escape(&results.meta.started_at),
        results.meta.duration_secs,
        html_escape(
            results
                .ai_model
                .as_deref()
                .unwrap_or("deterministic planner (no model connected)")
        ),
        html_escape(&results.meta.tool),
        html_escape(&results.meta.version),
    ));

    // The refusals belong in the scope section: they are the perimeter's
    // own record, and the operator reads them here rather than hunting for
    // them further down the report.
    if !results.scope_denials.is_empty() {
        h.push_str("<h3>Scope enforcement</h3>");
        h.push_str(&scope_denial_summary(&results.scope_denials));
    }

    h.push_str(&section_close());
    h
}

fn methodology_block() -> String {
    let mut h = String::new();
    h.push_str(&section_open("Methodology", "📖"));
    h.push_str(r###"
<p>This report was generated by <b>NightCrawler</b>, an autonomous adversary simulation agent that simulates the complete cyber kill chain:</p>
<ol style="padding-left: 20px; margin: 12px 0;">
<li><b>Reconnaissance</b> — Passive/active intelligence gathering, attack surface mapping</li>
<li><b>Initial Access</b> — Exploit validation, credential testing, supply chain analysis</li>
<li><b>Privilege Escalation</b> — Local/remote escalation paths, token abuse</li>
<li><b>Lateral Movement</b> — Pass-the-hash/ticket, application-layer pivoting</li>
<li><b>Persistence</b> — Implant simulation, scheduled tasks, WMI, cloud backdoors</li>
<li><b>Impact</b> — Data staging/exfil simulation, ransomware encryption simulation</li>
</ol>
<p>All findings are evidence-based with confidence ratings. Exploitation is simulated (read-only, proof-of-concept only).</p>
"###);
    h.push_str(&section_close());
    h
}

fn limitations_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Limitations", "⚠️"));
    h.push_str(
        r###"
<ul style="padding-left: 20px;">
<li>Simulation only — no actual exploitation or data exfiltration performed</li>
<li>Passive/active reconnaissance limited to authorized scope</li>
<li>Credential attacks simulated via evidence correlation, not brute force</li>
<li>Cloud/container assessment requires appropriate permissions</li>
<li>Zero-day vulnerabilities not covered (signature-based detection only)</li>
<li>Encrypted traffic analysis limited to certificate metadata</li>
<li>Results represent point-in-time assessment</li>
"###,
    );

    // The agent's own limits belong in the limitations section. If the
    // NVIDIA endpoint was unreachable, the deterministic planner drove the
    // engagement instead of the model — the reader must be told, because
    // "the AI chose this action" and "a fixed rule chose this action" are
    // different claims about the same run.
    let prov = results.agent_provenance();
    if prov.is_planner_only() {
        h.push_str(&format!(
            "<li><b>Action selection was not model-driven.</b> The NVIDIA endpoint was \
             unreachable, so the deterministic evidence-driven planner selected all \
             {} action(s). The attack path reflects the planner's priority order, \
             not an adversary's own judgement.</li>",
            prov.planner_decisions
        ));
    } else if prov.is_mixed() {
        h.push_str(&format!(
            "<li><b>Partial model control.</b> The model selected {} action(s); the \
             deterministic planner selected {} more (model failures or a repeated \
             action that doctrine §7 vetoed).</li>",
            prov.ai_decisions, prov.planner_decisions
        ));
    }

    // How the engagement ended.
    //
    // Doctrine §7: an engagement that ends without saying why it ended is an
    // engagement whose coverage cannot be reasoned about. And doctrine §15:
    // an absent finding is never a clean surface. A run that stopped on its
    // work budget with high-severity gaps still open is *incomplete*, and
    // the report must not let the reader mistake the truncated coverage for
    // a clean target.
    if !results.completion_reason.trim().is_empty() {
        let reason = html_escape(&results.completion_reason);
        let incomplete = results.completion_reason.contains("INCOMPLETE")
            || results
                .completion_reason
                .contains("coverage gaps still open");
        let label = if incomplete {
            "The assessment is <b>INCOMPLETE</b>"
        } else {
            "The assessment closed cleanly"
        };
        h.push_str(&format!(
            "<li><b>How the engagement ended.</b> {label}. Terminal reason: <code>{reason}</code></li>"
        ));
    }

    // The engine's own gap list. The high-severity entries are the ones
    // that matter: a CRITICAL/HIGH gap is a surface that was never
    // examined, and listing it is the difference between "we looked and
    // found nothing" and "we never looked".
    //
    // The list itself is rendered once, in the executive summary's
    // *What remains open* block (doctrine §20.5 — a table is rendered
    // once and every other section points at it). Here the section only
    // carries the count and the pointer.
    let open_high = results
        .coverage_gaps
        .iter()
        .filter(|g| {
            let sev = g.severity.to_ascii_lowercase();
            sev == "critical" || sev == "high"
        })
        .count();
    if open_high > 0 {
        h.push_str(&format!(
            "<li><b>{open_high} CRITICAL/HIGH work item(s) were never executed.</b> These \
             surfaces were <i>not</i> examined — their absence from the findings register \
             is not evidence that they are clean. The list is in <b>Executive Summary → \
             What remains open</b>.</li>"
        ));
    }

    h.push_str("</ul>");
    h.push_str(&section_close());
    h
}

// =============================================================================
// Data Builder Functions
// =============================================================================

pub fn compute_risk_score(results: &ReconResults) -> u32 {
    // Only defensible findings carry risk. A hardening note (a permissive
    // CORS wildcard, for example) is a real observation but doctrine §13.6
    // says it is not a standalone finding — counting it here inflated the
    // score and made a report read worse than the evidence warranted.
    let mut score = 0u32;
    for v in crate::report_view::defensible_findings(results) {
        score += match v.severity {
            Severity::Critical => 25,
            Severity::High => 15,
            Severity::Medium => 8,
            Severity::Low => 3,
            Severity::Info => 1,
        };
    }
    // Cap at 100
    score.min(100)
}

#[derive(Serialize)]
struct AttackSurfaceNode {
    id: String,
    label: String,
    kind: String,
    label_full: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cve: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    affected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    confidence: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    api_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    degree: usize,
}

#[derive(Serialize)]
struct AttackSurfaceLink {
    source: String,
    target: String,
    #[serde(rename = "type")]
    link_type: String,
}

fn build_attack_surface_nodes(results: &ReconResults) -> Vec<AttackSurfaceNode> {
    let mut nodes = Vec::new();

    // Target node
    nodes.push(AttackSurfaceNode {
        id: "target".to_string(),
        label: results.target.input.clone(),
        kind: "target".to_string(),
        label_full: results.target.input.clone(),
        port: None,
        service: None,
        severity: None,
        cve: None,
        affected: None,
        confidence: None,
        description: None,
        evidence: None,
        method: None,
        path: None,
        api_type: None,
        auth_required: None,
        url: None,
        degree: 0,
    });

    // Subdomains
    for (i, sub) in results.subdomains.iter().enumerate() {
        nodes.push(AttackSurfaceNode {
            id: format!("sub-{}", i),
            label: sub.name.clone(),
            kind: "subdomain".to_string(),
            label_full: sub.name.clone(),
            port: None,
            service: None,
            severity: None,
            cve: None,
            affected: None,
            confidence: None,
            description: Some(format!("Source: {}", sub.source)),
            evidence: None,
            method: None,
            path: None,
            api_type: None,
            auth_required: None,
            url: Some(format!("http://{}", sub.name)),
            degree: 0,
        });
    }

    // Open ports / services
    for p in &results.ports {
        if p.open {
            let kind = match p.port {
                80 | 443 | 8080 | 8443 | 3000 | 5000 | 8000 | 8081 => "web",
                21 | 23 | 25 | 110 | 143 | 993 | 995 | 465 | 587 => "infra",
                3306 | 5432 | 1433 | 27017 | 6379 | 11211 => "db",
                389 | 636 | 3268 => "ldap",
                445 | 139 => "smb",
                161 | 162 => "snmp",
                22 | 3389 | 5900 | 5901 => "remote",
                _ => "service",
            };

            nodes.push(AttackSurfaceNode {
                id: format!("port-{}", p.port),
                label: format!("{}/{}", p.port, p.service),
                kind: kind.to_string(),
                label_full: format!(
                    "{} ({}:{})",
                    p.service,
                    p.product.as_deref().unwrap_or("?"),
                    p.version.as_deref().unwrap_or("?")
                ),
                port: Some(p.port),
                service: Some(p.service.clone()),
                severity: None,
                cve: None,
                affected: None,
                confidence: None,
                description: None,
                evidence: None,
                method: None,
                path: None,
                api_type: None,
                auth_required: None,
                url: None,
                degree: 0,
            });
        }
    }

    // Vulnerabilities
    for (i, v) in crate::report_view::defensible_findings(results)
        .iter()
        .enumerate()
    {
        nodes.push(AttackSurfaceNode {
            id: format!("vuln-{}", i),
            label: truncate_chars(&v.title, 22),
            kind: "vuln".to_string(),
            label_full: v.title.clone(),
            port: None,
            service: None,
            severity: Some(format!("{:?}", v.severity)),
            cve: v.cve.clone(),
            affected: Some(v.affected.clone()),
            confidence: Some(v.confidence.parse().unwrap_or(0)),
            description: Some(v.description.clone()),
            evidence: Some(v.evidence.clone()),
            method: None,
            path: None,
            api_type: None,
            auth_required: None,
            url: None,
            degree: 0,
        });
    }

    // API endpoints
    for (i, ep) in results.api_endpoints.iter().enumerate() {
        nodes.push(AttackSurfaceNode {
            id: format!("api-{}", i),
            label: format!("{} {}", ep.method, ep.path),
            kind: "api".to_string(),
            label_full: format!(
                "{} {} ({})",
                ep.method,
                ep.path,
                api_type_label(&ep.api_type)
            ),
            port: None,
            service: None,
            severity: None,
            cve: None,
            affected: None,
            confidence: None,
            description: None,
            evidence: None,
            method: Some(ep.method.clone()),
            path: Some(ep.path.clone()),
            api_type: Some(api_type_label(&ep.api_type).to_string()),
            auth_required: Some(ep.auth_required),
            url: None,
            degree: 0,
        });
    }

    nodes
}

fn build_attack_surface_links(results: &ReconResults) -> Vec<AttackSurfaceLink> {
    let mut links = Vec::new();

    // Target -> Subdomains
    for i in 0..results.subdomains.len() {
        links.push(AttackSurfaceLink {
            source: "target".to_string(),
            target: format!("sub-{}", i),
            link_type: "recon".to_string(),
        });
    }

    // Vulnerabilities -> Affected services
    for (i, v) in crate::report_view::defensible_findings(results)
        .iter()
        .enumerate()
    {
        for p in &results.ports {
            if p.open && v.affected.contains(&p.port.to_string()) {
                links.push(AttackSurfaceLink {
                    source: format!("port-{}", p.port),
                    target: format!("vuln-{}", i),
                    link_type: "exploit".to_string(),
                });
            }
        }
    }

    links
}

#[derive(Serialize)]
struct KillChainPhase {
    id: String,
    status: String,
    details: String,
}

fn build_kill_chain_phases(results: &ReconResults) -> Vec<KillChainPhase> {
    use crate::report_view;

    let mut phases = Vec::new();

    // The register is the authority on "was this stage reached with a
    // result?". A stage the engagement never entered is **not reached** —
    // it is not "pending", because pending implies the work is queued and
    // will happen. The distinction matters to the operator: a graph that
    // shows six live stages after a recon-only run misrepresents the
    // engagement as six stages deep.
    let findings = report_view::defensible_findings(results);

    let has_recon = !results.subdomains.is_empty()
        || !results.ports.is_empty()
        || !results.http.is_empty()
        || !results.subdirs.is_empty();
    let crit_high = findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Critical | Severity::High))
        .count();
    let has_initial = crit_high > 0;
    let has_any_finding = !findings.is_empty();

    // A stage is "reached" when the engagement produced evidence for it.
    let path_has = |needle: &str| -> bool {
        results.attack_paths.iter().any(|p| {
            p.steps.iter().any(|s| {
                let tool = s.tool.as_deref().unwrap_or("").to_ascii_lowercase();
                let title = s.title.to_ascii_lowercase();
                tool.contains(needle) || title.contains(needle)
            })
        })
    };
    let rec_has = |needle: &str| -> bool {
        results.exploitation_recommendations.iter().any(|r| {
            let hay = format!("{} {}", r.title, r.description).to_ascii_lowercase();
            hay.contains(needle)
        })
    };

    let has_priv = path_has("priv") || rec_has("privileg");
    let has_lateral = path_has("lateral") || rec_has("lateral");
    let has_persist = path_has("persist") || rec_has("persist");
    let has_impact = path_has("impact") || rec_has("impact") || rec_has("exfil");

    let status_for = |reached: bool, partial: bool| -> &'static str {
        if reached {
            "completed"
        } else if partial {
            "active"
        } else {
            "not-reached"
        }
    };

    phases.push(KillChainPhase {
        id: "recon".to_string(),
        status: status_for(has_recon, false).to_string(),
        details: format!(
            "{} subdomain(s), {} open port(s), {} web service(s)",
            results.subdomains.len(),
            results.ports.iter().filter(|p| p.open).count(),
            results.http.len()
        ),
    });
    phases.push(KillChainPhase {
        id: "initial".to_string(),
        status: status_for(has_initial, has_any_finding).to_string(),
        details: format!(
            "{crit_high} critical/high finding(s), {} finding(s) in total",
            findings.len()
        ),
    });
    phases.push(KillChainPhase {
        id: "privilege".to_string(),
        status: status_for(has_priv, false).to_string(),
        details: if has_priv {
            "Privilege-escalation condition proven".to_string()
        } else {
            "No privilege-escalation condition was established".to_string()
        },
    });
    phases.push(KillChainPhase {
        id: "lateral".to_string(),
        status: status_for(has_lateral, false).to_string(),
        details: if has_lateral {
            "Lateral-movement condition proven".to_string()
        } else {
            "No lateral-movement condition was established".to_string()
        },
    });
    phases.push(KillChainPhase {
        id: "persist".to_string(),
        status: status_for(has_persist, false).to_string(),
        details: if has_persist {
            "Persistence condition proven".to_string()
        } else {
            "No persistence condition was established".to_string()
        },
    });
    phases.push(KillChainPhase {
        id: "impact".to_string(),
        status: status_for(has_impact, false).to_string(),
        details: if has_impact {
            "Impact condition proven".to_string()
        } else {
            "No impact condition was established".to_string()
        },
    });

    phases
}

#[derive(Serialize)]
struct VulnHeatmapItem {
    asset: String,
    #[serde(rename = "type")]
    vuln_type: String,
    severity: String,
    title: String,
    /// The canonical finding id (`fN`) — the dashboard's cross-filter
    /// uses it to bind a heatmap cell to the finding it represents.
    fid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cve: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence: Option<String>,
    count: usize,
}

fn build_vuln_heatmap_data(results: &ReconResults) -> Vec<VulnHeatmapItem> {
    let mut items = Vec::new();

    for (idx, v) in crate::report_view::defensible_findings(results)
        .iter()
        .enumerate()
    {
        let vuln_type = categorize_vuln(results, v);
        items.push(VulnHeatmapItem {
            asset: v.affected.clone(),
            vuln_type,
            severity: format!("{:?}", v.severity).to_lowercase(),
            title: v.title.clone(),
            fid: format!("f{}", idx),
            cve: v.cve.clone(),
            evidence: Some(v.evidence.clone()),
            count: 1,
        });
    }

    items
}

/// The heatmap's category for a finding.
///
/// The category is derived from the **same classifier** the drill-down
/// uses, so a finding cannot be filed as "web" in one place and as
/// "identity" in another. A directory escalation path is not a web
/// vulnerability, and a local filesystem fact is not either — the heatmap
/// is the operator's map of *where* the weaknesses are.
pub fn categorize_vuln(results: &ReconResults, v: &VulnFinding) -> String {
    use crate::report_view::Weakness;

    let probe = crate::report_view::origin_probe(results, v);
    match crate::report_view::classify(results, v, probe) {
        Weakness::ActiveDirectory => "identity".to_string(),
        Weakness::LocalPrivilegeEscalation => "local".to_string(),
        Weakness::SqlInjection
        | Weakness::Xss
        | Weakness::Cors
        | Weakness::TemplateInjection
        | Weakness::HeaderInjection
        | Weakness::ObjectAccess
        | Weakness::InformationDisclosure => "web".to_string(),
        Weakness::Cve => "web".to_string(),
        Weakness::WeakService | Weakness::Generic => "infra".to_string(),
    }
}

#[derive(Serialize)]
struct NetworkTopologyData {
    nodes: Vec<NetworkNode>,
    links: Vec<NetworkLink>,
}

#[derive(Serialize)]
struct NetworkNode {
    id: String,
    label: String,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ports: Option<Vec<String>>,
    /// The canonical finding ids that affect this node — the dashboard's
    /// cross-filter binds the node to the findings it carries.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fids: Vec<String>,
}

#[derive(Serialize)]
struct NetworkLink {
    source: String,
    target: String,
}

fn build_network_topology_data(results: &ReconResults) -> NetworkTopologyData {
    // The node → finding link is computed once, from the same canonical
    // finding list the dashboard uses, so a node can never disagree with
    // the filter about which findings it carries.
    let dashboard_findings = crate::report_dashboard::dashboard_findings(results);
    let mut nodes = Vec::new();
    let mut links = Vec::new();

    // Target
    nodes.push(NetworkNode {
        id: "target".to_string(),
        label: results.target.input.clone(),
        kind: "target".to_string(),
        ip: results.target.ip.as_ref().map(|ip| ip.to_string()),
        ports: None,
        fids: crate::report_dashboard::findings_for_label(
            &dashboard_findings,
            &results.target.input,
        ),
    });

    // Subdomains
    for (i, sub) in results.subdomains.iter().enumerate() {
        let id = format!("sub-{}", i);
        nodes.push(NetworkNode {
            id: id.clone(),
            label: sub.name.clone(),
            kind: "subdomain".to_string(),
            ip: sub.ips.first().cloned(),
            ports: None,
            fids: crate::report_dashboard::findings_for_label(&dashboard_findings, &sub.name),
        });
        links.push(NetworkLink {
            source: "target".to_string(),
            target: id,
        });
    }

    // Services
    for p in &results.ports {
        if p.open {
            let id = format!("svc-{}", p.port);
            let label = format!("{}:{}", p.service, p.port);
            nodes.push(NetworkNode {
                id: id.clone(),
                label: label.clone(),
                kind: "service".to_string(),
                ip: None,
                ports: Some(vec![p.port.to_string()]),
                fids: crate::report_dashboard::findings_for_label(&dashboard_findings, &label),
            });
            if !results.subdomains.is_empty() {
                links.push(NetworkLink {
                    source: "sub-0".to_string(),
                    target: id,
                });
            } else {
                links.push(NetworkLink {
                    source: "target".to_string(),
                    target: id,
                });
            }
        }
    }

    NetworkTopologyData { nodes, links }
}

#[derive(Serialize)]
struct VulnTimelineItem {
    timestamp: String,
    title: String,
    phase: String,
    severity: String,
    /// The canonical finding id (`fN`) — the dashboard's cross-filter
    /// uses it to bind a timeline point to the finding it represents.
    fid: String,
    /// The canonical finding ids an attack-path step proves.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<String>,
}

fn build_vuln_timeline_data(results: &ReconResults) -> Vec<VulnTimelineItem> {
    let mut items = Vec::new();
    // Parse started_at as base time
    let base_time = chrono::DateTime::parse_from_rfc3339(&results.meta.started_at)
        .unwrap_or_else(|_| chrono::Utc::now().into());

    let findings = crate::report_view::defensible_findings(results);

    // A finding that shares an attack path with another finding is
    // related to it: the chain proves them together, so selecting one
    // of them in the timeline must select the other. The relation is
    // built from the same authority the chain builder uses
    // (`agent::chain_covers_finding`), so the timeline and the path
    // cards can never disagree about which findings belong together.
    //
    // Each finding therefore carries its own id plus the ids of the
    // findings it shares a chain with. The relation is symmetric: if A's
    // chain proves B, B's chain proves A as well.
    let mut related: Vec<Vec<String>> = vec![Vec::new(); findings.len()];
    for path in results.attack_paths.iter() {
        let covered: Vec<usize> = findings
            .iter()
            .enumerate()
            .filter(|(_, v)| crate::agent::chain_covers_finding(path, v))
            .map(|(i, _)| i)
            .collect();
        for &i in &covered {
            for &j in &covered {
                if i != j {
                    let fids = &mut related[i];
                    let id = format!("f{}", j);
                    if !fids.contains(&id) {
                        fids.push(id);
                    }
                }
            }
        }
    }

    for (i, v) in findings.iter().enumerate() {
        let phase = match categorize_vuln(results, v).as_str() {
            "web" | "api" | "config" => "recon",
            "credential" => "credential-access",
            "identity" | "local" => "privilege-escalation",
            _ => "exploit",
        };

        items.push(VulnTimelineItem {
            timestamp: (base_time + chrono::Duration::seconds(i as i64 * 30)).to_rfc3339(),
            title: v.title.clone(),
            phase: phase.to_string(),
            severity: format!("{:?}", v.severity).to_lowercase(),
            fid: format!("f{}", i),
            fids: related[i].clone(),
            details: Some(v.description.clone()),
        });
    }

    // Add attack path steps
    for (pi, path) in results.attack_paths.iter().enumerate() {
        // A path step is bound to the findings the chain proves, so the
        // timeline point cross-filters with the same set the path card
        // does. The link uses the same authority the chain builder uses.
        let fids: Vec<String> = findings
            .iter()
            .enumerate()
            .filter(|(_, v)| crate::agent::chain_covers_finding(path, v))
            .map(|(i, _)| format!("f{}", i))
            .collect();
        for (si, step) in path.steps.iter().enumerate() {
            items.push(VulnTimelineItem {
                timestamp: (base_time
                    + chrono::Duration::seconds((findings.len() * 30 + pi * 10 + si) as i64))
                .to_rfc3339(),
                title: format!("Path {}: {}", pi + 1, step.title),
                phase: step.tool.as_deref().unwrap_or("exploit").to_string(),
                severity: "medium".to_string(),
                fid: String::new(),
                fids: fids.clone(),
                details: Some(step.description.clone()),
            });
        }
    }

    items
}

#[derive(Serialize)]
struct MitreHeatmapItem {
    tactic: String,
    technique: String,
    covered: bool,
    partial: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<String>,
}

fn build_mitre_heatmap_data(results: &ReconResults) -> Vec<MitreHeatmapItem> {
    let mut items = Vec::new();
    let findings = crate::report_view::defensible_findings(results);

    let techniques = vec![
        (
            "reconnaissance",
            "T1590",
            "Active Scanning",
            results.ports.iter().any(|p| p.open),
        ),
        ("reconnaissance", "T1598", "Phishing for Information", false),
        (
            "initial-access",
            "T1190",
            "Exploit Public-Facing Application",
            findings
                .iter()
                .any(|v| matches!(v.severity, Severity::Critical | Severity::High)),
        ),
        ("initial-access", "T1078", "Valid Accounts", false), // No credentials field
        (
            "execution",
            "T1059",
            "Command and Scripting Interpreter",
            findings.iter().any(|v| {
                v.title.to_lowercase().contains("rce") || v.title.to_lowercase().contains("command")
            }),
        ),
        ("persistence", "T1505", "Server Software Component", false),
        (
            "privilege-escalation",
            "T1068",
            "Exploitation for Privilege Escalation",
            results.attack_paths.iter().any(|p| {
                p.steps.iter().any(|s| {
                    s.tool
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains("priv")
                        || s.title.to_lowercase().contains("privilege")
                })
            }),
        ),
        ("defense-evasion", "T1070", "Indicator Removal", false),
        ("credential-access", "T1003", "OS Credential Dumping", false), // No credentials field
        (
            "discovery",
            "T1087",
            "Account Discovery",
            !results.subdomains.is_empty(),
        ),
        (
            "lateral-movement",
            "T1021",
            "Remote Services",
            results.attack_paths.iter().any(|p| {
                p.steps.iter().any(|s| {
                    s.tool
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains("lateral")
                        || s.title.to_lowercase().contains("lateral")
                })
            }),
        ),
        ("collection", "T1005", "Data from Local System", false),
        (
            "command-and-control",
            "T1071",
            "Application Layer Protocol",
            !results.api_endpoints.is_empty(),
        ),
        (
            "exfiltration",
            "T1041",
            "Exfiltration Over C2 Channel",
            false,
        ),
        (
            "impact",
            "T1486",
            "Data Encrypted for Impact",
            results
                .exploitation_recommendations
                .iter()
                .any(|r| r.title.to_lowercase().contains("ransom")),
        ),
    ];

    for (tactic, technique_id, technique_name, covered) in techniques {
        items.push(MitreHeatmapItem {
            tactic: tactic.to_string(),
            technique: format!("{} - {}", technique_id, technique_name),
            covered,
            partial: false,
            details: None,
        });
    }

    items
}

#[derive(Serialize)]
struct RemediationItem {
    priority: String,
    title: String,
    asset: String,
    severity: String,
    effort: String,
    action: String,
    description: String,
}

fn build_remediation_data(results: &ReconResults) -> Vec<RemediationItem> {
    let mut items = Vec::new();
    let findings = crate::report_view::defensible_findings(results);

    // A finding that shares a title and an affected asset with another
    // one is the same piece of work. The register already de-duplicates by
    // root cause, but two distinct root causes can still land on the same
    // asset with the same remedy (two headers on the same host, for
    // example) — the tracker shows one row per unit of work, not one row
    // per header.
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut push = |items: &mut Vec<RemediationItem>,
                    seen: &mut Vec<(String, String)>,
                    v: &VulnFinding,
                    priority: &str,
                    effort: &str,
                    action: &str| {
        let key = (v.title.clone(), v.affected.clone());
        if seen.contains(&key) {
            return;
        }
        seen.push(key);
        items.push(RemediationItem {
            priority: priority.to_string(),
            title: v.title.clone(),
            asset: v.affected.clone(),
            severity: priority.to_string(),
            effort: effort.to_string(),
            action: action.to_string(),
            description: v.description.clone(),
        });
    };

    // Critical vulns first
    for v in findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Critical))
    {
        push(
            &mut items,
            &mut seen,
            v,
            "critical",
            "High",
            "Patch immediately / apply workaround",
        );
    }

    // High vulns
    for v in findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::High))
    {
        push(
            &mut items,
            &mut seen,
            v,
            "high",
            "Medium",
            "Patch within 7 days",
        );
    }

    // Medium vulns
    for v in findings
        .iter()
        .filter(|v| matches!(v.severity, Severity::Medium))
        .take(10)
    {
        push(
            &mut items,
            &mut seen,
            v,
            "medium",
            "Medium",
            "Patch within 30 days",
        );
    }

    // Misconfigurations
    for v in findings
        .iter()
        .filter(|v| {
            matches!(v.severity, Severity::Low | Severity::Info)
                && categorize_vuln(results, v) == "config"
        })
        .take(5)
    {
        push(
            &mut items,
            &mut seen,
            v,
            "low",
            "Low",
            "Harden configuration",
        );
    }

    items
}

#[derive(Serialize)]
struct EvidenceItem {
    category: String,
    content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
}

fn build_evidence_data(results: &ReconResults) -> Vec<EvidenceItem> {
    let mut items = Vec::new();

    // Port evidence
    for p in &results.ports {
        if p.open {
            items.push(EvidenceItem {
                category: "Port".to_string(),
                content: format!(
                    "{}/{} - {} {} {}",
                    p.port,
                    p.service,
                    p.product.as_deref().unwrap_or(""),
                    p.version.as_deref().unwrap_or(""),
                    p.notes.first().map(|s| s.as_str()).unwrap_or("")
                ),
                source: Some("port_scan".to_string()),
            });
        }
    }

    // Subdomain evidence
    for s in &results.subdomains {
        items.push(EvidenceItem {
            category: "Subdomain".to_string(),
            content: format!("{} (source: {})", s.name, s.source),
            source: Some("subdomain_enum".to_string()),
        });
    }

    // Vulnerability evidence
    for v in crate::report_view::defensible_findings(results) {
        items.push(EvidenceItem {
            category: "Vulnerability".to_string(),
            content: format!("{}: {}", v.title, v.evidence),
            source: Some("vuln_scan".to_string()),
        });
    }

    // Hardening notes are real observations, but they are not
    // vulnerabilities. They belong in the evidence explorer under their own
    // category so nobody reads them as validated weaknesses.
    for t in crate::report_view::hardening_notes(results) {
        items.push(EvidenceItem {
            category: "Hardening Note".to_string(),
            content: format!("{}: {}", t.technique, t.evidence),
            source: Some("redteam".to_string()),
        });
    }

    // Directory evidence
    for d in &results.subdirs {
        items.push(EvidenceItem {
            category: "Directory".to_string(),
            content: format!("{} (status: {})", d.url, d.status),
            source: Some("dir_enum".to_string()),
        });
    }

    // API endpoint evidence
    for ep in &results.api_endpoints {
        items.push(EvidenceItem {
            category: "API".to_string(),
            content: format!(
                "{} {} ({})",
                ep.method,
                ep.path,
                api_type_label(&ep.api_type)
            ),
            source: Some("api_discovery".to_string()),
        });
    }

    // AI decisions
    for d in &results.ai_decisions {
        items.push(EvidenceItem {
            category: "AI Decision".to_string(),
            content: format!("{}: {}", d.decision, d.rationale),
            source: Some("ai_agent".to_string()),
        });
    }

    items
}

// =============================================================================
// Markdown to HTML (simplified)
// =============================================================================

fn md_to_html(md: &str) -> String {
    let mut html = String::new();
    let mut in_code = false;
    let mut code_buffer = String::new();

    for line in md.lines() {
        if line.starts_with("```") {
            if in_code {
                html.push_str(&format!(
                    "<pre><code>{}</code></pre>",
                    html_escape(&code_buffer)
                ));
                code_buffer.clear();
                in_code = false;
            } else {
                in_code = true;
            }
        } else if in_code {
            code_buffer.push_str(line);
            code_buffer.push_str("\n");
        } else if line.starts_with("# ") {
            html.push_str(&format!("<h1>{}</h1>", html_escape(&line[2..])));
        } else if line.starts_with("## ") {
            html.push_str(&format!("<h2>{}</h2>", html_escape(&line[3..])));
        } else if line.starts_with("### ") {
            html.push_str(&format!("<h3>{}</h3>", html_escape(&line[4..])));
        } else if line.starts_with("- ") || line.starts_with("* ") {
            html.push_str(&format!("<li>{}</li>", html_escape(&line[2..])));
        } else if line.trim().is_empty() {
            html.push_str("<br>");
        } else {
            html.push_str(&format!("<p>{}</p>", html_escape(line)));
        }
    }

    if in_code {
        html.push_str(&format!(
            "<pre><code>{}</code></pre>",
            html_escape(&code_buffer)
        ));
    }

    html
}

/// The remediation text for a `VulnFinding`.
///
/// `VulnFinding` deliberately has no free-form `remediation` string — the
/// canonical remediation guidance is its `next_steps` list (plus the
/// `remediation_priority`). This helper renders that list as one sentence
/// and falls back to the priority when there are no next steps, so the
/// report never renders an empty cell where a recommendation belongs.
fn vuln_remediation(v: &VulnFinding) -> String {
    let steps: Vec<String> = v
        .next_steps
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !steps.is_empty() {
        return steps.join("; ");
    }
    match v.remediation_priority {
        Some(p) if p <= 3 => format!(
            "Remediate at priority {p} (critical/high): review the affected component and \
             validate the fix on a staging replica before production."
        ),
        Some(p) if p <= 6 => format!(
            "Remediate at priority {p} (medium): schedule a reviewed fix and confirm the \
             component is no longer reachable with the old configuration."
        ),
        Some(p) => format!("Remediate at priority {p}: review the affected component."),
        None => "Review the affected component and apply the vendor's guidance.".to_string(),
    }
}

/// A deterministic MITRE ATT&CK technique for a `VulnFinding`.
///
/// `VulnFinding` carries no explicit technique id (the confirmed-finding
/// register is derived from banner/version matches and tool output, which
/// do not name techniques). Rather than render an empty mapping table, the
/// technique is **derived** from the finding's own category keyword using a
/// small, fixed table. The derivation is deterministic and is labelled as
/// derived in the report — it is a classification, never an exploit claim.
fn vuln_technique(v: &VulnFinding) -> Option<&'static str> {
    let hay = format!("{} {}", v.title, v.description).to_ascii_lowercase();
    let table: &[(&str, &str)] = &[
        ("sql injection", "T1190"),
        ("command injection", "T1059"),
        ("code injection", "T1059"),
        ("template injection", "T1190"),
        ("cross-site scripting", "T1189"),
        ("xss", "T1189"),
        ("access control", "T1190"),
        ("idor", "T1190"),
        ("authorization", "T1190"),
        ("authentication", "T1078"),
        ("default credential", "T1078"),
        ("weak password", "T1110"),
        ("brute force", "T1110"),
        ("directory traversal", "T1083"),
        ("path traversal", "T1083"),
        ("file inclusion", "T1083"),
        ("file upload", "T1105"),
        ("deserial", "T1203"),
        ("information disclosure", "T1082"),
        ("anonymous access", "T1087"),
        ("account enumeration", "T1087"),
        ("user enumeration", "T1087"),
        ("telnet", "T1021"),
        ("ftp", "T1021"),
        ("rdp", "T1021"),
        ("vnc", "T1021"),
        ("smb", "T1021"),
        ("ssh", "T1021"),
        ("ldap", "T1087"),
        ("docker", "T1611"),
        ("kubernetes", "T1610"),
        ("container", "T1611"),
        ("known-vulnerable component", "T1190"),
        ("cve-", "T1190"),
    ];
    for (needle, technique) in table {
        if hay.contains(needle) {
            return Some(technique);
        }
    }
    None
}

// =============================================================================
// §27.16 — RED TEAM ASSESSMENT
// =============================================================================
//
// The doctrine requires the report to carry a full red-team assessment, not
// just a list of findings. Each sub-section below is **honest**: it states
// what was actually established by this engagement, and when a sub-section
// has no data it says so explicitly rather than rendering an empty heading.
//
// The whole block lives under one `<h2>` so the existing doctrine heading
// order (§6 graphical output → §27.16 red team assessment → limitations →
// conclusion) is preserved.

/// A `<h3>` sub-section opener with an optional explanatory note.
fn rt_sub(title: &str, icon: &str, note: &str) -> String {
    let mut s = format!("<h3>{} {}</h3>", icon, html_escape(title));
    if !note.trim().is_empty() {
        s.push_str(&format!("<p class='muted'>{}</p>", html_escape(note)));
    }
    s
}

/// A "nothing was established" statement — used when a sub-section has no
/// data, so the heading is never silently blank.
fn rt_empty(msg: &str) -> String {
    format!(
        "<p class='muted' style='font-style:italic;'>{}</p>",
        html_escape(msg)
    )
}

/// The §27.16 red-team assessment block.
/// The attacker outcome a severity implies, in business language.
///
/// This is deliberately *generic*. The report's job here is to say what a
/// class of severity means for the target, not to re-state each finding's
/// title and description — the findings table already carries those, and
/// repeating them is what made the Business Impact subsection read as a
/// second findings list.
fn business_outcome_for(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "Remote compromise of the affected surface without authentication, or direct exposure of protected data.",
        Severity::High => "A reachable attacker can act on the affected surface; the business impact depends on what sits behind it.",
        Severity::Medium => "The affected surface is weaker than intended; exploitation needs a precondition or a user interaction.",
        Severity::Low => "Limited direct impact; relevant mainly as a hardening and defence-in-depth item.",
        Severity::Info => "No direct attacker outcome was established; recorded for completeness.",
    }
}

fn red_team_assessment_block(results: &ReconResults) -> String {
    let mut h = String::new();
    h.push_str(&section_open("Red Team Assessment", "🎯"));
    // ---------------------------------------------------------------------
    // Initial Access Opportunities
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Initial Access Opportunities",
        "🚪",
        "Entry points this engagement identified, ordered by how close they are \
         to a foothold. A service being reachable is an opportunity, not a \
         vulnerability — it becomes one only after validation.",
    ));

    let mut entry_points: Vec<(String, String, String)> = Vec::new();
    // Exposed management / remote-access services.
    for p in &results.ports {
        let svc = if p.service.is_empty() {
            p.proto.clone()
        } else {
            p.service.clone()
        };
        if matches!(
            svc.as_str(),
            "ssh" | "rdp" | "telnet" | "ftp" | "smb" | "winrm" | "vnc" | "ldap"
        ) {
            entry_points.push((
                format!("{}:{}", results.target.input, p.port),
                format!(
                    "Exposed {} service ({})",
                    svc,
                    p.product.as_deref().unwrap_or("version unknown")
                ),
                p.banner
                    .clone()
                    .unwrap_or_else(|| "no banner captured".into()),
            ));
        }
    }
    // Web surfaces with a confirmed finding are the strongest initial-access
    // candidates in a web engagement.
    let findings = crate::report_view::defensible_findings(results);
    for v in &findings {
        if v.confidence.eq_ignore_ascii_case("CONFIRMED") {
            entry_points.push((
                v.affected.clone(),
                format!("Confirmed weakness — {}", v.title),
                v.evidence.chars().take(240).collect(),
            ));
        }
    }
    // Red-team findings that grant access or reveal a weakness.
    //
    // A red-team observation that was promoted into the findings register
    // is the *same* weakness as its finding. Listing both put the same
    // entry point in this table twice — once as "Confirmed weakness — X"
    // and once as "Category — technique" — so the table claimed more
    // entry points than the engagement established.
    let promoted: Vec<&crate::types::RedTeamTest> = findings
        .iter()
        .filter_map(|v| crate::report_view::origin_probe(results, v))
        .collect();
    for t in crate::report_view::substantive_observations(results) {
        if !t.confidence.eq_ignore_ascii_case("CONFIRMED") {
            continue;
        }
        if promoted.iter().any(|p| std::ptr::eq(*p, t)) {
            continue;
        }
        entry_points.push((
            t.target_url.clone(),
            format!("{} — {}", t.category, t.technique),
            t.evidence.chars().take(240).collect(),
        ));
    }

    if entry_points.is_empty() {
        h.push_str(&rt_empty(
            "No initial-access opportunity was established by this engagement. Either the \
             exposed surface did not present one, or the engagement's budget and module \
             selection did not reach it — check the coverage ledger below before treating \
             this as a clean result.",
        ));
    } else {
        h.push_str(
            r###"<table><thead><tr><th>Entry point</th><th>Why it matters</th><th>Evidence</th></tr></thead><tbody>"###,
        );
        for (asset, why, evidence) in &entry_points {
            h.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td class='muted'>{}</td></tr>",
                html_escape(asset),
                html_escape(why),
                html_escape(evidence)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // ---------------------------------------------------------------------
    // Attack Hypotheses
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Attack Hypotheses",
        "🧩",
        "Every observation that could indicate a weakness, whether or not it was \
         validated. A hypothesis is not a finding: it records what was seen, what \
         it might mean, and what must be true for it to be exploitable.",
    ));

    if results.hypotheses.is_empty() {
        h.push_str(&rt_empty(
            "No attack hypothesis was derived. The hypothesis engine derives from observed \
             evidence (web findings, service banners, identity data); this engagement did \
             not produce enough signal for it to form one.",
        ));
    } else {
        h.push_str(
            r###"<table><thead><tr><th>ID</th><th>Status / confidence</th><th>Target</th><th>Observation → potential weakness</th><th>Validation method</th></tr></thead><tbody>"###,
        );
        for hy in &results.hypotheses {
            h.push_str(&format!(
                "<tr><td><b>{}</b></td><td>{} / {}</td><td><code>{}</code></td><td>{}<br><span class='muted'>→ {}</span></td><td class='muted'>{}</td></tr>",
                html_escape(&hy.id),
                html_escape(&hy.status),
                html_escape(&hy.confidence),
                html_escape(&hy.target),
                html_escape(&hy.observation),
                html_escape(&hy.potential_weakness),
                html_escape(&hy.validation_method)
            ));
        }
        h.push_str("</tbody></table>");

        // Preconditions and expected evidence, because a hypothesis without
        // them is not actionable.
        let with_preconditions: Vec<_> = results
            .hypotheses
            .iter()
            .filter(|h| !h.preconditions.is_empty())
            .collect();
        if !with_preconditions.is_empty() {
            h.push_str("<h4>Preconditions and expected evidence</h4><ul>");
            for hy in with_preconditions {
                h.push_str(&format!(
                    "<li><b>{}</b> — preconditions: {}<br><span class='muted'>Expected evidence: {}</span></li>",
                    html_escape(&hy.id),
                    html_escape(&hy.preconditions.join("; ")),
                    html_escape(&hy.expected_evidence)
                ));
            }
            h.push_str("</ul>");
        }
    }

    // ---------------------------------------------------------------------
    // Validated Attack Paths
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Validated Attack Paths",
        "🔗",
        "Chains from an entry point to an impact. A path is **validated** only when \
         every step was actually exercised in this engagement; anything else is a \
         theoretical relationship and is labelled as such.",
    ));

    if results.attack_paths.is_empty() {
        h.push_str(&rt_empty(
            "No attack path was generated. Path generation requires confirmed findings to \
             chain; this engagement did not meet that precondition.",
        ));
    } else {
        let validated: Vec<_> = results
            .attack_paths
            .iter()
            .filter(|p| p.confidence.eq_ignore_ascii_case("CONFIRMED"))
            .collect();
        let theoretical: Vec<_> = results
            .attack_paths
            .iter()
            .filter(|p| !p.confidence.eq_ignore_ascii_case("CONFIRMED"))
            .collect();

        h.push_str(&format!(
            "<p><b>{} validated</b> · <b>{} theoretical</b> (theoretical = a plausible \
             relationship that was <i>not</i> exercised end to end in this engagement).</p>",
            validated.len(),
            theoretical.len()
        ));

        for p in &results.attack_paths {
            let is_validated = p.confidence.eq_ignore_ascii_case("CONFIRMED");
            let badge = if is_validated {
                "<span class='chip' style='background:#16a34a;color:#fff'>VALIDATED</span>"
            } else {
                "<span class='chip' style='background:#64748b;color:#fff'>THEORETICAL</span>"
            };
            h.push_str(&format!(
                "<div class='finding'><h3>{} {}</h3>",
                badge,
                html_escape(&p.name)
            ));
            h.push_str(&format!(
                "<div class='meta'>Severity: {} | Confidence: {}</div>",
                sev_label(&p.severity),
                html_escape(&p.confidence)
            ));
            h.push_str(&format!("<p>{}</p>", html_escape(&p.description)));
            if !p.prerequisites.is_empty() {
                h.push_str(&format!(
                    "<p><b>Prerequisites:</b> {}</p>",
                    html_escape(&p.prerequisites.join("; "))
                ));
            }
            h.push_str("<ol style='padding-left:20px;'>");
            for s in &p.steps {
                h.push_str(&format!(
                    "<li><b>{}</b> — {}</li>",
                    html_escape(&s.title),
                    html_escape(&s.description)
                ));
            }
            h.push_str("</ol>");
            h.push_str(&format!("<p><b>Impact:</b> {}</p>", html_escape(&p.impact)));
            h.push_str("</div>");
        }
    }

    // ---------------------------------------------------------------------
    // Web and API Exploitation Assessment
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Web and API Exploitation Assessment",
        "🌐",
        "Evidence-driven validation of the web attack surface. Every finding below was \
         produced by a differential probe against an unmodified baseline — the engine \
         only reports a finding when the target's behaviour actually differed.",
    ));

    let rt = &results.redteam;
    let web_total = rt.count();
    if web_total == 0 && results.api_endpoints.is_empty() {
        h.push_str(&rt_empty(
            "No web or API exploitation assessment was performed: no web surface was \
             discovered, or no red-team module was selected for this engagement.",
        ));
    } else {
        // Per-category roll-up.
        let categories = [
            ("SQL Injection", rt.sqli.len()),
            ("Cross-Site Scripting", rt.xss.len()),
            ("Broken Access Control", rt.access_control.len()),
            ("User Enumeration", rt.enumeration.len()),
            ("Server-Side Injection", rt.injection.len()),
        ];
        h.push_str(
            r###"<table><thead><tr><th>Risk class</th><th>Findings</th><th>Outcome</th></tr></thead><tbody>"###,
        );
        for (name, count) in categories.iter() {
            let outcome = if *count > 0 {
                "<span style='color:#ef4444'>validated weakness</span>"
            } else {
                "<span class='muted'>tested — no differential observed</span>"
            };
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(name),
                count,
                outcome
            ));
        }
        h.push_str("</tbody></table>");

        // The API surface.
        //
        // The route inventory itself lives in exactly one place — the
        // "API Endpoints Discovered" section, where it is collapsed on
        // (method, path, type). Reprinting the raw rows here produced two
        // tables of the same data under two different collapse rules, so
        // the operator saw a different route count in each. This
        // subsection carries the *summary* and points at the inventory.
        h.push_str("<h4>API surface</h4>");
        let api_summary = summarise_api_surface(results);
        if api_summary.distinct_routes == 0 {
            h.push_str(&rt_empty(
                "No API endpoint was discovered in this engagement.",
            ));
        } else {
            h.push_str(&format!(
                "<p>{} distinct API route(s) across {} host(s), from {} raw discovery \
                 record(s). {} route(s) were observed without a credential, {} required \
                 one and {} were seen both ways.</p>",
                api_summary.distinct_routes,
                api_summary.distinct_hosts,
                api_summary.raw_records,
                api_summary.unauthenticated_routes,
                api_summary.authenticated_routes,
                api_summary.mixed_auth_routes,
            ));
            h.push_str(
                "<p class='muted'>The full route inventory — method, path, type, \
                 authentication requirement, parameters and the base URLs each route was \
                 seen on — is in the <b>API Endpoints Discovered</b> section.</p>",
            );
        }
    }

    // ---------------------------------------------------------------------
    // Identity and Privilege Analysis
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Identity and Privilege Analysis",
        "🪪",
        "Accounts, groups, naming contexts and privilege boundaries exposed by the \
         engagement. This is read-only enumeration — no credential was attacked, \
         sprayed or guessed.",
    ));

    let mut identity_rows = 0usize;
    let mut identity_html = String::new();
    if let Some(ldap) = &results.ldap {
        identity_rows += 1;
        identity_html.push_str(&format!(
            "<h4>LDAP directory ({})</h4>",
            html_escape(&ldap.server)
        ));
        identity_html.push_str(&format!(
            "<p>Anonymous bind: <b>{}</b> · Naming context: <code>{}</code></p>",
            if ldap.anonymous_bind {
                "ACCEPTED"
            } else {
                "refused"
            },
            html_escape(ldap.naming_context.as_deref().unwrap_or("unknown"))
        ));
        identity_html.push_str(&format!(
            "<p>{} user(s), {} group(s), {} computer account(s) enumerated.</p>",
            ldap.users.len(),
            ldap.groups.len(),
            ldap.computers.len()
        ));
        if !ldap.note.trim().is_empty() {
            identity_html.push_str(&format!("<p class='muted'>{}</p>", html_escape(&ldap.note)));
        }
    }
    if let Some(smb) = &results.smb {
        identity_rows += 1;
        identity_html.push_str("<h4>SMB</h4>");
        identity_html.push_str(&format!(
            "<p>{} share(s), {} user(s), {} group(s) visible.</p>",
            smb.shares.len(),
            smb.users.len(),
            smb.groups.len()
        ));
        for n in &smb.notes {
            identity_html.push_str(&format!("<p class='muted'>{}</p>", html_escape(n)));
        }
    }
    if let Some(nb) = &results.netbios {
        identity_rows += 1;
        identity_html.push_str("<h4>NetBIOS</h4>");
        identity_html.push_str(&format!(
            "<p>{} name(s) visible; workgroup: {}</p>",
            nb.names.len(),
            html_escape(&nb.group.join(", "))
        ));
    }
    // Enumeration differentials are an identity signal.
    //
    // These rows are already rendered — with their technique, target and
    // evidence — in the Red Team Operations section and, when they met the
    // reporting bar, in the findings table. Re-listing them here printed
    // the same titles a third time. This subsection instead states what
    // the identity surface *was* — how many enumeration differentials
    // were observed, on how many distinct hosts, and which parameters
    // carried the oracle — so the reader learns something new instead of
    // re-reading the same list.
    let enum_findings = &rt.enumeration;
    if !enum_findings.is_empty() {
        identity_rows += 1;
        let mut enum_hosts: Vec<String> = Vec::new();
        let mut enum_params: Vec<String> = Vec::new();
        let mut enum_techniques: Vec<String> = Vec::new();
        for t in enum_findings {
            let host = api_base_of(&t.target_url);
            if !enum_hosts.contains(&host) {
                enum_hosts.push(host);
            }
            if let Some(p) = &t.parameter {
                if !enum_params.contains(p) {
                    enum_params.push(p.clone());
                }
            }
            if !enum_techniques.contains(&t.technique) {
                enum_techniques.push(t.technique.clone());
            }
        }
        enum_params.sort();
        identity_html.push_str("<h4>Account-enumeration surface</h4>");
        identity_html.push_str(&format!(
            "<p>{} enumeration differential(s) were observed across {} host(s), using {} \
             distinct technique(s){}.</p>",
            enum_findings.len(),
            enum_hosts.len(),
            enum_techniques.len(),
            if enum_params.is_empty() {
                String::new()
            } else {
                format!(
                    ", against the parameter(s) <code>{}</code>",
                    html_escape(&enum_params.join(", "))
                )
            }
        ));
        identity_html.push_str(&format!(
            "<p class='muted'>Hosts: <code>{}</code>. Each differential's technique, target \
             URL and evidence are listed once, in the <b>Red Team Operations</b> section; any \
             that met the reporting bar also appears in the findings table.</p>",
            html_escape(&enum_hosts.join("</code>, <code>"))
        ));
    }

    if identity_rows == 0 {
        h.push_str(&rt_empty(
            "No identity data was collected. The engagement found no exposed LDAP, SMB or \
             NetBIOS surface, and no account-enumeration differential was observed.",
        ));
    } else {
        h.push_str(&identity_html);
    }

    // ---------------------------------------------------------------------
    // Linux Privilege Escalation
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Linux Privilege Escalation",
        "🐧",
        "Local escalation opportunities on Linux hosts. These require host access, which \
         this engagement does not obtain — so this section reports the *entry conditions* \
         for escalation, not escalation results.",
    ));

    let linux_hosts: Vec<&PortResult> = results
        .ports
        .iter()
        .filter(|p| {
            let svc = p.service.to_ascii_lowercase();
            let banner = p.banner.as_deref().unwrap_or("").to_ascii_lowercase();
            let product = p.product.as_deref().unwrap_or("").to_ascii_lowercase();
            svc == "ssh"
                || banner.contains("openssh")
                || product.contains("linux")
                || banner.contains("ubuntu")
                || banner.contains("debian")
                || banner.contains("centos")
                || banner.contains("kernel")
        })
        .collect();

    if linux_hosts.is_empty() {
        h.push_str(&rt_empty(
            "No Linux host was identified. No SSH banner, product string or kernel \
             fingerprint consistent with Linux was observed on any open port.",
        ));
    } else {
        h.push_str(&format!(
            "<p>{} host(s) presented a Linux-consistent fingerprint. Local escalation \
             requires a foothold, which this engagement does not obtain; the following \
             are the <b>entry conditions</b> that would need to hold.</p>",
            linux_hosts.len()
        ));
        h.push_str(
            r###"<table><thead><tr><th>Host:port</th><th>Fingerprint</th><th>Escalation entry conditions to verify with a foothold</th></tr></thead><tbody>"###,
        );
        for p in &linux_hosts {
            h.push_str(&format!(
                "<tr><td><code>{}:{}</code></td><td class='muted'>{}</td><td>SUID/SGID binaries outside the package manager's set · writable service units (systemd) · \
                 over-permissive sudo rules · container socket or host mount exposure · \
                 kernel version below the vendor's security baseline</td></tr>",
                html_escape(&results.target.input),
                p.port,
                html_escape(
                    p.banner
                        .as_deref()
                        .or(p.product.as_deref())
                        .unwrap_or("no banner")
                )
            ));
        }
        h.push_str("</tbody></table>");
        h.push_str(&format!(
            "<p class='muted'>These conditions were <b>not</b> tested: they require a \
             session on the host, which was outside this engagement's read-only scope. \
             Treat them as open questions, not as findings.</p>"
        ));
    }

    // ---------------------------------------------------------------------
    // Windows Privilege Escalation
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Windows Privilege Escalation",
        "🪟",
        "Local escalation opportunities on Windows hosts, reported the same way: entry \
         conditions, not escalation results.",
    ));

    let windows_hosts: Vec<&PortResult> = results
        .ports
        .iter()
        .filter(|p| {
            let svc = p.service.to_ascii_lowercase();
            let banner = p.banner.as_deref().unwrap_or("").to_ascii_lowercase();
            let product = p.product.as_deref().unwrap_or("").to_ascii_lowercase();
            matches!(svc.as_str(), "smb" | "rdp" | "winrm")
                || banner.contains("microsoft")
                || product.contains("windows")
        })
        .collect();

    if windows_hosts.is_empty() {
        h.push_str(&rt_empty(
            "No Windows host was identified. No SMB, RDP or WinRM service, Microsoft \
             product string or Windows fingerprint was observed on any open port.",
        ));
    } else {
        h.push_str(&format!(
            "<p>{} host(s) presented a Windows-consistent fingerprint. The following are \
             the <b>entry conditions</b> for local escalation that would need to hold once \
             a foothold exists.</p>",
            windows_hosts.len()
        ));
        h.push_str(
            r###"<table><thead><tr><th>Host:port</th><th>Service</th><th>Escalation entry conditions to verify with a foothold</th></tr></thead><tbody>"###,
        );
        for p in &windows_hosts {
            h.push_str(&format!(
                "<tr><td><code>{}:{}</code></td><td>{}</td><td>Unquoted service path · \
                 over-permissive service or directory ACL · writable auto-start location · \
                 token-privilege abuse (SeDebug, SeImpersonate) · always-install-elevated \
                 policy · unpatched privilege-escalation CVE on the observed build</td></tr>",
                html_escape(&results.target.input),
                p.port,
                html_escape(if p.service.is_empty() {
                    &p.proto
                } else {
                    &p.service
                })
            ));
        }
        h.push_str("</tbody></table>");
        h.push_str(&format!(
            "<p class='muted'>These conditions were <b>not</b> tested: they require a \
             session on the host, which was outside this engagement's read-only scope.</p>"
        ));
    }

    // ---------------------------------------------------------------------
    // Active Directory Assessment
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Active Directory Assessment",
        "🏢",
        "Directory exposure and the identity attack paths it makes reachable. Credential \
         attacks, ticket manipulation and delegation abuse were not attempted — they are \
         listed as the next authorised steps, not as results.",
    ));

    let ad_signals: Vec<String> = Vec::new();
    let mut ad_signals = ad_signals;
    if let Some(ldap) = &results.ldap {
        if let Some(nc) = &ldap.naming_context {
            if nc.contains("DC=") {
                ad_signals.push(format!(
                    "LDAP naming context <code>{}</code> indicates an Active Directory \
                     domain.",
                    html_escape(nc)
                ));
            }
        }
        if ldap.anonymous_bind {
            ad_signals.push(
                "The LDAP server accepted an <b>anonymous bind</b> — directory data may be \
                 readable without credentials."
                    .to_string(),
            );
        }
        if !ldap.computers.is_empty() {
            ad_signals.push(format!(
                "{} computer account(s) enumerated — a machine-account inventory, which is \
                 the input to delegation and privilege-path analysis.",
                ldap.computers.len()
            ));
        }
    }
    if let Some(nb) = &results.netbios {
        if !nb.group.is_empty() {
            ad_signals.push(format!(
                "NetBIOS workgroup <code>{}</code> was visible.",
                html_escape(&nb.group.join(", "))
            ));
        }
    }
    if let Some(smb) = &results.smb {
        if !smb.users.is_empty() || !smb.groups.is_empty() {
            ad_signals.push(format!(
                "SMB exposed {} user(s) and {} group(s) without authentication.",
                smb.users.len(),
                smb.groups.len()
            ));
        }
    }

    if ad_signals.is_empty() {
        h.push_str(&rt_empty(
            "No Active Directory surface was identified. No LDAP naming context, NetBIOS \
             workgroup or unauthenticated SMB identity enumeration was observed.",
        ));
    } else {
        h.push_str("<ul>");
        for s in &ad_signals {
            h.push_str(&format!("<li>{}</li>", s));
        }
        h.push_str("</ul>");
        h.push_str(
            "<h4>Not attempted (requires explicit authorisation)</h4><ul>\
             <li>Kerberoasting / AS-REP roasting against discovered service accounts</li>\
             <li>DCSync replication-right audit</li>\
             <li>Delegation abuse (unconstrained / constrained) testing</li>\
             <li>Pass-the-hash / pass-the-ticket replay</li>\
             <li>BloodHound attack-path graph ingestion</li>\
             </ul>",
        );
    }

    // ---------------------------------------------------------------------
    // Internal Network Assessment
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Internal Network Assessment",
        "🕸️",
        "Hosts, services and trust relationships observed from the authorised entry point.",
    ));

    if results.http.is_empty() && results.ports.is_empty() {
        h.push_str(&rt_empty(
            "No internal network surface was mapped: no host answered on any probed port.",
        ));
    } else {
        let http_hosts = results.http.len();
        let open_ports = results.ports.iter().filter(|p| p.open).count();
        h.push_str(&format!(
            "<p>{} web host(s) and {} open port(s) identified.</p>",
            http_hosts, open_ports
        ));

        // Service concentration — which services are reachable is the basis
        // for any internal pivot assessment.
        let mut svc_counts: Vec<(String, usize)> = Vec::new();
        for p in &results.ports {
            let key = if p.service.is_empty() {
                p.proto.clone()
            } else {
                p.service.clone()
            };
            match svc_counts.iter_mut().find(|(k, _)| *k == key) {
                Some(slot) => slot.1 += 1,
                None => svc_counts.push((key, 1)),
            }
        }
        svc_counts.sort_by(|a, b| b.1.cmp(&a.1));
        if !svc_counts.is_empty() {
            h.push_str(
                r###"<table><thead><tr><th>Service</th><th>Instances</th></tr></thead><tbody>"###,
            );
            for (svc, n) in svc_counts.iter().take(20) {
                h.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{}</td></tr>",
                    html_escape(svc),
                    n
                ));
            }
            h.push_str("</tbody></table>");
        }

        // Pivot log — what was actually expanded.
        if results.pivots.is_empty() {
            h.push_str(&rt_empty(
                "No pivot was performed: the engagement stayed on the authorised target's \
                 registrable domain.",
            ));
        } else {
            h.push_str("<h4>Pivot log</h4><ul>");
            for p in &results.pivots {
                h.push_str(&format!(
                    "<li><b>{}</b> — {}</li>",
                    html_escape(&p.domain),
                    p.dns
                        .as_ref()
                        .map(|d| format!("{} DNS record(s)", d.records.len()))
                        .unwrap_or_else(|| "no DNS data".into())
                ));
            }
            h.push_str("</ul>");
        }
    }

    // ---------------------------------------------------------------------
    // Cloud and Container Assessment
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Cloud and Container Assessment",
        "☁️",
        "Cloud metadata exposure, container escape surface and cloud identity paths.",
    ));

    // Cloud metadata exposure would surface as an SSRF finding, in either
    // the confirmed-finding register or the red-team operation results.
    //
    // The subsection reports the *shape* of the cloud/container exposure,
    // not a second copy of the finding titles: re-listing them here gave
    // the operator the same titles again with no cloud-specific
    // information added.
    let mut cloud_assets: Vec<String> = Vec::new();
    let mut cloud_weakness_count = 0usize;
    let mut cloud_probe_count = 0usize;
    for v in crate::report_view::defensible_findings(results) {
        let hay = format!("{} {}", v.title, v.description).to_ascii_lowercase();
        if hay.contains("metadata")
            || hay.contains("169.254.169.254")
            || hay.contains("cloud")
            || hay.contains("kubernetes")
            || hay.contains("container")
            || hay.contains("docker")
        {
            cloud_weakness_count += 1;
            if !cloud_assets.contains(&v.affected) {
                cloud_assets.push(v.affected.clone());
            }
        }
    }
    for t in crate::report_view::substantive_observations(results) {
        let hay = format!("{} {} {}", t.technique, t.description, t.evidence).to_ascii_lowercase();
        if hay.contains("metadata")
            || hay.contains("169.254.169.254")
            || hay.contains("cloud")
            || hay.contains("kubernetes")
            || hay.contains("container")
        {
            cloud_probe_count += 1;
        }
    }

    let has_container_ports = results
        .ports
        .iter()
        .any(|p| matches!(p.port, 2375 | 2376 | 6443 | 10250 | 10255));

    if cloud_weakness_count == 0 && cloud_probe_count == 0 && !has_container_ports {
        h.push_str(&rt_empty(
            "No cloud or container exposure was identified. No cloud metadata endpoint was \
             reachable through a server-side request, and no Docker or Kubernetes management \
             port was open.",
        ));
    } else {
        if cloud_weakness_count > 0 || cloud_probe_count > 0 {
            h.push_str(&format!(
                "<p>{} cloud/container-related weakness(es) and {} related probe(s) were \
                 recorded{}</p>",
                cloud_weakness_count,
                cloud_probe_count,
                if cloud_assets.is_empty() {
                    String::new()
                } else {
                    format!(", affecting {} distinct asset(s)", cloud_assets.len())
                }
            ));
            h.push_str(
                "<p class='muted'>The specific weaknesses, their evidence and their \
                 remediation are in the <b>All Findings</b> table and the \
                 <b>Hardening Notes</b> section. Cloud IAM enumeration, container-escape \
                 validation and cloud-metadata credential validation were <b>not</b> \
                 performed — they need credentials or write access to the cluster, and \
                 neither was in scope.</p>",
            );
        }
        if has_container_ports {
            h.push_str(&format!(
                "<p>Container-management ports were open: {}</p>",
                results
                    .ports
                    .iter()
                    .filter(|p| matches!(p.port, 2375 | 2376 | 6443 | 10250 | 10255))
                    .map(|p| format!("{}:{}", results.target.input, p.port))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            h.push_str(
                "<p class='muted'>An open management port is an exposure, not a finding. \
                 Container-escape validation (privileged pods, host mounts, namespace \
                 manipulation) was not attempted — it requires write access to the cluster \
                 and explicit authorisation.</p>",
            );
        }
    }

    // ---------------------------------------------------------------------
    // Lateral Movement Assessment
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Lateral Movement Assessment",
        "↔️",
        "Movement paths between systems. Lateral movement is only performed when it is \
         explicitly inside the authorised scope; this engagement did not pivot beyond the \
         target's own perimeter.",
    ));

    let lateral_paths: Vec<_> = results
        .attack_paths
        .iter()
        .filter(|p| {
            let hay = format!("{} {} {}", p.name, p.description, p.impact).to_ascii_lowercase();
            hay.contains("lateral")
                || hay.contains("pivot")
                || hay.contains("pass-the")
                || hay.contains("credential reuse")
        })
        .collect();

    if lateral_paths.is_empty() && results.pivots.is_empty() {
        h.push_str(&rt_empty(
            "No lateral movement path was established or attempted. The engagement stayed \
             within the authorised target's perimeter, and no path to a second system was \
             demonstrated.",
        ));
    } else {
        if !lateral_paths.is_empty() {
            h.push_str("<ul>");
            for p in &lateral_paths {
                h.push_str(&format!(
                    "<li><b>{}</b> ({} / {}) — {}</li>",
                    html_escape(&p.name),
                    sev_label(&p.severity),
                    html_escape(&p.confidence),
                    html_escape(&p.impact)
                ));
            }
            h.push_str("</ul>");
        }
        if !results.pivots.is_empty() {
            h.push_str(&format!(
                "<p>{} pivot(s) were performed, all within the authorised registrable \
                 domain.</p>",
                results.pivots.len()
            ));
        }
    }

    // ---------------------------------------------------------------------
    // MITRE ATT&CK Mapping
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "MITRE ATT&CK Mapping",
        "🎯",
        "The techniques this engagement exercised, from confirmed findings and from \
         hypotheses that name a technique. A mapping is a classification, not an exploit.",
    ));

    let mut mitre: Vec<(String, String, String)> = Vec::new(); // (technique, source, where)
    for v in crate::report_view::defensible_findings(results) {
        if let Some(m) = vuln_technique(v) {
            // The mapping table answers *where* a technique was exercised,
            // not *what* was found. Re-printing the finding title in this
            // column gave the operator the same titles for the fourth
            // time; the asset is the part this axis adds.
            mitre.push((
                m.to_string(),
                "finding (category-derived)".into(),
                v.affected.clone(),
            ));
        }
    }
    for t in crate::report_view::substantive_observations(results) {
        if let Some(m) = &t.mitre {
            mitre.push((
                m.clone(),
                "validated".into(),
                format!("{} — {}", t.category, api_base_of(&t.target_url)),
            ));
        }
    }
    for hy in &results.hypotheses {
        if hy.technique.contains("T") && hy.technique.contains(' ') {
            mitre.push((
                hy.technique.clone(),
                "hypothesis".into(),
                format!("{} — {}", hy.id, hy.target),
            ));
        }
    }

    if mitre.is_empty() {
        h.push_str(&rt_empty(
            "No technique could be mapped. No finding or hypothesis named a MITRE ATT&CK \
             technique.",
        ));
    } else {
        h.push_str(
            r###"<table><thead><tr><th>Technique</th><th>Source</th><th>Where it was exercised</th></tr></thead><tbody>"###,
        );
        for (technique, source, detail) in &mitre {
            h.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td class='muted'>{}</td></tr>",
                html_escape(technique),
                html_escape(source),
                html_escape(detail)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // ---------------------------------------------------------------------
    // Defensive Detection Assessment
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Defensive Detection Assessment",
        "👁️",
        "What a defender would have seen, and where the engagement's own telemetry was \
         thin. This section is about <i>visibility</i>, not about the target's defences.",
    ));

    h.push_str(&format!(
        "<p>The engagement issued <b>{} HTTP request(s)</b> against the target under the \
         <code>{}</code> egress profile, with a per-host token bucket, jitter and \
         concurrency caps. On the defender's side, that traffic should appear as a \
         burst of differential requests from a single source — the shape most likely \
         to trip a WAF, a rate limiter or an API-gateway anomaly rule.</p>",
        rt.requests_issued,
        html_escape(if results.egress_profile.is_empty() {
            "balanced"
        } else {
            results.egress_profile.as_str()
        })
    ));

    if !results.egress_hosts.is_empty() {
        // The per-host breakdown gets its own label: a bare table appearing
        // after the paragraph above reads as an orphaned fragment, and the
        // operator cannot tell what it is measuring.
        h.push_str("<h4>Egress breakdown — requests issued per host</h4>");
        h.push_str(
            r###"<table><thead><tr><th>Host</th><th>Requests issued</th></tr></thead><tbody>"###,
        );
        for (host, sent) in &results.egress_hosts {
            h.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td></tr>",
                html_escape(host),
                sent
            ));
        }
        h.push_str("</tbody></table>");
    }

    // The coverage ledger is the honest statement of what was *not* tested —
    // the single most important defensive-detection input.
    let ledger = crate::coverage::CoverageLedger {
        entries: results.coverage.clone(),
    };
    let gaps = ledger.gaps(&crate::coverage::risk_class::all_web());
    h.push_str("<h4>Coverage gaps — the untested detection surface</h4>");
    if gaps.is_empty() {
        h.push_str(&rt_empty(
            "No coverage gap was recorded: every examined surface carries an explicit \
             outcome, so the engagement's telemetry can be reconciled against the target's \
             full request log.",
        ));
    } else {
        h.push_str(&format!(
            "<p>{} surface/risk-class pair(s) were <b>not</b> exercised. A defender's logs \
             will contain <i>no traffic</i> for those combinations, which is itself a \
             signal worth noting: an absence of alerts for an untested surface is not \
             evidence of safety.</p>",
            gaps.len()
        ));
        h.push_str(
            r###"<table><thead><tr><th>Surface</th><th>Risk class</th><th>Why it is open</th></tr></thead><tbody>"###,
        );
        for g in gaps.iter().take(40) {
            h.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td class='muted'>{}</td></tr>",
                html_escape(&g.surface),
                html_escape(&g.risk_area),
                html_escape(&g.reason)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // ---------------------------------------------------------------------
    // Business Impact
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Business Impact",
        "💼",
        "What the confirmed findings mean for the target's business, expressed as the \
         attacker outcome rather than as a vulnerability name.",
    ));

    let confirmed: Vec<&VulnFinding> = crate::report_view::defensible_findings(results)
        .into_iter()
        .filter(|v| v.confidence.eq_ignore_ascii_case("CONFIRMED"))
        .collect();

    if confirmed.is_empty() && results.attack_paths.is_empty() {
        h.push_str(&rt_empty(
            "No business impact could be established: this engagement confirmed no \
             weakness and demonstrated no attack path. That is a statement about what was \
             tested, not a guarantee that the target is unaffected.",
        ));
    } else {
        if !confirmed.is_empty() {
            // The impact is stated as an aggregate, not as a second copy of
            // the findings table. Re-listing every finding title here gave
            // the operator the same list a fourth time and buried the
            // sentence that actually mattered: how much of the surface is
            // affected and how bad it is.
            h.push_str(&format!(
                "<p>{} finding(s) were confirmed by a live differential probe. Their \
                 effect on the business, grouped by severity:</p>",
                confirmed.len()
            ));
            h.push_str(
                r###"<table><thead><tr><th>Severity</th><th>Findings</th><th>Distinct assets affected</th><th>Attacker outcome</th></tr></thead><tbody>"###,
            );
            for sev in [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info,
            ] {
                let group: Vec<&&VulnFinding> =
                    confirmed.iter().filter(|v| v.severity == sev).collect();
                if group.is_empty() {
                    continue;
                }
                let mut assets: Vec<String> = Vec::new();
                for v in &group {
                    for a in v.affected.split(',') {
                        let a = a.trim();
                        if !a.is_empty() && !assets.contains(&a.to_string()) {
                            assets.push(a.to_string());
                        }
                    }
                }
                h.push_str(&format!(
                    "<tr><td><span class='chip' style='background:{}'>{}</span></td><td>{}</td>\
                     <td>{}</td><td class='muted'>{}</td></tr>",
                    sev_color(&sev),
                    sev_label(&sev),
                    group.len(),
                    assets.len(),
                    html_escape(&business_outcome_for(sev))
                ));
            }
            h.push_str("</tbody></table>");
            h.push_str(
                "<p class='muted'>Per-finding evidence, reproduction steps and the \
                 exploitation guidance for each of these are in the <b>All Findings</b> \
                 table — click a title for the drill-down.</p>",
            );
        }
        // The chain impact from the attack paths.
        if !results.attack_paths.is_empty() {
            h.push_str("<h4>Impact through the attack paths</h4><ul>");
            for p in &results.attack_paths {
                h.push_str(&format!(
                    "<li><b>{}</b> ({} / {}) — {}</li>",
                    html_escape(&p.name),
                    sev_label(&p.severity),
                    html_escape(&p.confidence),
                    html_escape(&p.impact)
                ));
            }
            h.push_str("</ul>");
        }
    }

    // ---------------------------------------------------------------------
    // Evidence and Reproduction
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Evidence and Reproduction",
        "🧾",
        "The raw material behind every claim above. The engagement persists a \
         machine-readable evidence trail next to this report.",
    ));

    h.push_str("<ul>");
    h.push_str(&format!(
        "<li><b>Validated red-team observations:</b> {}</li>",
        rt.all()
            .iter()
            .filter(|t| t.confidence.eq_ignore_ascii_case("CONFIRMED"))
            .count()
    ));
    h.push_str(&format!(
        "<li><b>Coverage ledger entries:</b> {} (of which {} are open gaps)</li>",
        results.coverage.len(),
        gaps.len()
    ));
    h.push_str(&format!(
        "<li><b>Scope-enforcement refusals:</b> {}</li>",
        results.scope_denials.len()
    ));
    h.push_str(&format!(
        "<li><b>Attack hypotheses:</b> {} ({} confirmed, {} rejected, {} open)</li>",
        results.hypotheses.len(),
        results
            .hypotheses
            .iter()
            .filter(|h| h.status == "CONFIRMED")
            .count(),
        results
            .hypotheses
            .iter()
            .filter(|h| h.status == "REJECTED")
            .count(),
        results
            .hypotheses
            .iter()
            .filter(|h| h.status == "OPEN" || h.status == "UNVERIFIED")
            .count()
    ));
    h.push_str("</ul>");

    // The reproduction payloads for each confirmed red-team finding — this is
    // what makes the report independently verifiable.
    // `RedTeamResults::all()` returns an owned `Vec<&RedTeamTest>`; bind it
    // to a local so the borrow outlives the temporary.
    let all_tests = results.redteam.all();
    let confirmed_tests: Vec<_> = all_tests
        .iter()
        .filter(|t| t.confidence.eq_ignore_ascii_case("CONFIRMED"))
        .collect();
    if !confirmed_tests.is_empty() {
        h.push_str("<h4>Reproduction</h4>");
        for t in confirmed_tests {
            h.push_str(&format!(
                "<div class='finding'><h3>{}</h3>",
                html_escape(&t.technique)
            ));
            h.push_str(&format!(
                "<p><b>URL:</b> <code>{}</code>{}</p>",
                html_escape(&t.target_url),
                t.parameter
                    .as_ref()
                    .map(|p| format!(" · <b>Parameter:</b> <code>{}</code>", html_escape(p)))
                    .unwrap_or_default()
            ));
            h.push_str(&format!(
                "<p><b>Payload:</b></p><pre>{}</pre>",
                html_escape(&t.payload)
            ));
            h.push_str(&format!(
                "<p><b>Evidence:</b></p><pre>{}</pre>",
                html_escape(&t.evidence)
            ));
            h.push_str("</div>");
        }
    } else {
        h.push_str(&rt_empty(
            "No confirmed red-team observation carried a reproduction payload in this \
             engagement.",
        ));
    }

    // Scope refusals are evidence too — but a wall of them buries the
    // report. Group them by the host that was refused and cap the detail.
    if !results.scope_denials.is_empty() {
        h.push_str("<h4>Scope enforcement — refused requests</h4>");
        h.push_str(&scope_denial_summary(&results.scope_denials));
    }

    // ---------------------------------------------------------------------
    // Remediation and Mitigation
    // ---------------------------------------------------------------------
    h.push_str(&rt_sub(
        "Remediation and Mitigation",
        "🛠️",
        "What to fix, in priority order, and what to change in the target's process to \
         make the next engagement cheaper and safer.",
    ));

    if confirmed.is_empty() && results.redteam.count() == 0 {
        h.push_str(&rt_empty(
            "No remediation is prescribed: this engagement established no weakness to \
             remediate. The recommendations below are about process, not about defects.",
        ));
    } else {
        // The per-item remediation checklist already exists, twice, in the
        // deliverable: the **Remediation Tracker** (a working checklist with
        // checkboxes and CSV/JSON export) and the **Remediation Priority
        // Matrix**. Re-rendering the actions here produced a third copy of
        // the same table. This subsection states the *shape* of the
        // remediation load and points at the two canonical sections.
        let mut by_sev: Vec<(Severity, usize)> = Vec::new();
        for sev in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            let n = confirmed.iter().filter(|v| v.severity == sev).count();
            if n > 0 {
                by_sev.push((sev, n));
            }
        }
        h.push_str(&format!(
            "<p>{} finding(s) carry a remediation action. The work is ordered by \
             severity:</p>",
            confirmed.len()
        ));
        h.push_str(
            r###"<table><thead><tr><th>Severity</th><th>Findings requiring action</th><th>Priority band</th></tr></thead><tbody>"###,
        );
        for (sev, n) in &by_sev {
            let band = match sev {
                Severity::Critical => "P1 — fix immediately",
                Severity::High => "P2 — fix in the current cycle",
                Severity::Medium => "P3 — schedule",
                Severity::Low => "P4 — plan",
                Severity::Info => "P5 — review",
            };
            h.push_str(&format!(
                "<tr><td><span class='chip' style='background:{}'>{}</span></td><td>{}</td>\
                 <td class='muted'>{}</td></tr>",
                sev_color(sev),
                sev_label(sev),
                n,
                html_escape(band)
            ));
        }
        h.push_str("</tbody></table>");
        h.push_str(
            "<p class='muted'>The action list itself — one row per finding, with the \
             asset, the fix and the effort estimate — is in the <b>Remediation Tracker</b> \
             and the <b>Remediation Priority Matrix</b> sections, both of which can be \
             exported as CSV or JSON.</p>",
        );
    }

    // Process recommendations that follow from the engagement itself.
    h.push_str("<h4>Process recommendations</h4><ul>");
    if !gaps.is_empty() {
        h.push_str(&format!(
            "<li><b>Close the {} open coverage gap(s).</b> An untested surface is not a \
             safe surface. Re-run with the missing module selected, or with a larger \
             request budget, before treating the absence of findings as assurance.</li>",
            gaps.len()
        ));
    }
    h.push_str(
        "<li><b>Log every differential request.</b> The engagement's probes were \
         designed to be distinguishable from normal traffic (a baseline request followed \
         by a mutated one). An application or WAF log that records both halves of each \
         pair would let the defender see the attack as it happened.</li>",
    );
    h.push_str(
        "<li><b>Rate-limit and alert on differential traffic.</b> The engagement used a \
         per-host token bucket precisely so it would not trip a limiter — a hostile \
         scanner will not be as polite.</li>",
    );
    h.push_str(
        "<li><b>Restrict redirect-following in edge devices.</b> The scope gate re-checks \
         every redirect hop; many web servers and proxies do not, which makes a single \
         `Location:` header an outbound pivot primitive.</li>",
    );
    h.push_str("</ul>");

    h.push_str(&section_close());
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::*;

    fn sample_results() -> ReconResults {
        ReconResults {
            meta: Meta {
                schema_version: crate::types::RESULTS_SCHEMA_VERSION,
                tool: "Night Crawler".into(),
                version: "test".into(),
                target_input: "example.test".into(),
                started_at: crate::util::now_string(),
                finished_at: crate::util::now_string(),
                duration_secs: 1,
            },
            target: TargetInfo {
                input_kind: "domain".into(),
                input: "example.test".into(),
                ip: None,
                hostname: None,
                reverse_dns: None,
                inferred_domain: None,
                alive: true,
                liveness_method: "tcp".into(),
                rtt_ms: Some(1.0),
                ptr_domains: vec![],
                cert_domains: vec![],
                ttl_guess_os: None,
                ttl_value: None,
                traceroute: vec![],
                geo: None,
                open_ports: vec![],
                mac_address: None,
            },
            vulns: vec![VulnFinding {
                title: "Cross-Site Scripting — reflected XSS".into(),
                severity: Severity::High,
                confidence: "CONFIRMED".into(),
                cve: None,
                affected: "http://example.test/page?q=hello".into(),
                // The literal `</script>` is what an HTML injection payload
                // looks like. It must never terminate the inline script
                // element that carries the report's JSON payloads.
                evidence: "GET /page?q=<script>alert(1)</script> -> HTTP 200".into(),
                description: "reflected".into(),
                reference: None,
                exploit_available: None,
                exploit_sources: vec![],
                remediation_priority: Some(1),
                next_steps: vec![],
            }],
            ports: vec![],
            dns: None,
            subdomains: vec![],
            subdirs: vec![],
            http: vec![],
            webscan: vec![],
            snmp: None,
            ldap: None,
            netbios: None,
            smb: None,
            whois: None,
            dorks: vec![],
            graph: GraphData::default(),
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
            hypotheses: Vec::new(),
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

    /// A budget-truncated engagement must not read like a completed one.
    ///
    /// Doctrine §15: an absent finding is never a clean surface. A run
    /// that stopped on its work budget with high-severity gaps still open
    /// is *incomplete*, and the report has to say so in the places the
    /// operator actually reads.
    #[test]
    fn a_budget_truncated_engagement_says_it_is_incomplete() {
        let mut r = sample_results();
        r.completion_reason = "terminal: maximum recursion depth reached (10) — Engine \
             close-out: the work budget (10 depth slots) was spent with coverage gaps still \
             open — the engagement is not complete: 1 CRITICAL/HIGH coverage gap(s) remain. \
             The assessment is INCOMPLETE."
            .into();
        r.coverage_gaps = vec![crate::modules::recursive_agent::CoverageGap {
            area: "surface".into(),
            severity: "High".into(),
            description: "No local privilege-escalation surface enumerated".into(),
            suggested_actions: vec!["privesc_enum".into()],
            evidence_refs: vec!["observed_service:http:8766/tcp".into()],
        }];
        let html = build_html(&r);

        // The terminal reason is stated, and it is stated as incomplete.
        assert!(
            html.contains("The assessment is <b>INCOMPLETE</b>"),
            "the report must not present a truncated engagement as complete"
        );
        assert!(
            html.contains("maximum recursion depth reached"),
            "the report must carry the terminal reason"
        );

        // The gap is named, once, in the canonical place.
        assert!(
            html.contains("No local privilege-escalation surface enumerated"),
            "the unexamined surface must be named"
        );
        assert!(
            html.contains("were never executed"),
            "the report must distinguish 'not examined' from 'examined and clean'"
        );
        assert!(
            html.contains("privesc_enum"),
            "the gap must name the primitive that would close it"
        );
    }

    /// A run that closed with no open high-severity gap must not carry
    /// the incomplete banner.
    #[test]
    fn a_complete_engagement_does_not_claim_to_be_incomplete() {
        let mut r = sample_results();
        r.completion_reason = "terminal: maximum recursion depth reached (10) — Engine \
             close-out: the work budget was spent and no CRITICAL/HIGH coverage gap remains, \
             so the assessment is COMPLETE."
            .into();
        let html = build_html(&r);
        assert!(
            !html.contains("The assessment is <b>INCOMPLETE</b>"),
            "a complete engagement must not be labelled incomplete"
        );
        assert!(
            html.contains("The assessment closed cleanly"),
            "the report must still say how the engagement ended"
        );
    }

    /// A finding whose evidence contains `</script>` must not break the
    /// inline JavaScript that renders every graph in the report.
    #[test]
    fn script_payload_in_evidence_does_not_break_inline_js() {
        let html = build_html(&sample_results());
        // Every `</script>` must be a real script terminator, never one
        // that came from a finding's evidence.
        let terminators = html.matches("</script>").count();
        let openings = html.matches("<script").count();
        assert_eq!(
            openings, terminators,
            "unbalanced script tags: {openings} open vs {terminators} close"
        );
        // The payload must appear escaped inside the JSON payloads.
        assert!(
            !html.contains("</script>alert(1)"),
            "raw </script> from evidence leaked into the document"
        );
    }

    /// Truncation must never split a multi-byte UTF-8 code point.
    #[test]
    fn truncate_chars_is_utf8_safe() {
        let s = "SQL Injection — error-based (single quote)";
        let t = truncate_chars(s, 22);
        // 22 characters of content plus the ellipsis.
        assert_eq!(t.chars().count(), 23);
        // The retained prefix must be exactly the first 22 characters.
        let prefix: String = s.chars().take(22).collect();
        assert!(t.starts_with(&prefix));
        assert!(t.ends_with('…'));
        // Must not panic on any boundary.
        for n in 0..s.chars().count() {
            let out = truncate_chars(s, n);
            assert!(out.chars().count() <= n + 1);
        }
    }

    /// JSON embedded in an inline script must not be able to close the
    /// script element.
    #[test]
    fn js_json_escapes_html_terminators() {
        let v = serde_json::json!({"x": "</script><img src=x onerror=alert(1)>"});
        let s = js_json(&v);
        assert!(!s.contains("</script>"));
        assert!(!s.contains('<'));
        assert!(!s.contains('>'));
        // Still valid JSON that decodes to the original value.
        let back: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(back, v);
    }

    // =====================================================================
    // DNS reconnaissance / zone transfer regression tests
    // =====================================================================

    fn dns_results(axfr: bool) -> ReconResults {
        let mut r = sample_results();
        r.dns = Some(DnsResults {
            records: vec![DnsRecord {
                rtype: "A".into(),
                name: "www.example.test".into(),
                value: "203.0.113.10".into(),
                ttl: Some(300),
            }],
            axfr_servers: vec!["ns1.example.test".into()],
            axfr_records: if axfr {
                vec![DnsRecord {
                    rtype: "A".into(),
                    name: "internal-build.example.test".into(),
                    value: "10.0.0.7".into(),
                    ttl: Some(300),
                }]
            } else {
                vec![]
            },
            axfr_success: axfr,
            axfr_note: if axfr {
                "AXFR accepted".into()
            } else {
                "refused on all NS".into()
            },
            wildcard: Some("*.example.test".into()),
            resolver_note: String::new(),
        });
        r
    }

    /// The HTML report is the operator's deliverable. DNS records and the
    /// zone-transfer verdict must be in it — they used to exist only in the
    /// JSON and the markdown report.
    #[test]
    fn the_dns_section_is_rendered() {
        let html = build_html(&dns_results(false));
        // The section title goes through `html_escape`, so the ampersand in
        // the title is an entity in the rendered document.
        let expected = format!("{}</h2>", html_escape("DNS Reconnaissance & Zone Transfer"));
        assert!(
            html.contains(&expected),
            "the DNS section must exist in the HTML report"
        );
        assert!(
            html.contains("www.example.test"),
            "collected DNS records must be rendered"
        );
        assert!(
            html.contains("wildcard detected"),
            "a DNS wildcard must be reported as an observation"
        );
    }

    /// A successful zone transfer is a Critical disclosure and must be
    /// rendered as such — with the measured record count and a reproduction
    /// command.
    #[test]
    fn a_successful_axfr_is_rendered_as_critical_with_evidence() {
        let html = build_html(&dns_results(true));
        assert!(
            html.contains("DNS zone transfer (AXFR) permitted"),
            "the zone-transfer finding must be rendered"
        );
        assert!(
            html.contains("1 record(s) exposed"),
            "the finding must state the measured impact"
        );
        assert!(
            html.contains("dig AXFR"),
            "the finding must carry a reproduction command"
        );
        assert!(
            html.contains("internal-build.example.test"),
            "the leaked record must be quoted as evidence"
        );
        assert!(
            html.contains("Zone contents disclosed"),
            "the disclosed zone contents must be listed"
        );
    }

    /// A refused zone transfer is a clean surface and must be reported as
    /// such — not as a finding.
    #[test]
    fn a_refused_axfr_is_reported_as_refused() {
        let html = build_html(&dns_results(false));
        assert!(
            html.contains("refused"),
            "the AXFR verdict must be rendered"
        );
        assert!(
            !html.contains("DNS zone transfer (AXFR) permitted"),
            "a refused zone transfer must not be rendered as a disclosure"
        );
    }

    // =====================================================================
    // §27.16 — RED TEAM ASSESSMENT regression tests
    // =====================================================================

    /// The §27.16 doctrine requires a full red-team assessment. Every one of
    /// the sixteen sub-sections must be present — a missing sub-section is a
    /// silent scope reduction in the deliverable.
    #[test]
    fn red_team_assessment_renders_every_required_subsection() {
        let html = build_html(&sample_results());
        let required = [
            "Initial Access Opportunities",
            "Attack Hypotheses",
            "Validated Attack Paths",
            "Web and API Exploitation Assessment",
            "Identity and Privilege Analysis",
            "Linux Privilege Escalation",
            "Windows Privilege Escalation",
            "Active Directory Assessment",
            "Internal Network Assessment",
            "Cloud and Container Assessment",
            "Lateral Movement Assessment",
            "MITRE ATT&CK Mapping",
            "Defensive Detection Assessment",
            "Business Impact",
            "Evidence and Reproduction",
            "Remediation and Mitigation",
        ];
        for title in required {
            // `rt_sub` renders "<h3>{icon} {escaped title}</h3>", so the
            // expected string must be escaped the same way (e.g. the `&`
            // in "ATT&CK" becomes `&`).
            let expected = format!(" {}</h3>", html_escape(title));
            assert!(
                html.contains(&expected),
                "§27.16 sub-section missing: {title}"
            );
        }
    }

    /// A heading with no body is worse than no heading: it reads as "we
    /// looked and found nothing" when in fact nothing was examined. Every
    /// sub-section must be followed by substantive content.
    #[test]
    fn red_team_assessment_subsections_are_never_blank() {
        let html = build_html(&sample_results());
        let start = html
            .find("<h2>🎯 Red Team Assessment</h2>")
            .expect("Red Team Assessment h2 missing");
        let block = &html[start..];

        // Collect the `<h3>` sub-headings and assert each is followed by
        // non-whitespace content before the next `<h3>`/`<h2>`.
        let mut heads: Vec<(usize, String)> = Vec::new();
        let mut cursor = 0usize;
        while let Some(rel) = block[cursor..].find("<h3>") {
            let abs = cursor + rel;
            let line_end = block[abs..]
                .find("</h3>")
                .map(|p| abs + p + 5)
                .unwrap_or(abs);
            heads.push((abs, block[abs..line_end].to_string()));
            cursor = line_end;
        }
        assert!(
            heads.len() >= 16,
            "expected at least 16 sub-sections, found {}",
            heads.len()
        );

        for (i, (pos, head)) in heads.iter().enumerate() {
            let body_start = pos + head.len();
            let body_end = heads.get(i + 1).map(|(p, _)| *p).unwrap_or(block.len());
            let body = &block[body_start..body_end];
            // Strip the explanatory <p class='muted'> note that immediately
            // follows the heading, then require real content.
            let trimmed = body
                .replace("<p class='muted'>", "")
                .replace("</p>", "")
                .replace("<p class='muted' style='font-style:italic;'>", "");
            let meaningful: String = trimmed
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '<' && *c != '>')
                .collect();
            assert!(
                meaningful.len() > 20,
                "sub-section is effectively blank: {head}"
            );
        }
    }

    /// The doctrine's section order must be preserved: the red-team
    /// assessment sits after the red-team operations and before the
    /// limitations and conclusion.
    #[test]
    fn red_team_assessment_preserves_h2_ordering() {
        let html = build_html(&sample_results());
        let ops = html
            .find("<h2>🗡️ Red Team Operations</h2>")
            .expect("Red Team Operations h2 missing");
        let rta = html
            .find("<h2>🎯 Red Team Assessment</h2>")
            .expect("Red Team Assessment h2 missing");
        let lim = html
            .find("<h2>⚠️ Limitations</h2>")
            .expect("Limitations h2 missing");
        let con = html
            .find("<h2>🏁 Conclusion</h2>")
            .expect("Conclusion h2 missing");

        assert!(
            ops < rta,
            "Red Team Assessment must follow Red Team Operations"
        );
        assert!(rta < lim, "Red Team Assessment must precede Limitations");
        assert!(lim < con, "Limitations must precede Conclusion");
    }

    /// With no data at all, every sub-section must state honestly that
    /// nothing was established — never render a bare heading.
    #[test]
    fn red_team_assessment_empty_results_are_honest_not_blank() {
        let mut results = sample_results();
        results.vulns.clear();
        results.ports.clear();
        results.http.clear();
        results.redteam = RedTeamResults::default();
        results.hypotheses.clear();
        results.attack_paths.clear();
        results.coverage.clear();
        results.scope_denials.clear();
        results.egress_hosts.clear();

        let html = build_html(&results);
        let start = html
            .find("<h2>🎯 Red Team Assessment</h2>")
            .expect("Red Team Assessment h2 missing");
        let block = &html[start..];

        // Every sub-section must contain an explicit "nothing established"
        // statement. The phrases differ per section, so assert on the
        // characteristic wording rather than one shared string.
        let honesty_markers = [
            "No initial-access opportunity was established",
            "No attack hypothesis was derived",
            "No attack path was generated",
            "No web or API exploitation assessment was performed",
            "No identity data was collected",
            "No Linux host was identified",
            "No Windows host was identified",
            "No Active Directory surface was identified",
            "No internal network surface was mapped",
            "No cloud or container exposure was identified",
            "No lateral movement path was established or attempted",
            "No technique could be mapped",
            // An empty ledger means every risk class was never examined —
            // which the ledger correctly reports as an open gap, not as a
            // clean result.
            "were <b>not</b> exercised",
            "No business impact could be established",
            "No confirmed red-team observation carried a reproduction payload",
            "No remediation is prescribed",
        ];
        for marker in honesty_markers {
            assert!(
                block.contains(marker),
                "empty-results report lost the honest statement: {marker}"
            );
        }
    }

    /// The business-impact and remediation sections must never render an
    /// empty cell where a `VulnFinding` has no explicit remediation string
    /// (`VulnFinding` has `next_steps`, not `remediation`).
    #[test]
    fn red_team_assessment_derives_remediation_from_next_steps() {
        let mut results = sample_results();
        results.vulns.clear();
        results.vulns.push(VulnFinding {
            title: "SQL Injection — error-based".into(),
            severity: Severity::Critical,
            confidence: "CONFIRMED".into(),
            cve: None,
            affected: "http://example.test/item?id=1".into(),
            evidence: "GET /item?id=1' -> HTTP 500 SQL error".into(),
            description: "unescaped id parameter".into(),
            reference: None,
            exploit_available: None,
            exploit_sources: vec![],
            remediation_priority: Some(1),
            next_steps: vec!["Use parameterised queries".into()],
        });
        let html = build_html(&results);
        assert!(
            html.contains("Use parameterised queries"),
            "remediation text from next_steps was dropped from the report"
        );
        // The MITRE mapping must derive a technique for the finding rather
        // than rendering an empty table.
        assert!(
            html.contains("T1190"),
            "category-derived MITRE technique missing for a SQLi finding"
        );
    }

    // =====================================================================
    // §18 — DECISION PROVENANCE regression tests
    // =====================================================================

    /// A report whose decisions all came from the model must say so, and
    /// must not claim a planner fallback that never happened.
    #[test]
    fn provenance_badge_reports_an_ai_driven_run() {
        let mut results = sample_results();
        results.ai_decisions = vec![
            crate::types::AiDecision {
                stage: "recursive-0".into(),
                decision: "web_dir_enum".into(),
                rationale: "Directory enumeration is still uncovered.".into(),
            },
            crate::types::AiDecision {
                stage: "recursive-1".into(),
                decision: "cve_mapping".into(),
                rationale: "Services are fingerprinted.".into(),
            },
        ];

        let html = build_html(&results);
        assert!(
            html.contains("AI-DRIVEN"),
            "an all-model run must be badged AI-DRIVEN"
        );
        assert!(
            !html.contains("PLANNER-ONLY"),
            "an all-model run must not claim the planner drove it"
        );
        assert!(
            html.contains("selected by: <span style='color:#86efac;'>model</span>"),
            "each decision must be labelled with the model as its selector"
        );
    }

    /// A run whose NVIDIA endpoint answered 403 must be labelled
    /// PLANNER-ONLY, and the Limitations section must say plainly that the
    /// model did not drive the engagement. Without this, a degraded run is
    /// indistinguishable from an AI-driven one.
    #[test]
    fn provenance_badge_reports_a_planner_only_run() {
        let mut results = sample_results();
        results.ai_decisions = vec![crate::types::AiDecision {
            stage: "deterministic-1".into(),
            decision: "redteam_full".into(),
            rationale: "Deterministic planner: closing critical gap.".into(),
        }];

        let html = build_html(&results);
        assert!(
            html.contains("PLANNER-ONLY"),
            "a planner-only run must be badged PLANNER-ONLY"
        );
        assert!(
            html.contains("Action selection was not model-driven"),
            "the limitations section must disclose that the model did not drive the run"
        );
        assert!(
            html.contains("did not drive this engagement"),
            "the badge must state the model did not drive the engagement"
        );
    }

    /// A mixed run — the model drove some turns, the planner covered for it
    /// after failures — must be labelled MIXED and must carry both counts.
    #[test]
    fn provenance_badge_reports_a_mixed_run() {
        let mut results = sample_results();
        results.ai_decisions = vec![
            crate::types::AiDecision {
                stage: "recursive-0".into(),
                decision: "web_dir_enum".into(),
                rationale: "model turn".into(),
            },
            crate::types::AiDecision {
                stage: "deterministic-2".into(),
                decision: "cve_mapping".into(),
                rationale: "planner turn".into(),
            },
        ];

        let html = build_html(&results);
        assert!(
            html.contains("MIXED"),
            "a partially model-driven run must be badged MIXED"
        );
        assert!(
            html.contains("Partial model control"),
            "the limitations section must disclose the partial control"
        );
    }

    /// A fixed-phase run performed no OODA action selection at all, so the
    /// report must not claim any model drove it.
    #[test]
    fn provenance_badge_reports_a_fixed_phase_run() {
        let mut results = sample_results();
        results.ai_decisions = vec![crate::types::AiDecision {
            stage: "module-plan".into(),
            decision: "[port_scan, service_detect]".into(),
            rationale: "chose 2 modules".into(),
        }];

        let html = build_html(&results);
        assert!(
            html.contains("FIXED PHASES"),
            "a fixed-phase run must be badged FIXED PHASES"
        );
        assert!(
            !html.contains("AI-DRIVEN"),
            "a fixed-phase run must not claim AI-driven control"
        );
    }

    // =====================================================================
    // §20 — the report must not lie about what happened
    // =====================================================================

    /// An AI-driven engagement must never claim the agent was offline.
    ///
    /// The defect this guards against was real: the executive summary
    /// keyed off `results.ai_report` being `None`, and the OODA path
    /// *always* leaves it `None` (only the fixed-phase path writes a prose
    /// report). So every model-driven engagement rendered "the AI agent was
    /// offline" while the decision log recorded a dozen model turns.
    ///
    /// The driver must come from the decision log, not from the presence
    /// of a prose summary.
    #[test]
    fn an_ai_driven_run_never_claims_the_agent_was_offline() {
        let mut results = sample_results();
        results.ai_report = None; // the OODA path's normal state
        results.ai_decisions = vec![crate::types::AiDecision {
            stage: "recursive-observe".into(),
            decision: "web_dir_enum".into(),
            rationale: "the web surface is still unmapped".into(),
        }];

        let html = build_html(&results);
        let lowered = html.to_lowercase();
        assert!(
            !lowered.contains("agent was offline"),
            "an AI-driven run must not claim the agent was offline"
        );
        assert!(
            !lowered.contains("the model did not drive this engagement"),
            "an AI-driven run must not claim the model did not drive it"
        );
        assert!(
            html.contains("AI-DRIVEN"),
            "an AI-driven run must carry the AI-DRIVEN badge"
        );
    }

    /// A hardening note is a real observation but doctrine §13.6 says it is
    /// not a standalone finding. It must have its own section and must not
    /// reach the findings table, the risk score or the remediation tracker.
    #[test]
    fn a_hardening_note_is_quarantined_from_the_findings_table() {
        let mut results = sample_results();
        // A CORS wildcard: Access-Control-Allow-Origin: * with no
        // credentials. Real, worth recording, not a finding.
        results
            .redteam
            .access_control
            .push(crate::types::RedTeamTest {
                category: crate::types::redteam_cat::HARDENING_NOTE.into(),
                technique: "CORS wildcard policy".into(),
                target_url: "http://example.test/".into(),
                parameter: None,
                payload: String::new(),
                severity: Severity::Low,
                confidence: "CONFIRMED".into(),
                evidence:
                    "Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: absent"
                        .into(),
                description:
                    "The server returns Access-Control-Allow-Origin: * with no credentials.".into(),
                remediation: "Restrict the allowed origins.".into(),
                mitre: None,
                cwe: None,
                cvss: None,
            });

        let html = build_html(&results);

        // It has its own section.
        assert!(
            html.contains("Hardening Notes"),
            "the Hardening Notes section must exist"
        );

        // It is not in the findings table. The table is the `<table>` that
        // follows the "All Findings" heading.
        let table = html
            .split("All Findings")
            .nth(1)
            .and_then(|rest| {
                let start = rest.find("<table")?;
                let end = rest[start..].find("</table>")? + start;
                Some(&rest[start..end])
            })
            .expect("the findings table must exist");
        assert!(
            !table.contains("CORS wildcard policy"),
            "a hardening note must not appear in the findings table"
        );

        // And it did not inflate the risk score.
        let score = compute_risk_score(&results);
        assert_eq!(
            score, 15,
            "only the defensible finding may contribute to the risk score"
        );
    }

    /// A kill-chain stage the engagement never entered is *not reached*,
    /// not *pending*. "Pending" implies queued work the engagement never
    /// promised.
    #[test]
    fn an_unreached_kill_chain_stage_is_not_reached_not_pending() {
        let results = sample_results();
        let phases = build_kill_chain_phases(&results);
        assert!(!phases.is_empty(), "the kill chain must have stages");
        for p in &phases {
            assert!(
                matches!(
                    p.status.as_str(),
                    "completed" | "active" | "not-reached" | "pending"
                ),
                "kill-chain stage '{}' has an unknown status '{}'",
                p.id,
                p.status
            );
            assert!(
                p.status != "pending",
                "kill-chain stage '{}' must not be labelled pending — it was \
                 never entered",
                p.id
            );
        }
        assert!(
            phases.iter().any(|p| p.status == "not-reached"),
            "a recon-only engagement must have at least one not-reached stage"
        );
    }

    /// The API route inventory is collapsed on (method, path, type). The
    /// same route seen on two base URLs is one row with a "Seen on" list,
    /// not two rows.
    #[test]
    fn the_api_table_collapses_duplicate_routes() {
        use crate::modules::api_discovery::{ApiEndpoint, ApiType};

        let mut results = sample_results();
        results.api_endpoints = vec![
            ApiEndpoint {
                url: "http://a.example.test/api/users".into(),
                method: "GET".into(),
                path: "/api/users".into(),
                api_type: ApiType::Rest,
                spec_url: None,
                title: None,
                description: None,
                parameters: vec![],
                auth_required: false,
                source: "test".into(),
            },
            ApiEndpoint {
                url: "http://b.example.test/api/users".into(),
                method: "GET".into(),
                path: "/api/users".into(),
                api_type: ApiType::Rest,
                spec_url: None,
                title: None,
                description: None,
                parameters: vec![],
                auth_required: false,
                source: "test".into(),
            },
        ];

        let summary = summarise_api_surface(&results);
        assert_eq!(
            summary.distinct_routes, 1,
            "the same (method, path, type) seen twice is one route"
        );
        assert_eq!(
            summary.raw_records, 2,
            "the raw discovery count is still two"
        );
        assert_eq!(
            summary.distinct_hosts, 2,
            "both base URLs must still be reported"
        );
    }

    /// Every finding's exploitation guidance is guidance, never a record of
    /// exploitation. The rail and the proof basis are not optional.
    #[test]
    fn every_finding_carries_a_not_executed_rail_and_a_proof_basis() {
        let mut results = sample_results();
        // A CVE-derived finding: a version-verified advisory match, never a
        // live trigger. The CVE entry in the register is the authority —
        // the proof basis must be derived from it, not from the wording of
        // the finding's evidence string.
        results.cves.push(crate::types::CveEntry {
            id: "CVE-2024-0001".into(),
            product: "OpenSSL".into(),
            description: "advisory".into(),
            severity: "HIGH".into(),
            score: 7.5,
            url: "https://nvd.nist.gov/vuln/detail/CVE-2024-0001".into(),
            cvss_vector: None,
            exploit_available: false,
            exploit_sources: vec![],
            published_date: None,
            modified_date: None,
            version: Some("1.1.1".into()),
            match_kind: "version".into(),
        });
        results.vulns.push(VulnFinding {
            title: "OpenSSL — CVE-2024-0001".into(),
            severity: Severity::High,
            confidence: "LIKELY".into(),
            cve: Some("CVE-2024-0001".into()),
            affected: "http://example.test:443/".into(),
            evidence: "version 1.1.1 matched the advisory's affected range".into(),
            description: "version match".into(),
            reference: Some("https://nvd.nist.gov/vuln/detail/CVE-2024-0001".into()),
            exploit_available: None,
            exploit_sources: vec![],
            remediation_priority: Some(2),
            next_steps: vec![],
        });

        let details = crate::report_view::build_finding_details(&results);
        assert_eq!(
            details.len(),
            results.vulns.len(),
            "every register entry must have a drill-down"
        );
        for d in &details {
            assert!(
                d.exploitation.safety.contains("NOT executed"),
                "finding '{}' has guidance without the not-executed rail: {}",
                d.title,
                d.exploitation.safety
            );
            assert!(
                !d.exploitation.steps.is_empty(),
                "finding '{}' has no exploitation guidance steps",
                d.title
            );
            assert!(
                matches!(
                    d.proof_basis.as_str(),
                    "executed-live" | "static-analysis-unexecuted" | "unverified"
                ),
                "finding '{}' has an unknown proof basis '{}'",
                d.title,
                d.proof_basis
            );
        }

        // The CVE finding is a static conclusion, never a live trigger.
        let cve = details
            .iter()
            .find(|d| d.cve.is_some())
            .expect("the CVE finding must have a drill-down");
        assert_eq!(
            cve.proof_basis, "static-analysis-unexecuted",
            "a CVE match must never be presented as an executed proof"
        );
        assert!(
            cve.proof_basis_note.to_lowercase().contains("not"),
            "the CVE proof basis must explain that it was not triggered: {}",
            cve.proof_basis_note
        );
    }

    /// A CVE whose product/version was never verified must never reach the
    /// findings register as a version match, and a finding that merely
    /// *mentions* a CVE without a verified advisory behind it is
    /// `unverified`, never a static-analysis conclusion.
    #[test]
    fn an_unverified_cve_never_becomes_a_static_analysis_conclusion() {
        let mut results = sample_results();
        // A keyword hit: no observed product, no observed version.
        results.cves.push(crate::types::CveEntry {
            id: "CVE-2024-9999".into(),
            product: String::new(),
            description: "keyword hit".into(),
            severity: "HIGH".into(),
            score: 8.8,
            url: "https://example.test/CVE-2024-9999".into(),
            cvss_vector: None,
            exploit_available: false,
            exploit_sources: vec![],
            published_date: None,
            modified_date: None,
            version: None,
            match_kind: "keyword".into(),
        });
        results.vulns.push(VulnFinding {
            title: "Something — CVE-2024-9999".into(),
            severity: Severity::High,
            confidence: "UNCONFIRMED".into(),
            cve: Some("CVE-2024-9999".into()),
            affected: "http://example.test/".into(),
            evidence: "keyword hit with no observed product or version".into(),
            description: "keyword hit".into(),
            reference: None,
            exploit_available: None,
            exploit_sources: vec![],
            remediation_priority: None,
            next_steps: vec![],
        });

        let details = crate::report_view::build_finding_details(&results);
        let cve = details
            .iter()
            .find(|d| d.cve.is_some())
            .expect("the finding must have a drill-down");
        assert_eq!(
            cve.proof_basis, "unverified",
            "a keyword CVE hit must not be dressed up as a version-verified \
             static-analysis conclusion"
        );
    }
}
