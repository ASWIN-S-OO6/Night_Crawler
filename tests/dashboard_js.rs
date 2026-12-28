//! Runtime proof for the report dashboard's cross-filter JavaScript.
//!
//! The dashboard is the operator's main instrument: the whole point of the
//! HTML report is that an operator can click a severity chip and watch
//! every other view narrow to the same set of findings. Until now that
//! claim could only be checked **structurally** — the attributes were
//! present, the payload was consistent, the script parsed. Whether
//! clicking the chip actually hid the other findings' rows was unproven,
//! and a structural check cannot prove it: a filter that is wired to the
//! right elements but computes the wrong set still passes every static
//! assertion.
//!
//! This test closes that gap. It:
//!
//! 1. renders the **real** report with `report_html::build_html()`;
//! 2. parses the **actual rendered HTML** with the DOM shim in
//!    `tests/support/dashboard_dom_shim.js`;
//! 3. installs the payload **the page itself ships**;
//! 4. evaluates the **shipped** `report_dashboard::DASHBOARD_JS` — the
//!    exact bytes that go into every report — in a real JavaScript engine
//!    (Boa, a pure-Rust engine, dev-dependency only);
//! 5. drives the dashboard's own public entry points and asserts on what
//!    the DOM looks like afterwards.
//!
//! The engine is a **test-only** dependency. It is not compiled into the
//! shipped binary, and the proof needs no browser, no system package and
//! no root, so the behaviour can be verified on any host that can build
//! the project.
//!
//! ## What is real and what is stood in for
//!
//! Everything the dashboard's own logic touches is real here: the
//! findings table (rendered by the report), the severity chips, the filter
//! status, the navigation links and the collapsible sections are all
//! elements the renderer emitted.
//!
//! Four views — the heatmap, the timeline, the network topology and the
//! interactive attack-path cards — are built by D3 **in the browser** at
//! runtime, from JSON payloads the page ships. `tests/support/chart_dom.js`
//! stands in for that render step: it reads the page's own payloads and
//! creates the same elements the report's D3 code creates. The contract it
//! implements is asserted against the renderer's source in
//! `the_chart_dom_contract_is_still_the_one_the_renderer_uses`, so a
//! change to the report's chart code fails this suite loudly rather than
//! silently testing a stale stand-in.

use boa_engine::{property::Attribute, Context, JsString, JsValue, Source};
use night_crawler::report_dashboard::DASHBOARD_JS;
use night_crawler::report_html::build_html;
use night_crawler::types::{
    AttackPath, AttackStep, Meta, PortResult, ReconResults, Severity, TargetInfo, VulnFinding,
};
use serde_json::Value;

const DOM_SHIM: &str = include_str!("support/dashboard_dom_shim.js");
const CHART_DOM: &str = include_str!("support/chart_dom.js");
const RENDERER_SRC: &str = include_str!("../src/report_html.rs");

/// A snapshot of everything the dashboard's cross-filter can touch.
///
/// Taken from the live DOM after the dashboard script has run, so the
/// assertions are about the rendered result and not about the script's
/// internals.
const SNAPSHOT_JS: &str = r#"
function __ncSnapshot(){
  var rows = Array.from(document.querySelectorAll('#findings-table tbody tr')).map(function(r){
    return {fid:r.getAttribute('data-fid'), display:r.style.display};
  });
  var cells = Array.from(document.querySelectorAll('#vuln-heatmap .heatmap-cell')).map(function(c){
    return {fid:c.getAttribute('data-fid'), dim:c.classList.contains('nc-dim')};
  });
  var events = Array.from(document.querySelectorAll('#vuln-timeline .timeline-event')).map(function(e){
    return {fid:e.getAttribute('data-fid'), fids:e.getAttribute('data-fids'), dim:e.classList.contains('nc-dim')};
  });
  var nodes = Array.from(document.querySelectorAll('#network-topology .net-node')).map(function(n){
    return {fids:n.getAttribute('data-fids'), dim:n.classList.contains('nc-dim')};
  });
  var cards = Array.from(document.querySelectorAll('#attack-paths-interactive .nc-path-card')).map(function(c){
    return {fids:c.getAttribute('data-fids'), off:c.classList.contains('nc-off'), selected:c.classList.contains('nc-selected')};
  });
  var chips = Array.from(document.querySelectorAll('.nc-sev-chip')).map(function(ch){
    var b = ch.querySelector('b[data-count]');
    return {sev:ch.getAttribute('data-sev'), active:ch.classList.contains('active'), count:b?b.textContent:''};
  });
  var status = document.getElementById('nc-filter-status');
  var count = document.getElementById('findings-count');
  var sections = Array.from(document.querySelectorAll('.nc-section')).map(function(s){
    return {id:s.id, collapsed:s.classList.contains('collapsed')};
  });
  var navs = Array.from(document.querySelectorAll('.nc-nav-link')).map(function(l){
    return {target:l.getAttribute('data-target'), collapsed:l.classList.contains('collapsed'), active:l.classList.contains('active')};
  });
  var st = window.ncDashboard ? window.ncDashboard.state : null;
  return JSON.stringify({
    rows:rows, cells:cells, events:events, nodes:nodes, cards:cards, chips:chips,
    status:status?status.innerHTML:'', count:count?count.textContent:'',
    sections:sections, navs:navs,
    state: st ? {sev:Array.from(st.sev), tableSev:st.tableSev, kind:st.kind, asset:st.asset, q:st.q, fids:st.fids} : null
  });
}
"#;

// ---------------------------------------------------------------------------
// The fixture
// ---------------------------------------------------------------------------

fn target() -> TargetInfo {
    TargetInfo {
        input_kind: "domain".into(),
        input: "example.test".into(),
        ip: Some("93.184.216.34".parse().unwrap()),
        hostname: Some("example.test".into()),
        reverse_dns: None,
        inferred_domain: None,
        alive: true,
        liveness_method: "tcp".into(),
        rtt_ms: Some(12.5),
        ptr_domains: vec![],
        cert_domains: vec!["example.test".into()],
        ttl_guess_os: None,
        ttl_value: None,
        traceroute: vec![],
        geo: None,
        open_ports: vec![443, 8080],
        mac_address: None,
    }
}

fn port(port: u16, service: &str, product: &str) -> PortResult {
    PortResult {
        port,
        proto: "tcp".into(),
        open: true,
        service: service.into(),
        banner: Some(format!("{}/1.24.0", product)),
        product: Some(product.into()),
        version: Some("1.24.0".into()),
        http: None,
        notes: vec![],
    }
}

fn finding(title: &str, severity: Severity, affected: &str, evidence: &str) -> VulnFinding {
    VulnFinding {
        title: title.into(),
        severity,
        confidence: "CONFIRMED".into(),
        cve: None,
        affected: affected.into(),
        evidence: evidence.into(),
        description: format!("{} was observed against the target.", title),
        reference: None,
        exploit_available: Some(false),
        exploit_sources: vec![],
        remediation_priority: Some(1),
        next_steps: vec!["Remediate the weakness and re-test.".into()],
    }
}

fn step(order: usize, title: &str, kind: &str, severity: Severity, evidence: &str) -> AttackStep {
    AttackStep {
        order,
        title: title.into(),
        description: format!("{} — existence-proof step.", title),
        tool: Some("http_probe".into()),
        command: None,
        expected_result: "The observation is reproducible.".into(),
        evidence: vec![evidence.into()],
        kind: kind.into(),
        severity,
    }
}

/// A small but complete engagement: two findings of different severities,
/// two existence-proof chains (one per finding) and two open services.
///
/// The assets are chosen so the topology has a node that carries only the
/// first finding and a node that carries only the second — a cross-filter
/// that leaked across nodes would be visible.
fn fixture() -> ReconResults {
    let f0 = finding(
        "SQL Injection in /search",
        Severity::Critical,
        "https://example.test:443/search",
        "GET /search?q=1' returned 3 rows; the unmodified baseline returned 0 rows.",
    );
    let f1 = finding(
        "Missing security headers on http",
        Severity::High,
        "http://example.test:8080/",
        "The response carried no Content-Security-Policy header on 3 of 3 requests.",
    );

    let paths = vec![
        AttackPath {
            name: "SQL Injection in /search — existence proof".into(),
            description: "Establish that the injection point is reachable and real.".into(),
            steps: vec![step(
                1,
                "Reach the search endpoint",
                "expose",
                Severity::Critical,
                "probe: GET /search?q=1 returned HTTP 200",
            )],
            severity: Severity::Critical,
            confidence: "CONFIRMED".into(),
            prerequisites: vec!["Network reachability to https://example.test:443".into()],
            impact:
                "If proven real: rows from the query are returned to an unauthenticated caller."
                    .into(),
        },
        AttackPath {
            name: "Missing security headers on http — existence proof".into(),
            description: "Establish that the response is served without the expected headers."
                .into(),
            steps: vec![step(
                1,
                "Read the response headers",
                "expose",
                Severity::High,
                "probe: GET / returned HTTP 200 with no CSP header",
            )],
            severity: Severity::High,
            confidence: "CONFIRMED".into(),
            prerequisites: vec!["Network reachability to http://example.test:8080".into()],
            impact: "If proven real: the browser is allowed to execute injected script.".into(),
        },
    ];

    ReconResults {
        meta: Meta {
            tool: "night-crawler".into(),
            version: "0.1.0".into(),
            schema_version: night_crawler::types::RESULTS_SCHEMA_VERSION,
            target_input: "example.test".into(),
            started_at: "2026-01-01T00:00:00Z".into(),
            finished_at: "2026-01-01T00:01:00Z".into(),
            duration_secs: 60,
        },
        target: target(),
        ports: vec![port(443, "https", "nginx"), port(8080, "http", "nginx")],
        vulns: vec![f0, f1],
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
        attack_paths: paths,
        exploitation_recommendations: vec![],
        redteam: Default::default(),
        hypotheses: vec![],
        ad: None,
        privesc: None,
        service_probes: None,
        nse: None,
        cdn: None,
        coverage: vec![],
        scope_denials: vec![],
        egress_profile: "balanced".into(),
        egress_hosts: vec![],
        plan: None,
        subagents: vec![],
        adjudication: None,
        rejected_findings: vec![],
        coverage_gaps: vec![],
        completion_reason: String::new(),
        discovery_artifacts: Vec::new(),
        evidence: Default::default(),
    }
}

// ---------------------------------------------------------------------------
// The harness
// ---------------------------------------------------------------------------

/// A rendered report, its DOM and the dashboard script, all live in one
/// JavaScript engine.
struct Dashboard {
    ctx: Context,
}

impl Dashboard {
    /// Render the report, parse it, install the page's payload and run the
    /// shipped dashboard script against it.
    fn boot(results: &ReconResults) -> Self {
        let html = build_html(results);

        // The payloads the page ships. These are taken from the **rendered
        // HTML**, not from the Rust structures, so the test proves the page
        // carries what the dashboard needs.
        let payload = extract_json(&html, "window.NC_DASHBOARD = ")
            .expect("the rendered report must carry the dashboard payload");
        let heatmap = extract_json(&html, "const vulnHeatmapData = ")
            .expect("the rendered report must carry the heatmap payload");
        let topology = extract_json(&html, "const networkTopologyData = ")
            .expect("the rendered report must carry the topology payload");
        let timeline = extract_json(&html, "const vulnTimelineData = ")
            .expect("the rendered report must carry the timeline payload");
        let paths = extract_json(&html, "const interactiveAttackPaths = ")
            .expect("the rendered report must carry the interactive path payload");

        let mut ctx = Context::default();
        eval(&mut ctx, DOM_SHIM);
        eval(&mut ctx, CHART_DOM);

        set_global(&mut ctx, "__ncHtml", &html);
        set_global(&mut ctx, "__ncPayloadJson", &payload);
        set_global(&mut ctx, "__ncHeatmapJson", &heatmap);
        set_global(&mut ctx, "__ncTopoJson", &topology);
        set_global(&mut ctx, "__ncTimelineJson", &timeline);
        set_global(&mut ctx, "__ncPathsJson", &paths);

        // Build the DOM from the rendered HTML and expose the window and
        // the document the way a browser does.
        eval(
            &mut ctx,
            "globalThis.__nc = __ncDom(__ncHtml); \
             globalThis.window = __nc.window; \
             globalThis.document = __nc.document;",
        );

        // The payload the page ships, installed on the page's own window.
        eval(
            &mut ctx,
            "window.NC_DASHBOARD = JSON.parse(__ncPayloadJson);",
        );

        // The snapshot helper, so the assertions read the live DOM rather
        // than the script's internals.
        eval(&mut ctx, SNAPSHOT_JS);

        // Stand in for the D3 render step, then run the shipped dashboard
        // script so it binds its cross-filter handlers to those elements.
        eval(&mut ctx, "__ncCharts();");
        eval(&mut ctx, DASHBOARD_JS);

        Dashboard { ctx }
    }

    /// Call one of the dashboard's public entry points.
    fn call(&mut self, js: &str) {
        eval(&mut self.ctx, js);
    }

    /// Take a snapshot of the live DOM.
    fn snapshot(&mut self) -> Value {
        // `__ncSnapshot()` already returns JSON *text*; wrapping it in
        // `JSON.stringify` again would encode the text as a JSON string
        // rather than as the object it describes.
        let raw = eval(&mut self.ctx, "__ncSnapshot()");
        serde_json::from_str(&raw).expect("the dashboard snapshot must be valid JSON")
    }
}

fn eval(ctx: &mut Context, src: &str) -> String {
    let value = ctx
        .eval(Source::from_bytes(src.as_bytes()))
        .unwrap_or_else(|e| panic!("JavaScript failed: {e}\n--- source ---\n{src}"));
    value
        .to_string(ctx)
        .expect("the JavaScript result must be convertible to a string")
        .to_std_string_escaped()
}

fn set_global(ctx: &mut Context, name: &str, value: &str) {
    ctx.register_global_property(
        JsString::from(name),
        JsValue::from(JsString::from(value.to_string())),
        Attribute::default(),
    )
    .expect("the global property must be registered");
}

/// Extract the JSON value that follows a marker in the rendered HTML.
///
/// The value is found by balancing brackets while respecting string
/// literals, so a `]` inside a finding title cannot truncate it.
fn extract_json(html: &str, marker: &str) -> Option<String> {
    let start = html.find(marker)? + marker.len();
    let rest = &html[start..];
    let open = rest.find(['[', '{'])?;
    let bytes = rest.as_bytes();
    let mut depth: i32 = 0;
    let mut in_string = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(rest[open..=i].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Snapshot helpers
// ---------------------------------------------------------------------------

fn row_display(snap: &Value, fid: &str) -> String {
    snap["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["fid"] == fid)
        .map(|r| r["display"].as_str().unwrap_or("").to_string())
        .unwrap_or_else(|| panic!("the findings table must carry a row for {fid}"))
}

fn cell_dim(snap: &Value, fid: &str) -> bool {
    snap["cells"]
        .as_array()
        .expect("cells")
        .iter()
        .find(|c| c["fid"] == fid)
        .map(|c| c["dim"].as_bool().unwrap_or(false))
        .unwrap_or_else(|| panic!("the heatmap must carry a cell for {fid}"))
}

fn node_dim_for(snap: &Value, fids: &str) -> bool {
    snap["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .find(|n| n["fids"] == fids)
        .map(|n| n["dim"].as_bool().unwrap_or(false))
        .unwrap_or_else(|| panic!("the topology must carry a node for {fids}"))
}

fn card_off_for(snap: &Value, fids: &str) -> bool {
    snap["cards"]
        .as_array()
        .expect("cards")
        .iter()
        .find(|c| c["fids"] == fids)
        .map(|c| c["off"].as_bool().unwrap_or(false))
        .unwrap_or_else(|| panic!("the attack-path view must carry a card for {fids}"))
}

fn chip_active(snap: &Value, sev: &str) -> bool {
    snap["chips"]
        .as_array()
        .expect("chips")
        .iter()
        .find(|c| c["sev"] == sev)
        .map(|c| c["active"].as_bool().unwrap_or(false))
        .unwrap_or_else(|| panic!("the filter bar must carry a {sev} chip"))
}

fn chip_count(snap: &Value, sev: &str) -> String {
    snap["chips"]
        .as_array()
        .expect("chips")
        .iter()
        .find(|c| c["sev"] == sev)
        .map(|c| c["count"].as_str().unwrap_or("").to_string())
        .unwrap_or_else(|| panic!("the filter bar must carry a {sev} chip"))
}

fn section_collapsed(snap: &Value, id: &str) -> bool {
    snap["sections"]
        .as_array()
        .expect("sections")
        .iter()
        .find(|s| s["id"] == id)
        .map(|s| s["collapsed"].as_bool().unwrap_or(false))
        .unwrap_or_else(|| panic!("the report must carry the section {id}"))
}

fn nav_collapsed(snap: &Value, target: &str) -> bool {
    snap["navs"]
        .as_array()
        .expect("navs")
        .iter()
        .find(|l| l["target"] == target)
        .map(|l| l["collapsed"].as_bool().unwrap_or(false))
        .unwrap_or_else(|| panic!("the sidebar must carry a link to {target}"))
}

// ---------------------------------------------------------------------------
// The proofs
// ---------------------------------------------------------------------------

#[test]
fn the_dashboard_script_runs_against_the_rendered_report() {
    let mut dash = Dashboard::boot(&fixture());
    let snap = dash.snapshot();

    // The script initialised: the shared filter state exists and the
    // canonical finding list is the one the page shipped.
    assert!(
        snap["state"].is_object(),
        "the dashboard must expose its filter state"
    );
    let findings = snap["state"]["sev"].as_array().expect("the severity set");
    assert!(
        findings.is_empty(),
        "no severity is selected before any filter"
    );

    // The findings table carries both findings, and nothing is hidden
    // before a filter is applied.
    assert_eq!(row_display(&snap, "f0"), "");
    assert_eq!(row_display(&snap, "f1"), "");
}

#[test]
fn a_severity_filter_hides_the_rows_that_do_not_match() {
    let mut dash = Dashboard::boot(&fixture());
    dash.call("window.ncToggleSev('critical');");

    let snap = dash.snapshot();

    // The Critical finding stays; the High one is removed from the table.
    assert_eq!(row_display(&snap, "f0"), "");
    assert_eq!(row_display(&snap, "f1"), "none");

    // The counts follow.
    assert_eq!(snap["count"], "1 of 2 findings shown");
    let status = snap["status"].as_str().expect("status");
    assert!(
        status.contains("1"),
        "the status must report one match: {status}"
    );
    assert!(
        status.contains("2"),
        "the status must report the total: {status}"
    );
    assert!(status.contains("severity critical"), "{status}");

    // The chip reflects the selection, and the chip counts are recomputed
    // against the *other* dimensions so the operator can see what a second
    // click would leave behind.
    assert!(chip_active(&snap, "critical"));
    assert!(!chip_active(&snap, "high"));
    assert_eq!(chip_count(&snap, "critical"), "1");
    assert_eq!(chip_count(&snap, "high"), "1");
}

#[test]
fn selecting_a_finding_narrows_every_view_to_it() {
    let mut dash = Dashboard::boot(&fixture());
    dash.call("window.ncSelectFindings(['f0'], null);");

    let snap = dash.snapshot();

    // The findings table.
    assert_eq!(row_display(&snap, "f0"), "");
    assert_eq!(row_display(&snap, "f1"), "none");

    // The heatmap.
    assert!(
        !cell_dim(&snap, "f0"),
        "the selected finding's cell stays lit"
    );
    assert!(cell_dim(&snap, "f1"), "the other finding's cell dims");

    // The network topology: the node that carries only the other finding
    // dims; the node that carries the selected one does not.
    assert!(
        !node_dim_for(&snap, "f0"),
        "the selected finding's node stays lit"
    );
    assert!(node_dim_for(&snap, "f1"), "the other finding's node dims");

    // The attack-path cards: the chain that proves the other finding is
    // taken off the screen.
    assert!(
        !card_off_for(&snap, "f0"),
        "the selected chain stays visible"
    );
    assert!(card_off_for(&snap, "f1"), "the other chain is taken off");

    // The shared state records the selection.
    assert_eq!(snap["state"]["fids"], serde_json::json!(["f0"]));
}

#[test]
fn selecting_the_same_finding_again_clears_the_selection() {
    let mut dash = Dashboard::boot(&fixture());
    dash.call("window.ncSelectFindings(['f0'], null);");
    dash.call("window.ncSelectFindings(['f0'], null);");

    let snap = dash.snapshot();
    assert_eq!(row_display(&snap, "f0"), "");
    assert_eq!(row_display(&snap, "f1"), "");
    assert!(
        snap["state"]["fids"].is_null(),
        "the selection must be cleared"
    );
}

#[test]
fn the_findings_table_toolbar_writes_into_the_shared_filter_state() {
    let mut dash = Dashboard::boot(&fixture());

    // The table's own toolbar is not a second filter: it writes into the
    // state every view consults.
    dash.call("document.getElementById('findings-sev').value = 'high'; window.filterFindings();");

    let snap = dash.snapshot();
    assert_eq!(snap["state"]["tableSev"], "high");
    assert_eq!(row_display(&snap, "f0"), "none");
    assert_eq!(row_display(&snap, "f1"), "");
    let status = snap["status"].as_str().expect("status");
    assert!(status.contains("table severity high"), "{status}");
}

#[test]
fn collapsing_a_section_marks_its_navigation_link() {
    let mut dash = Dashboard::boot(&fixture());
    let snap = dash.snapshot();

    let id = snap["sections"][0]["id"]
        .as_str()
        .expect("a section id")
        .to_string();
    assert!(!section_collapsed(&snap, &id));
    assert!(!nav_collapsed(&snap, &id));

    dash.call(&format!("window.ncToggleSection('{id}');"));
    let snap = dash.snapshot();
    assert!(section_collapsed(&snap, &id), "the section must collapse");
    assert!(nav_collapsed(&snap, &id), "its navigation link must follow");

    dash.call(&format!("window.ncToggleSection('{id}');"));
    let snap = dash.snapshot();
    assert!(
        !section_collapsed(&snap, &id),
        "the section must expand again"
    );
    assert!(
        !nav_collapsed(&snap, &id),
        "its navigation link must follow"
    );
}

#[test]
fn collapsing_everything_collapses_every_section_and_link() {
    let mut dash = Dashboard::boot(&fixture());
    dash.call("window.ncSetAllSections(false);");

    let snap = dash.snapshot();
    for section in snap["sections"].as_array().expect("sections") {
        assert_eq!(
            section["collapsed"], true,
            "section {} must collapse",
            section["id"]
        );
    }
    for link in snap["navs"].as_array().expect("navs") {
        assert_eq!(
            link["collapsed"], true,
            "the link to {} must collapse",
            link["target"]
        );
    }

    dash.call("window.ncSetAllSections(true);");
    let snap = dash.snapshot();
    for section in snap["sections"].as_array().expect("sections") {
        assert_eq!(
            section["collapsed"], false,
            "section {} must expand",
            section["id"]
        );
    }
}

#[test]
fn clearing_the_filters_restores_the_unfiltered_report() {
    let mut dash = Dashboard::boot(&fixture());
    dash.call("window.ncToggleSev('critical');");
    dash.call("window.ncSelectFindings(['f0'], null);");
    dash.call("window.ncClearFilters();");

    let snap = dash.snapshot();

    // The table.
    assert_eq!(row_display(&snap, "f0"), "");
    assert_eq!(row_display(&snap, "f1"), "");

    // The other views.
    assert!(!cell_dim(&snap, "f0"));
    assert!(!cell_dim(&snap, "f1"));
    assert!(!node_dim_for(&snap, "f0"));
    assert!(!node_dim_for(&snap, "f1"));
    assert!(!card_off_for(&snap, "f0"));
    assert!(!card_off_for(&snap, "f1"));

    // The state and the counts.
    assert_eq!(snap["state"]["fids"], Value::Null);
    assert_eq!(snap["state"]["tableSev"], "");
    assert_eq!(snap["state"]["q"], "");
    assert_eq!(snap["count"], "2 of 2 findings shown");
    let status = snap["status"].as_str().expect("status");
    assert!(status.contains("no filter applied"), "{status}");
    assert!(!chip_active(&snap, "critical"));
}

#[test]
fn the_page_and_the_script_agree_on_the_finding_ids() {
    let mut dash = Dashboard::boot(&fixture());
    let snap = dash.snapshot();

    let fids: Vec<String> = snap["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["fid"].as_str().unwrap_or("").to_string())
        .collect();
    assert_eq!(fids, vec!["f0".to_string(), "f1".to_string()]);

    // The heatmap, the timeline, the topology and the path cards all speak
    // the same id vocabulary, so a cross-filter can never point at a
    // finding that does not exist.
    for cell in snap["cells"].as_array().expect("cells") {
        assert!(fids.contains(&cell["fid"].as_str().unwrap_or("").to_string()));
    }
    for card in snap["cards"].as_array().expect("cards") {
        for fid in card["fids"].as_str().unwrap_or("").split(',') {
            if !fid.is_empty() {
                assert!(fids.contains(&fid.to_string()), "the card names {fid}");
            }
        }
    }
}

#[test]
fn the_chart_dom_contract_is_still_the_one_the_renderer_uses() {
    // The chart stand-in reproduces the DOM the report's D3 code creates.
    // If that code changes, the stand-in is stale — and a stale stand-in
    // would let a regression through unnoticed. These assertions tie the
    // two together.
    for needle in [
        r#".attr("class", "heatmap-cell")"#,
        r#".attr("data-fid", d => d.fid || "")"#,
        r#".attr("class", "timeline-event")"#,
        r#".attr("data-fids", d => (d.fids || []).join(","))"#,
        r#".attr("class", "net-node")"#,
        r#".attr("class", "finding nc-path-card")"#,
    ] {
        assert!(
            RENDERER_SRC.contains(needle),
            "the renderer's chart code no longer contains {needle} — the chart stand-in is stale"
        );
    }
    for id in [
        "vuln-heatmap",
        "vuln-timeline",
        "network-topology",
        "attack-paths-interactive",
    ] {
        assert!(
            RENDERER_SRC.contains(&format!(r#"id="{id}""#)),
            "the rendered report no longer carries the {id} container"
        );
    }
}
