use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Critical => "CRIT",
            Severity::High => "HIGH",
            Severity::Medium => "MED ",
            Severity::Low => "LOW ",
            Severity::Info => "INFO",
        }
    }
    pub fn rank(&self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Info => 4,
        }
    }
}

/// One ZAP-style web alert.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAlert {
    pub plugin: String,
    pub risk: String, // High | Medium | Low | Informational
    pub confidence: String,
    pub url: String,
    pub detail: String,
    pub solution: String,
    pub reference: Option<String>,
}

/// Full ZAP-style web scan of one endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebScanResult {
    pub url: String,
    pub alerts: Vec<WebAlert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceHop {
    pub ttl: u8,
    pub ip: String,
    pub host: String,
    pub rtt_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoInfo {
    pub query: String,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub asn: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub timezone: Option<String>,
    pub zip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub tool: String,
    pub version: String,
    pub target_input: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetInfo {
    pub input_kind: String, // "ip" | "domain"
    pub input: String,
    pub ip: Option<IpAddr>,
    pub hostname: Option<String>,
    pub reverse_dns: Option<String>,
    pub inferred_domain: Option<String>,
    pub alive: bool,
    pub liveness_method: String,
    pub rtt_ms: Option<f64>,
    pub ptr_domains: Vec<String>,
    pub cert_domains: Vec<String>,
    // enriched host identification
    pub ttl_guess_os: Option<String>,
    pub ttl_value: Option<u32>,
    pub traceroute: Vec<TraceHop>,
    pub geo: Option<GeoInfo>,
    pub open_ports: Vec<u16>,
    pub mac_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpInfo {
    pub url: String,
    pub status: u16,
    pub title: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<String>,
    pub robots_disallow: Vec<String>,
    pub security_headers: Vec<(String, bool)>,
    pub tls_issuer: Option<String>,
    pub tls_subject: Option<String>,
    pub tls_valid_until: Option<String>,
    pub tls_san: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    pub port: u16,
    pub proto: String,
    pub open: bool,
    pub service: String,
    pub banner: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub http: Option<HttpInfo>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnFinding {
    pub title: String,
    pub severity: Severity,
    /// CONFIRMED | LIKELY | POSSIBLE | UNCONFIRMED (doctrine §5)
    pub confidence: String,
    pub cve: Option<String>,
    pub affected: String,
    pub evidence: String,
    pub description: String,
    pub reference: Option<String>,
    pub exploit_available: Option<bool>,
    pub exploit_sources: Vec<String>,
    pub remediation_priority: Option<u8>, // 1-10
    pub next_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub rtype: String,
    pub name: String,
    pub value: String,
    pub ttl: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsResults {
    pub records: Vec<DnsRecord>,
    pub axfr_servers: Vec<String>,
    pub axfr_records: Vec<DnsRecord>,
    pub axfr_success: bool,
    pub axfr_note: String,
    pub wildcard: Option<String>,
    pub resolver_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubdomainResult {
    pub name: String,
    pub ips: Vec<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirResult {
    pub url: String,
    pub status: u16,
    pub length: u64,
    pub title: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnmpResults {
    pub community: String,
    pub version: String,
    pub sysdescr: Option<String>,
    pub sysname: Option<String>,
    pub syslocation: Option<String>,
    pub syscontact: Option<String>,
    pub sysobjectid: Option<String>,
    pub uptime: Option<String>,
    pub vendor_guess: Option<String>,
    pub objects: Vec<(String, String)>,
    pub varbind_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapResults {
    pub server: String,
    pub anonymous_bind: bool,
    pub root_dse: Vec<(String, String)>,
    pub naming_context: Option<String>,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub computers: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NbnsResults {
    pub names: Vec<(String, String)>,
    pub mac_address: String,
    pub group: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmbResults {
    pub tools_available: Vec<String>,
    pub shares: Vec<String>,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoisResults {
    pub server: String,
    pub registrar: Option<String>,
    pub created: Option<String>,
    pub expires: Option<String>,
    pub org: Option<String>,
    pub abuse_email: Option<String>,
    pub raw: String,
    pub registrant_name: Option<String>,
    pub registrant_email: Option<String>,
    pub name_servers: Vec<String>,
    pub dnssec: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DorkResult {
    pub query: String,
    pub engine: String,
    pub results: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GNode {
    pub id: usize,
    pub kind: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GEdge {
    pub from: usize,
    pub to: usize,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GraphData {
    pub nodes: Vec<GNode>,
    pub edges: Vec<GEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiPlan {
    pub modules: Vec<String>,
    pub rationale: String,
    pub priorities: Vec<String>,
    pub model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveEntry {
    pub id: String,
    pub product: String,
    pub description: String,
    pub severity: String,
    pub score: f64,
    pub url: String,
    pub cvss_vector: Option<String>,
    pub exploit_available: bool,
    pub exploit_sources: Vec<String>,
    pub published_date: Option<String>,
    pub modified_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiDecision {
    pub stage: String,
    pub decision: String,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PivotData {
    pub domain: String,
    pub dns: Option<DnsResults>,
    pub dorks: Vec<DorkResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconResults {
    pub meta: Meta,
    pub target: TargetInfo,
    pub ports: Vec<PortResult>,
    pub vulns: Vec<VulnFinding>,
    pub dns: Option<DnsResults>,
    pub subdomains: Vec<SubdomainResult>,
    pub subdirs: Vec<DirResult>,
    pub http: Vec<HttpInfo>,
    pub webscan: Vec<WebScanResult>,
    pub snmp: Option<SnmpResults>,
    pub ldap: Option<LdapResults>,
    pub netbios: Option<NbnsResults>,
    pub smb: Option<SmbResults>,
    pub whois: Option<WhoisResults>,
    pub dorks: Vec<DorkResult>,
    pub graph: GraphData,
    pub ai_plan: Option<AiPlan>,
    pub ai_report: Option<String>,
    pub ai_model: Option<String>,
    pub ai_decisions: Vec<AiDecision>,
    pub pivots: Vec<PivotData>,
    pub cve_refs: Vec<DorkResult>,
    pub cves: Vec<CveEntry>,
    pub module_log: Vec<String>,
    pub phases: Vec<(String, String)>,
    pub api_endpoints: Vec<crate::modules::api_discovery::ApiEndpoint>,
    pub attack_paths: Vec<AttackPath>,
    pub exploitation_recommendations: Vec<ExploitationRecommendation>,
    /// Red-team operation results (SQLi, XSS, broken access control, enumeration).
    pub redteam: RedTeamResults,
    /// Attack hypotheses derived from the observed evidence and closed out
    /// against the red-team operation results (doctrine §27.3 / §27.4).
    pub hypotheses: Vec<AttackHypothesis>,
    /// Coverage ledger — what was actually examined, per surface and risk
    /// class (ARTEX `coverage_ledger.go`). An *absent* finding must never
    /// be read as a clean target: this records which surfaces were actually
    /// probed against which risk classes, and which gaps remain.
    pub coverage: Vec<crate::coverage::CoverageEntry>,
    /// Scope-enforcement evidence: requests refused because their
    /// destination (or a redirect target) fell outside the authorised
    /// perimeter.
    pub scope_denials: Vec<String>,
    /// The egress noise profile in force for this engagement.
    pub egress_profile: String,
    /// Per-host request counters from the egress governor.
    pub egress_hosts: Vec<(String, u64)>,
    /// The persistent plan the planner wrote — ARTEX's `TodoStore`.
    ///
    /// It is the engagement's own record of *what it intended to do and
    /// why*, as opposed to the list of modules that ran. The operator reads
    /// it in the report and in the persisted state: an engagement that
    /// leaves a plan behind is visibly an agent, not a script.
    #[serde(default)]
    pub plan: Option<crate::planner::PlanStore>,
    /// The specialist sub-agents the planner created and the engine ran.
    ///
    /// Each entry records what the specialist was asked, what it was
    /// allowed to do, what it actually did, and which findings it
    /// established. The attack paths and the findings table draw their
    /// attribution from here.
    #[serde(default)]
    pub subagents: Vec<crate::subagent::SubAgentRun>,
    /// The finding adjudication — the prosecutor/defender/judge exchange
    /// that decides which findings the report is allowed to call
    /// vulnerabilities.
    ///
    /// `None` when the engagement did not run the adjudication (a
    /// fixed-phase run without a model, or an engagement with no
    /// candidate findings).
    #[serde(default)]
    pub adjudication: Option<crate::adjudication::Adjudication>,
    /// The findings the judge rejected.
    ///
    /// These are kept, not deleted: a finding the judge threw out is part
    /// of the engagement's record, and the operator is entitled to see
    /// what was claimed, what was argued against it, and why it did not
    /// survive.
    #[serde(default)]
    pub rejected_findings: Vec<crate::adjudication::RejectedFinding>,
}

/// How the engagement's action sequence was actually driven.
///
/// The doctrine requires an evidence-driven agent that chooses the next
/// move. This type makes the difference between "the model drove this" and
/// "a hard-coded planner drove this" *checkable*, rather than a matter of
/// what the operator believes happened. An unauthorized NVIDIA endpoint
/// (HTTP 403) silently demotes the engagement to the deterministic planner;
/// without this, the run looks identical to a model-driven one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentProvenance {
    /// Action-selection decisions produced by the model.
    pub ai_decisions: usize,
    /// Action-selection decisions produced by the deterministic planner.
    pub planner_decisions: usize,
}

impl AgentProvenance {
    /// The model chose every action.
    pub fn is_ai_driven(&self) -> bool {
        self.ai_decisions > 0 && self.planner_decisions == 0
    }

    /// The model never produced a usable decision — the deterministic
    /// evidence-driven planner drove the entire engagement.
    pub fn is_planner_only(&self) -> bool {
        self.ai_decisions == 0 && self.planner_decisions > 0
    }

    /// Both drove parts of the engagement.
    pub fn is_mixed(&self) -> bool {
        self.ai_decisions > 0 && self.planner_decisions > 0
    }

    /// No OODA action selection happened at all (fixed-phase pipeline).
    pub fn is_fixed_phases(&self) -> bool {
        self.ai_decisions == 0 && self.planner_decisions == 0
    }

    /// A one-line, operator-facing statement of who was driving.
    pub fn summary(&self) -> String {
        match (self.ai_decisions, self.planner_decisions) {
            (0, 0) => "fixed-phase pipeline (no OODA action selection)".to_string(),
            (0, p) => format!(
                "deterministic planner only ({p} decision(s)) — the model did NOT drive this engagement"
            ),
            (a, 0) => format!("AI-driven ({a} decision(s))"),
            (a, p) => format!(
                "AI-driven ({a} decision(s)) with deterministic fallback for {p} decision(s)"
            ),
        }
    }
}

impl ReconResults {
    /// Determine how the engagement's actions were actually selected.
    ///
    /// The OODA agent records the model-sourced decisions with a
    /// `recursive-*` stage and the deterministic planner's decisions with
    /// a `deterministic-*` stage, so the provenance is recoverable from
    /// the persisted results alone — no extra state to keep in sync.
    pub fn agent_provenance(&self) -> AgentProvenance {
        provenance_from_decisions(&self.ai_decisions)
    }
}

/// Derive the engagement's action-selection provenance from its decision
/// log.
///
/// The OODA agent records the model-sourced decisions with a
/// `recursive-*` stage and the deterministic planner's decisions with a
/// `deterministic-*` stage, so the provenance is recoverable from the
/// persisted results alone — no extra state to keep in sync.
pub fn provenance_from_decisions(decisions: &[AiDecision]) -> AgentProvenance {
    let mut ai = 0usize;
    let mut planner = 0usize;
    for d in decisions {
        if d.stage.starts_with("recursive-") {
            ai += 1;
        } else if d.stage.starts_with("deterministic-") {
            planner += 1;
        }
    }
    AgentProvenance {
        ai_decisions: ai,
        planner_decisions: planner,
    }
}

#[cfg(test)]
mod agent_provenance_tests {
    use super::*;

    fn decision(stage: &str) -> AiDecision {
        AiDecision {
            stage: stage.into(),
            decision: "web_dir_enum".into(),
            rationale: "because".into(),
        }
    }
    /// Build the provenance for a decision log with the given stages.
    fn with_decisions(stages: &[&str]) -> AgentProvenance {
        let decisions: Vec<AiDecision> = stages.iter().map(|s| decision(s)).collect();
        provenance_from_decisions(&decisions)
    }

    #[test]
    fn all_model_decisions_is_ai_driven() {
        let p = with_decisions(&["recursive-0", "recursive-1", "recursive-2"]);
        assert!(p.is_ai_driven(), "expected AI-driven, got {p:?}");
        assert!(!p.is_planner_only());
        assert!(!p.is_mixed());
        assert_eq!(p.ai_decisions, 3);
        assert_eq!(p.planner_decisions, 0);
    }

    #[test]
    fn all_planner_decisions_is_planner_only() {
        // This is the shape an engagement takes when the NVIDIA endpoint
        // answers HTTP 403: every decision falls back to the planner.
        let p = with_decisions(&["deterministic-1", "deterministic-2"]);
        assert!(p.is_planner_only(), "expected planner-only, got {p:?}");
        assert!(!p.is_ai_driven());
        assert!(p.summary().contains("did NOT drive"));
    }

    #[test]
    fn mixed_run_is_reported_as_mixed() {
        let p = with_decisions(&["recursive-0", "deterministic-2", "recursive-3"]);
        assert!(p.is_mixed(), "expected mixed, got {p:?}");
        assert_eq!(p.ai_decisions, 2);
        assert_eq!(p.planner_decisions, 1);
    }

    #[test]
    fn fixed_phase_stages_are_not_counted_as_action_selection() {
        // The fixed-phase pipeline records its own stages ("port-strategy",
        // "module-plan", "follow-up-N"). Those are not OODA action
        // selections and must not be counted as the model driving.
        let p = with_decisions(&["port-strategy", "module-plan", "follow-up-1"]);
        assert!(p.is_fixed_phases(), "expected fixed phases, got {p:?}");
        assert_eq!(p.ai_decisions, 0);
        assert_eq!(p.planner_decisions, 0);
    }

    #[test]
    fn no_decisions_is_fixed_phases() {
        assert!(with_decisions(&[]).is_fixed_phases());
    }
}

/// An evidence-backed attack hypothesis (doctrine §27.3).
///
/// A hypothesis is *not* a finding. It records what was observed, what
/// weakness that observation might indicate, what must be true for the
/// weakness to be exploitable, how it could be validated and what evidence
/// the validation would produce. Its `status` records whether the engine
/// actually performed that validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackHypothesis {
    /// Stable identifier assigned by the hypothesis engine (`H-001` …).
    pub id: String,
    /// The asset the hypothesis applies to.
    pub target: String,
    /// The concrete observation that produced the hypothesis.
    pub observation: String,
    /// The weakness the observation might indicate.
    pub potential_weakness: String,
    /// Preconditions that must hold for the weakness to be exploitable.
    pub preconditions: Vec<String>,
    /// The relevant technique (with MITRE ATT&CK identifier where known).
    pub technique: String,
    /// How the hypothesis should be validated.
    pub validation_method: String,
    /// The evidence that validation would produce.
    pub expected_evidence: String,
    /// The impact if the hypothesis holds.
    pub potential_impact: String,
    /// CONFIRMED / LIKELY / POSSIBLE / UNCONFIRMED (doctrine §5).
    pub confidence: String,
    /// What authorization the validation would require.
    pub authorization_required: String,
    /// CONFIRMED / REJECTED / OPEN / UNVERIFIED.
    pub status: String,
    /// The evidence collected against this hypothesis.
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPath {
    pub name: String,
    pub description: String,
    pub steps: Vec<AttackStep>,
    pub severity: Severity,
    pub confidence: String,
    pub prerequisites: Vec<String>,
    pub impact: String,
}

impl AttackPath {
    /// The worst severity across the path's steps.
    ///
    /// The path's own severity is the *condition* the chain establishes.
    /// Keeping the two in step means the path header and its steps cannot
    /// contradict each other in the report.
    pub fn worst_step_severity(&self) -> Severity {
        self.steps
            .iter()
            .map(|s| s.severity.clone())
            .min_by_key(|s| s.rank())
            .unwrap_or(Severity::Medium)
    }

    /// Whether the path is an existence proof rather than an exploitation
    /// recipe.
    ///
    /// A path that contains an `exploit` step is *not* an existence proof:
    /// it has skipped past "does the vulnerability exist?" and started
    /// delivering the payload. The doctrine requires the two to be
    /// separate, so the report labels such a path accordingly.
    pub fn is_existence_proof(&self) -> bool {
        !self.steps.iter().any(|s| s.kind == "exploit")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackStep {
    pub order: usize,
    pub title: String,
    pub description: String,
    pub tool: Option<String>,
    pub command: Option<String>,
    pub expected_result: String,
    pub evidence: Vec<String>,
    /// What kind of step this is.
    ///
    /// The doctrine's attack path is an **existence proof**, not an
    /// exploitation recipe: every step establishes *whether a
    /// vulnerability is really there*. The kinds are:
    ///
    /// - `"expose"` — establish reachability (the surface, the service,
    ///   the endpoint, the parameter);
    /// - `"validate"` — establish the vulnerable behaviour by differential
    ///   comparison against a baseline;
    /// - `"corroborate"` — confirm the same conclusion through an
    ///   independent mechanism (doctrine §4's self-check);
    /// - `"exploit"` — deliver the payload. **Never used inside an attack
    ///   path**; payload delivery belongs to the separate *Exploitation
    ///   Recommendations* section, which is advice, not proof.
    ///
    /// `#[serde(default = "default_step_kind")]` keeps older result
    /// files readable, and the default is `"validate"` — an old path is
    /// read as an existence proof, which is the safe direction.
    #[serde(default = "default_step_kind")]
    pub kind: String,
    /// The severity of the condition this step establishes. A path's
    /// severity is the *worst* step severity, not a separate judgement.
    #[serde(default = "default_step_severity")]
    pub severity: Severity,
}

/// The default step kind for an attack-path step: an existence proof.
pub fn default_step_kind() -> String {
    "validate".to_string()
}

/// The default step severity for an attack-path step.
pub fn default_step_severity() -> Severity {
    Severity::Medium
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExploitationRecommendation {
    pub priority: u8,
    pub title: String,
    pub description: String,
    pub tool: String,
    pub command: String,
    pub validates: String,
    pub evidence: Vec<String>,
    pub risk: String,
}

/// Category identifiers used by the red-team operation modules.
pub mod redteam_cat {
    pub const SQLI: &str = "SQL Injection";
    pub const XSS: &str = "Cross-Site Scripting";
    pub const ACCESS_CONTROL: &str = "Broken Access Control";
    pub const ENUMERATION: &str = "Enumeration";
    pub const INJECTION: &str = "Server-Side Injection";
}

/// One validated red-team operation test.
///
/// `confidence` follows the doctrine §5 scale:
/// CONFIRMED / LIKELY / POSSIBLE / UNCONFIRMED.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedTeamTest {
    /// Category label (`SQL Injection`, `Cross-Site Scripting`, …).
    pub category: String,
    /// Specific technique exercised (e.g. `boolean-based differential`).
    pub technique: String,
    /// The exact URL that was probed.
    pub target_url: String,
    /// The parameter under test, when the test targeted one.
    pub parameter: Option<String>,
    /// The payload that was sent.
    pub payload: String,
    pub severity: Severity,
    pub confidence: String,
    /// Raw evidence backing the finding (status codes, body deltas, markers).
    pub evidence: String,
    pub description: String,
    pub remediation: String,
    /// MITRE ATT&CK technique identifier where one applies.
    pub mitre: Option<String>,
    /// CWE identifier where one applies.
    pub cwe: Option<String>,
    /// Rough CVSS-style score used for heatmap weighting.
    pub cvss: Option<f64>,
}

impl RedTeamTest {
    /// Convert a red-team test into the report's primary findings type so it
    /// shows up in the findings table, severity counts, risk score and heatmaps.
    pub fn to_vuln(&self) -> VulnFinding {
        let cve = None;
        VulnFinding {
            title: format!("{} — {}", self.category, self.technique),
            severity: self.severity,
            confidence: self.confidence.clone(),
            cve,
            affected: match &self.parameter {
                Some(p) => format!("{} [{}]", self.target_url, p),
                None => self.target_url.clone(),
            },
            evidence: self.evidence.clone(),
            description: self.description.clone(),
            reference: self.cwe.as_ref().map(|c| format!("https://cwe.mitre.org/data/definitions/{}.html", c.trim_start_matches("CWE-"))),
            exploit_available: None,
            exploit_sources: Vec::new(),
            remediation_priority: Some(match self.severity {
                Severity::Critical => 1,
                Severity::High => 2,
                Severity::Medium => 4,
                Severity::Low => 6,
                Severity::Info => 8,
            }),
            next_steps: vec![self.remediation.clone()],
        }
    }
}

/// Aggregated results of every red-team operation module.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RedTeamResults {
    pub sqli: Vec<RedTeamTest>,
    pub xss: Vec<RedTeamTest>,
    pub access_control: Vec<RedTeamTest>,
    pub enumeration: Vec<RedTeamTest>,
    pub injection: Vec<RedTeamTest>,
    /// Number of distinct endpoints that were probed.
    pub endpoints_tested: usize,
    /// Number of distinct parameters that were probed.
    pub parameters_tested: usize,
    /// Number of HTTP requests issued by the suite.
    pub requests_issued: usize,
    pub duration_secs: u64,
    /// Coverage ledger entries produced by the suites: which surface was
    /// examined against which risk class, and the outcome.
    pub coverage: Vec<crate::coverage::CoverageEntry>,
    /// Requests refused by the scope gate during this run.
    pub scope_denials: Vec<String>,
    /// The egress noise profile in force.
    pub egress_profile: String,
    /// Per-host request counters (`scheme://host:port` -> requests sent).
    pub egress_hosts: Vec<(String, u64)>,
}

impl RedTeamResults {
    /// Every test across every category.
    pub fn all(&self) -> Vec<&RedTeamTest> {
        self.sqli
            .iter()
            .chain(self.xss.iter())
            .chain(self.access_control.iter())
            .chain(self.enumeration.iter())
            .chain(self.injection.iter())
            .collect()
    }

    /// Total number of recorded tests.
    pub fn count(&self) -> usize {
        self.sqli.len()
            + self.xss.len()
            + self.access_control.len()
            + self.enumeration.len()
            + self.injection.len()
    }

    /// True when at least one category produced a finding.
    pub fn has_findings(&self) -> bool {
        self.count() > 0
    }
}
