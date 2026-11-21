//! Recursive Adaptive AI Agent for Night Crawler
//!
//! This agent replaces the fixed-phase pipeline with a dynamic, recursive
//! decision-making loop. It continuously analyzes findings, identifies gaps,
//! and chooses the next best action based on the current evidence.
//!
//! The agent operates on the principle: OBSERVE -> ORIENT -> DECIDE -> ACT (OODA loop)

use crate::ai::{BudgetLedger, NvClient};
use crate::config::Config;
use crate::modules::api_discovery::ApiDiscoveryResult;
use crate::orchestrator::Opts;
use crate::state::SharedState;
use crate::types::*;
use crate::util::strip_domain;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Candidate domains the AI may pivot to: cert SANs + wildcard-level siblings of the working domain, restricted to the same registrable domain.
fn pivot_candidates(results: &crate::types::ReconResults, working_domain: &Option<String>) -> Vec<String> {
    let mut cands: Vec<String> = Vec::new();
    let main = match working_domain { Some(d) => registrable(d), None => return cands };
    for san in &results.target.cert_domains {
        let d = san.trim_start_matches("*.").to_ascii_lowercase();
        if d.ends_with(&main) && d != main { cands.push(d); }
    }
    if let Some(dns) = &results.dns {
        for r in &dns.records {
            if r.rtype == "CNAME" || r.rtype == "MX" {
                let target = r.value.split(' ').last().unwrap_or(&r.value);
                let t = strip_domain(target).trim_end_matches('.').to_ascii_lowercase();
                if t.ends_with(&main) && t != main { cands.push(t); }
            }
        }
    }
    cands.sort(); cands.dedup(); cands.truncate(10); cands
}

/// Best-effort "registrable domain": delegates to the shared utility so the
/// pivot rules and the scope gate can never disagree about which hosts
/// belong to the target.
fn registrable(domain: &str) -> String {
    crate::util::registrable_domain(domain)
}

/// Maximum recursion depth to prevent infinite loops
const MAX_RECURSION_DEPTH: usize = 10;

/// Maximum time for the entire scan
const MAX_SCAN_DURATION: Duration = Duration::from_secs(3600);

/// Minimum time between AI decisions to avoid rate limiting
const MIN_DECISION_INTERVAL: Duration = Duration::from_secs(5);

/// Consecutive AI decision failures tolerated before the agent permanently
/// degrades to its deterministic evidence-driven planner. Prevents a dead or
/// unauthorized NVIDIA endpoint from aborting the whole engagement.
const MAX_AI_FAILURES: usize = 2;

/// How many times the model is re-prompted after proposing an action that
/// doctrine §7 forbids (a completed action).
///
/// The re-prompt carries the rejection reason, so the model can choose a
/// different route itself. Handing the next move to the deterministic
/// planner at the first misstep would make an AI-driven engagement behave
/// like a command chain — the model has to be given the chance to recover.
const MAX_REPROMPTS: usize = 2;

/// How many AI turns must remain before the agent stops opening new routes
/// and starts consolidating (ARTEX's "wrap-up takes top priority" rule
/// expressed as a budget check).
const WRAP_UP_MARGIN_TURNS: usize = 3;

/// The recursive agent's state
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentState {
    pub depth: usize,
    pub action_history: Vec<AgentAction>,
    pub evidence: Value,
    pub coverage_gaps: Vec<CoverageGap>,
    pub is_complete: bool,
    pub completion_reason: String,
    /// Start time as unix timestamp for serialization
    pub started_at_ts: i64,
    /// Last decision time as unix timestamp for serialization  
    pub last_decision_at_ts: i64,
    /// The red-team operation suites that were actually executed.
    ///
    /// Tracked separately from the finding counts: a suite that ran and
    /// correctly found nothing has still *covered* its area, and must not
    /// keep its coverage gap open.
    pub redteam_suites_run: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentAction {
    pub step: usize,
    pub action_type: String,
    pub rationale: String,
    pub parameters: Value,
    pub result: Option<Value>,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageGap {
    pub area: String,
    pub severity: String,
    pub description: String,
    pub suggested_actions: Vec<String>,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentDecision {
    pub action_type: String,
    pub rationale: String,
    pub parameters: Value,
}

/// Advanced finding types for enhanced recon
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HiddenContentFinding {
    pub url: String,
    pub content_type: String, // "directory", "file", "image", "config", "database_config", "secret"
    pub severity: Severity,
    pub confidence: String,
    pub evidence: String,
    pub source: String, // "dir_enum", "js_analysis", "config_discovery", "image_discovery"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfigFinding {
    pub url: String,
    pub db_type: String, // "mysql", "postgresql", "mongodb", "redis", "sqlite", "mssql"
    pub connection_string: String,
    pub source_file: String,
    pub severity: Severity,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HiddenImageFinding {
    pub url: String,
    pub image_type: String, // "hidden", "uploaded", "backup", "thumbnail"
    pub dimensions: Option<(u32, u32)>,
    pub severity: Severity,
    pub confidence: String,
    pub metadata: Option<Value>, // EXIF, etc.
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealIPFinding {
    pub domain: String,
    pub real_ip: String,
    pub cdn_detected: String, // "cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "sucuri"
    pub detection_method: String, // "ssl_cert", "dns_history", "subdomain_leak", "mail_header", "http_header", "error_page"
    pub confidence: String,
    pub evidence: String,
}

/// Expand the operator's red-team module selection into concrete suites.
///
/// `Opts::modules` carries both the CLI `--module` flag and the TUI's
/// red-team module picker. The umbrella `full` selector is expanded into
/// its five concrete suites so the agent can reason about coverage one
/// operation class at a time. An empty or unrecognised selection means
/// "run every suite".
fn normalize_redteam_suites(modules: &[String]) -> Vec<crate::modules::redteam::Suite> {
    use crate::modules::redteam::Suite;
    let mut out: Vec<Suite> = Vec::new();
    for m in modules {
        match Suite::parse(m) {
            Some(Suite::Full) => {
                for s in Suite::all() {
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
            Some(s) => {
                if !out.contains(&s) {
                    out.push(s);
                }
            }
            None => {}
        }
    }
    if out.is_empty() {
        out = Suite::all();
    }
    out
}

/// The main recursive agent
pub struct RecursiveAgent {
    client: Arc<NvClient>,
    shared: Arc<SharedState>,
    opts: Opts,
    cfg: Config,
    state: AgentState,
    target: TargetInfo,
    open_ports: Vec<u16>,
    port_results: Vec<PortResult>,
    http_infos: Vec<HttpInfo>,
    web_bases: Vec<String>,
    dns_results: Option<DnsResults>,
    subdomains: Vec<SubdomainResult>,
    subdirs: Vec<DirResult>,
    snmp_res: Option<SnmpResults>,
    ldap_res: Option<LdapResults>,
    netbios_res: Option<NbnsResults>,
    smb_res: Option<SmbResults>,
    whois_res: Option<WhoisResults>,
    dorks: Vec<DorkResult>,
    api_results: Option<ApiDiscoveryResult>,
    vulns: Vec<VulnFinding>,
    cves: Vec<CveEntry>,
    cve_refs: Vec<DorkResult>,
    graph: GraphData,
    ai_decisions: Vec<AiDecision>,
    pivots: Vec<PivotData>,
    /// Consecutive AI decision failures. Once this exceeds
    /// `MAX_AI_FAILURES` the agent permanently degrades to its deterministic
    /// evidence-driven planner instead of burning the scan budget retrying a
    /// dead endpoint.
    ai_failures: usize,
    /// True once the AI has been declared unusable for this run.
    ai_degraded: bool,
    /// Attack paths generated for the intelligence report.
    attack_paths: Vec<AttackPath>,
    /// Exploitation recommendations generated for the intelligence report.
    exploitation_recs: Vec<ExploitationRecommendation>,
    /// Red-team operation results (SQLi, XSS, broken access control,
    /// enumeration, server-side injection).
    redteam: RedTeamResults,
    /// The concrete red-team suites the operator selected (CLI `--module`
    /// or the TUI's red-team module picker). An empty selection is
    /// normalised to "all suites" at construction time, so this list is
    /// never empty.
    redteam_suites: Vec<crate::modules::redteam::Suite>,
    /// The AI budget ledger (ARTEX `agent/budget.go`).
    ///
    /// The ledger is consulted before every AI turn. When it approaches its
    /// ceiling the agent stops opening new routes and consolidates what it
    /// already has, so an engagement is never cut off mid-investigation
    /// with nothing written down.
    budget: BudgetLedger,
}

impl RecursiveAgent {
    pub fn new(
        client: Arc<NvClient>,
        shared: Arc<SharedState>,
        opts: Opts,
        cfg: Config,
        target: TargetInfo,
    ) -> Self {
        // Resolve the operator's module selection before `opts` is moved
        // into the struct.
        let redteam_suites = normalize_redteam_suites(&opts.modules);
        // The AI budget. The caps are deliberately conservative: a
        // free-tier NVIDIA endpoint must not be exhausted by a long
        // engagement before any conclusion is written down.
        let budget = BudgetLedger::default();
        Self {
            client,
            shared,
            opts,
            cfg,
            state: AgentState {
                depth: 0,
                action_history: Vec::new(),
                evidence: json!({}),
                coverage_gaps: Vec::new(),
                is_complete: false,
                completion_reason: String::new(),
                started_at_ts: chrono::Local::now().timestamp(),
                last_decision_at_ts: chrono::Local::now().timestamp(),
                redteam_suites_run: Vec::new(),
            },
            target,
            open_ports: Vec::new(),
            port_results: Vec::new(),
            http_infos: Vec::new(),
            web_bases: Vec::new(),
            dns_results: None,
            subdomains: Vec::new(),
            subdirs: Vec::new(),
            snmp_res: None,
            ldap_res: None,
            netbios_res: None,
            smb_res: None,
            whois_res: None,
            dorks: Vec::new(),
            api_results: None,
            vulns: Vec::new(),
            cves: Vec::new(),
            cve_refs: Vec::new(),
            graph: GraphData::default(),
            ai_decisions: Vec::new(),
            pivots: Vec::new(),
            ai_failures: 0,
            ai_degraded: false,
            attack_paths: Vec::new(),
            exploitation_recs: Vec::new(),
            redteam: RedTeamResults::default(),
            redteam_suites,
            budget,
        }
    }

    pub async fn run(&mut self) -> Result<ReconResults> {
        self.shared.log("🤖 Recursive Agent starting - entering OODA loop");
        self.shared.thinking(true);

        self.initial_recon().await?;

        while !self.state.is_complete && self.state.depth < MAX_RECURSION_DEPTH {
            if (chrono::Local::now().timestamp() - self.state.started_at_ts) > MAX_SCAN_DURATION.as_secs() as i64 {
                self.state.is_complete = true;
                self.state.completion_reason =
                    "terminal: maximum scan duration reached (1 hour ceiling)".into();
                break;
            }

            // Doctrine §7: an explicit terminal reason is always recorded.
            // An engagement that ends without saying *why* it ended is an
            // engagement whose coverage cannot be reasoned about.
            if self.state.depth >= MAX_RECURSION_DEPTH {
                self.state.is_complete = true;
                self.state.completion_reason = format!(
                    "terminal: maximum recursion depth reached ({MAX_RECURSION_DEPTH})"
                );
                break;
            }

            self.observe().await?;
            self.orient().await?;
            let decision = self.decide().await?;

            match decision {
                None => {
                    self.state.is_complete = true;
                    self.state.completion_reason =
                        "terminal: no further actions needed — every available route was exhausted"
                            .into();
                    break;
                }
                Some(d) => {
                    // The agent may finish on its own; `act()` records the
                    // model's own rationale as the terminal reason.
                    self.act(&d).await?;
                }
            }

            // The AI budget may have been consumed by the turn we just
            // took. Once it is inside the wrap-up margin the agent stops
            // opening new routes and consolidates.
            if self.budget.should_wrap_up(WRAP_UP_MARGIN_TURNS) && !self.state.is_complete {
                self.shared.log(format!(
                    "⏳ AI budget entering wrap-up margin ({}) — consolidating findings",
                    self.budget.summary_line()
                ));
                self.state.is_complete = true;
                self.state.completion_reason = format!(
                    "terminal: AI budget wrap-up — {}",
                    self.budget.summary_line()
                );
                break;
            }

            tokio::time::sleep(MIN_DECISION_INTERVAL).await;
        }

        self.shared.thinking(false);
        self.shared.log(format!("🤖 Recursive Agent complete: {}", self.state.completion_reason));

        self.build_results().await
    }

    async fn initial_recon(&mut self) -> Result<()> {
        self.shared.log("🔍 Initial reconnaissance phase");

        if let Some(ip) = self.target.ip {
            self.run_port_scan().await?;
            self.record_completed("port_scan", "initial reconnaissance");
            self.run_service_detection().await?;
            self.record_completed("service_detect", "initial reconnaissance");
            self.run_geo_lookup(ip).await?;
            self.record_completed("geo_lookup", "initial reconnaissance");
            self.run_tls_capture().await?;
            self.record_completed("tls_capture", "initial reconnaissance");
        }

        if let Some(domain) = self.get_working_domain() {
            self.run_dns_recon(&domain).await?;
            self.record_completed("dns_recon", "initial reconnaissance");
        }

        self.run_vuln_fingerprinting().await?;
        Ok(())
    }

    /// Record an action as completed in the engagement's action ledger.
    ///
    /// Doctrine §7: "Never repeat completed actions — track
    /// `action_history`, never repeat." The ledger is what both the
    /// model's prompt and the deterministic planner consult to decide
    /// what is still worth doing, so an action that ran but was never
    /// recorded stays available forever — and the engagement ends up
    /// re-running work it already completed. The initial reconnaissance
    /// pass runs outside the OODA loop, so it has to record its own
    /// actions or the loop will repeat them.
    fn record_completed(&mut self, action_type: &str, rationale: &str) {
        self.state.action_history.push(AgentAction {
            // The initial reconnaissance pass runs before the OODA loop, so
            // its entries occupy the ledger positions before the loop's own
            // turns. The step number keeps the ledger in execution order.
            step: self.state.action_history.len(),
            action_type: action_type.into(),
            rationale: rationale.into(),
            parameters: json!({}),
            result: None,
            timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        });
    }

    async fn observe(&mut self) -> Result<()> {
        self.state.evidence = self.build_evidence_snapshot();
        self.shared.log(format!("👁 Observe: depth={}, findings={}, gaps={}", 
            self.state.depth, self.vulns.len(), self.state.coverage_gaps.len()));
        Ok(())
    }

    async fn orient(&mut self) -> Result<()> {
        self.shared.log("🧭 Orient: Analyzing evidence, identifying coverage gaps");
        self.state.coverage_gaps = self.analyze_coverage_gaps();
        self.merge_ledger_gaps();
        
        for gap in &self.state.coverage_gaps {
            self.shared.log(format!("  Gap [{}] {}: {}", gap.severity, gap.area, gap.description));
        }
        Ok(())
    }

    /// Fold the red-team coverage ledger's open gaps into the agent's own
    /// gap list (ARTEX's coverage-ledger discipline).
    ///
    /// The agent's heuristic gap analysis knows what *category* of work is
    /// missing (no API discovery, no CVE mapping, …). The ledger knows
    /// which concrete *surface × risk class* pair was never exercised. Both
    /// are needed: the first drives route selection, the second prevents a
    /// surface from being read as clean just because no route happened to
    /// touch it.
    ///
    /// A ledger gap is not a separate action — it is a reason to keep
    /// probing a surface that is already in scope, so it is merged into the
    /// existing gap for that risk area rather than duplicating it.
    fn merge_ledger_gaps(&mut self) {
        let ledger = crate::coverage::CoverageLedger {
            entries: self.redteam.coverage.clone(),
        };
        let gaps = ledger.gaps(&crate::coverage::risk_class::all_web());
        if gaps.is_empty() {
            return;
        }

        // Group the open ledger gaps by risk area so one agent gap can carry
        // the full list of unexamined surfaces for that area.
        let mut by_area: Vec<(String, Vec<String>)> = Vec::new();
        for g in &gaps {
            let area = g.risk_area.to_string();
            match by_area.iter_mut().find(|(a, _)| *a == area) {
                Some((_, list)) => list.push(g.reason.clone()),
                None => by_area.push((area, vec![g.reason.clone()])),
            }
        }

        for (area, reasons) in by_area {
            let detail = if reasons.len() == 1 {
                reasons[0].clone()
            } else {
                format!(
                    "{} surface(s) were not exercised against this risk class: {}",
                    reasons.len(),
                    reasons
                        .iter()
                        .take(5)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; ")
                )
            };
            let description = format!(
                "coverage ledger: {area} — {detail}"
            );

            // Merge into an existing gap for the same area, otherwise add a
            // new one. The severity is `medium`: an unexercised pair is an
            // open question, not a proven weakness.
            match self
                .state
                .coverage_gaps
                .iter_mut()
                .find(|g| g.area == area)
            {
                Some(existing) => {
                    if !existing.description.contains(&detail) {
                        existing.description.push_str(&format!(" | {detail}"));
                    }
                }
                None => self.state.coverage_gaps.push(CoverageGap {
                    area: area.clone(),
                    severity: "medium".into(),
                    description,
                    suggested_actions: Vec::new(),
                    evidence_refs: vec!["coverage_ledger".into()],
                }),
            }
        }
    }

    async fn decide(&mut self) -> Result<Option<AgentDecision>> {
        self.shared.thinking(true);
        self.shared.log("🤔 Decide: Requesting AI decision for next action");

        // If the AI has already been declared unusable, go straight to the
        // deterministic planner instead of re-hammering a dead endpoint.
        if self.ai_degraded {
            self.shared.thinking(false);
            return Ok(self.deterministic_decide());
        }

        // Budget gate. The ledger is consulted *before* the call, so an
        // engagement that has consumed its allowance stops spending it.
        // The wrap-up margin is honoured by asking the model to consolidate
        // rather than to open a new route — the model still gets the last
        // word, but it is told to land what it has.
        let wrapping_up = self.budget.should_wrap_up(WRAP_UP_MARGIN_TURNS);
        if self.budget.exhausted() {
            self.shared.thinking(false);
            self.shared.log(format!(
                "⏹️ AI budget exhausted ({}); switching to the deterministic planner",
                self.budget.summary_line()
            ));
            return Ok(self.deterministic_decide());
        }
        if wrapping_up {
            self.shared.log(format!(
                "⏳ AI budget in wrap-up margin ({}); asking the model to consolidate",
                self.budget.summary_line()
            ));
        }

        let prompt = self.build_decision_prompt(wrapping_up);
        // The evidence snapshot and the gap list are DATA about the target:
        // banners, page titles, DNS records and HTTP headers all originate
        // from the target and can carry text addressed to an AI. They are
        // framed with a per-call nonce so an injected instruction cannot
        // terminate the frame and merge into the instruction channel.
        let nonce = crate::doctrine::untrusted_nonce();
        let evidence = crate::doctrine::frame_untrusted(
            &nonce,
            "evidence snapshot",
            &serde_json::to_string_pretty(&self.state.evidence)?,
        );
        let gaps = crate::doctrine::frame_untrusted(
            &nonce,
            "coverage gaps",
            &serde_json::to_string_pretty(&self.state.coverage_gaps)?,
        );

        // Doctrine §7: "Never repeat completed actions — track
        // `action_history`, never repeat." The model is told this, but a
        // model that ignores the instruction must not be allowed to burn
        // the engagement re-running the same module (and re-issuing the
        // same HTTP requests) for every remaining depth slot.
        //
        // When the model proposes a completed action it is **re-prompted
        // with the rejection**, not silently diverted to the deterministic
        // planner. Handing the next move to a fixed rule at the first
        // misstep is what turns an AI-driven engagement into a command
        // chain; re-prompting keeps the model in the loop and lets it
        // pick the next uncovered route itself. Only a model that keeps
        // proposing completed actions hands over to the planner.
        let mut rejected: Vec<String> = Vec::new();

        for attempt in 0..=MAX_REPROMPTS {
            let user = if rejected.is_empty() {
                format!(
                    "EVIDENCE:\n{}\n\nGAPS:\n{}\n\nChoose next action. Reply with ONLY JSON.",
                    evidence, gaps
                )
            } else {
                format!(
                    "EVIDENCE:\n{}\n\nGAPS:\n{}\n\nREJECTED: {}\n\nThat action is already complete \
                     and must not be repeated (doctrine §7). Choose a DIFFERENT, not-yet-executed \
                     action from the available list. Reply with ONLY JSON.",
                    evidence,
                    gaps,
                    rejected.join("; ")
                )
            };

            // Use the public chat method from NvClient instead of private chat_json
            let decision_json = match self
                .client
                .chat_tracked(&prompt, &user, 0.2, 4000, &mut self.budget)
                .await
            {
                Ok(outcome) => {
                    self.shared.log(format!(
                        "💰 {}",
                        self.budget.summary_line()
                    ));
                    outcome.text
                }
                Err(e) => {
                    // Graceful degradation: a dead/unauthorized AI endpoint must
                    // never abort the simulation. Fall back to the deterministic
                    // evidence-driven planner and keep hunting.
                    self.ai_failures += 1;
                    self.shared.thinking(false);
                    self.shared.log(format!(
                        "⚠️ AI decision failed ({}); falling back to deterministic planner",
                        e
                    ));
                    if self.ai_failures >= MAX_AI_FAILURES {
                        self.ai_degraded = true;
                        self.shared.log(
                            "⚠️ AI unusable after repeated failures — agent degraded to deterministic planner",
                        );
                    }
                    return Ok(self.deterministic_decide());
                }
            };

            let decision: AgentDecision = match serde_json::from_str(&decision_json) {
                Ok(d) => d,
                Err(e) => {
                    // Malformed model output is a soft failure too — treat it as
                    // an AI failure rather than aborting the engagement.
                    self.ai_failures += 1;
                    self.shared.thinking(false);
                    self.shared.log(format!(
                        "⚠️ Unparseable AI decision ({}) — using deterministic planner",
                        e
                    ));
                    if self.ai_failures >= MAX_AI_FAILURES {
                        self.ai_degraded = true;
                        self.shared.log(
                            "⚠️ AI unusable after repeated malformed responses — degraded to deterministic planner",
                        );
                    }
                    return Ok(self.deterministic_decide());
                }
            };

            self.shared.thinking(false);

            let already_completed = decision.action_type != "finish"
                && self
                    .state
                    .action_history
                    .iter()
                    .any(|a| a.action_type == decision.action_type);

            if !already_completed {
                self.ai_decisions.push(AiDecision {
                    stage: format!("recursive-{}", self.state.depth),
                    decision: decision.action_type.clone(),
                    rationale: decision.rationale.clone(),
                });

                // Narrate the model's own reasoning into the shared log. This is
                // the operator's window into an AI-driven engagement: without it
                // the only visible artefact was a list of executed modules, which
                // is indistinguishable from a hard-coded command chain.
                self.shared.log(format!("   ↳ AI rationale: {}", decision.rationale));

                self.shared.agent_reason(&format!("Recursive step {}: {} - {}", 
                    self.state.depth + 1, decision.action_type, decision.rationale));

                return Ok(Some(decision));
            }

            rejected.push(format!("'{}' has already been executed", decision.action_type));
            self.shared.log(format!(
                "⚠️ AI proposed {} again — already completed; asking the model to choose a different action",
                decision.action_type
            ));

            if attempt == MAX_REPROMPTS {
                // The model will not choose anything new. The deterministic
                // planner honours the no-repeat rule by construction, so it
                // can finish the engagement safely.
                self.shared.log(
                    "⚠️ AI kept proposing completed actions — handing the next move to the deterministic planner",
                );
                return Ok(self.deterministic_decide());
            }
        }

        // The loop always returns; this is unreachable belt-and-braces.
        Ok(self.deterministic_decide())
    }

    /// Deterministic, evidence-driven planner used when the AI is unavailable
    /// or has degraded. Applies the same doctrine the model is taught:
    ///   1. Close the highest-severity coverage gap first
    ///   2. Never repeat a completed action
    ///   3. Prefer actions that unlock new attack surface
    ///   4. Finish when nothing but low-severity gaps remain
    fn deterministic_decide(&mut self) -> Option<AgentDecision> {
        let decision = self.deterministic_decide_inner();
        // Record the rationale so the report shows *why* each action was
        // taken even when no AI was available to narrate it.
        if let Some(d) = &decision {
            self.ai_decisions.push(AiDecision {
                stage: format!("deterministic-{}", self.state.depth + 1),
                decision: d.action_type.clone(),
                rationale: d.rationale.clone(),
            });
            // Narrate the planner's reasoning too, so the operator can see
            // *that the model was not driving* and why this action was
            // chosen instead.
            self.shared
                .log(format!("   ↳ planner rationale: {}", d.rationale));
        }
        decision
    }

    fn deterministic_decide_inner(&mut self) -> Option<AgentDecision> {
        let available = self.get_available_actions();
        let available: Vec<String> = available
            .into_iter()
            .filter(|a| !a.starts_with("pivot_domain:"))
            .collect();

        // 1. Highest-severity gap whose suggested action is still available.
        for gap in &self.state.coverage_gaps {
            for suggestion in &gap.suggested_actions {
                if available.iter().any(|a| a == suggestion) {
                    let rationale = format!(
                        "Deterministic planner: closing {} severity gap — {}",
                        gap.severity, gap.description
                    );
                    self.shared.agent_reason(&rationale);
                    return Some(AgentDecision {
                        action_type: suggestion.clone(),
                        rationale,
                        parameters: json!({}),
                    });
                }
            }
        }

        // 2. Any remaining non-finish action, in doctrine priority order.
        //    `get_available_actions()` is already ordered: recon -> web ->
        //    services -> CVE mapping -> attack paths -> exploitation.
        if let Some(action) = available.iter().find(|a| *a != "finish") {
            let rationale = format!(
                "Deterministic planner: continuing coverage with {}",
                action
            );
            self.shared.agent_reason(&rationale);
            return Some(AgentDecision {
                action_type: action.clone(),
                rationale,
                parameters: json!({}),
            });
        }

        // 3. Nothing left to do.
        let rationale = "Deterministic planner: no remaining coverage actions".to_string();
        self.shared.agent_reason(&rationale);
        Some(AgentDecision {
            action_type: "finish".to_string(),
            rationale,
            parameters: json!({}),
        })
    }

    async fn act(&mut self, decision: &AgentDecision) -> Result<()> {
        self.state.depth += 1;
        self.state.last_decision_at_ts = chrono::Local::now().timestamp();
        self.shared.log(format!("⚡ Act: Executing {} (depth {})", decision.action_type, self.state.depth));

        let is_redteam_action = matches!(
            decision.action_type.as_str(),
            "sqli_testing"
                | "xss_testing"
                | "access_control_testing"
                | "enumeration"
                | "injection_testing"
                | "redteam_full"
        );
        let mut redteam_ran = true;

        let result = match decision.action_type.as_str() {
            "port_scan" => self.run_port_scan().await,
            "service_detect" => self.run_service_detection().await,
            "dns_recon" => { if let Some(d) = self.get_working_domain() { self.run_dns_recon(&d).await } else { Ok(()) } },
            "subdomain_enum" => { if let Some(d) = self.get_working_domain() { self.run_subdomain_enum(&d).await } else { Ok(()) } },
            "web_dir_enum" => self.run_web_dir_enum().await,
            "api_discovery" => self.run_api_discovery().await,
            "zap_scan" => self.run_zap_scan().await,
            "sqli_testing" => {
                redteam_ran = self
                    .run_redteam_suites(&[crate::modules::redteam::Suite::Sqli])
                    .await?;
                Ok(())
            }
            "xss_testing" => {
                redteam_ran = self
                    .run_redteam_suites(&[crate::modules::redteam::Suite::Xss])
                    .await?;
                Ok(())
            }
            "access_control_testing" => {
                redteam_ran = self
                    .run_redteam_suites(&[crate::modules::redteam::Suite::AccessControl])
                    .await?;
                Ok(())
            }
            "enumeration" => {
                redteam_ran = self
                    .run_redteam_suites(&[crate::modules::redteam::Suite::Enumeration])
                    .await?;
                Ok(())
            }
            "injection_testing" => {
                redteam_ran = self
                    .run_redteam_suites(&[crate::modules::redteam::Suite::Injection])
                    .await?;
                Ok(())
            }
            "redteam_full" => {
                // Grouped action: execute every *selected* suite that has
                // not run yet inside this single depth slot. The doctrine
                // caps the OODA depth at 10, so the suites must share a
                // slot — but they still honour the operator's selection.
                let pending: Vec<crate::modules::redteam::Suite> =
                    self.pending_redteam_suites();
                redteam_ran = self.run_redteam_suites(&pending).await?;
                Ok(())
            }
            "snmp_enum" => self.run_snmp_enum().await,
            "ldap_enum" => self.run_ldap_enum().await,
            "netbios_smb" => self.run_netbios_smb().await,
            "whois" => self.run_whois().await,
            "dorking" => self.run_dorking().await,
            "traceroute" => self.run_traceroute().await,
            "geo_lookup" => { if let Some(ip) = self.target.ip { self.run_geo_lookup(ip).await } else { Ok(()) } },
            "tls_capture" => self.run_tls_capture().await,
            "cve_mapping" => self.run_cve_mapping().await,
            "attack_path_gen" => self.run_attack_path_gen().await,
            "exploitation_recs" => self.run_exploitation_recs().await,
            "pivot_domain" => { if let Some(d) = decision.parameters.get("domain").and_then(|v| v.as_str()) { self.run_pivot_domain(d).await } else { Ok(()) } },
            "extend_dirs" => {
                let bases = if let Some(bases) = decision.parameters.get("bases").and_then(|b| b.as_array()) {
                    bases.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
                } else {
                    self.web_bases.clone()
                };
                if let Some(words) = decision.parameters.get("words").and_then(|w| w.as_array()) {
                    let ws: Vec<String> = words.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
                    self.run_extend_dirs(&bases, &ws).await
                } else { Ok(()) }
            },
            "finish" => { self.state.is_complete = true; self.state.completion_reason = decision.rationale.clone(); Ok(()) },
            _ => { self.shared.log(format!("Unknown action: {}", decision.action_type)); Ok(()) }
        };

        // A red-team suite that was skipped for lack of a web surface is not
        // a completed action — recording it would permanently block the
        // suite from running once recon has found the surface.
        if !(is_redteam_action && !redteam_ran) {
            self.state.action_history.push(AgentAction {
                step: self.state.depth,
                action_type: decision.action_type.clone(),
                rationale: decision.rationale.clone(),
                parameters: decision.parameters.clone(),
                result: result.as_ref().err().map(|e| json!({"error": e.to_string()})),
                timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            });
        } else {
            self.shared.log(format!(
                "⏭  {} deferred: no web surface yet — will retry after recon",
                decision.action_type
            ));
        }

        // Close the turn explicitly. The operator sees a numbered decision
        // sequence, each with its rationale and its outcome — an OODA trace,
        // not a list of commands.
        match &result {
            Ok(()) => self.shared.log(format!(
                "✔ turn {} complete: {}",
                self.state.depth, decision.action_type
            )),
            Err(e) => self.shared.log(format!(
                "✖ turn {} failed: {} — {}",
                self.state.depth, decision.action_type, e
            )),
        }

        result
    }

    // ========== Module Execution Methods ==========

    async fn run_port_scan(&mut self) -> Result<()> {
        self.shared.running("Port Scan");
        let ports_spec = self.opts.ports_spec.as_deref().unwrap_or("top");
        let ports = crate::config::parse_ports(ports_spec)?;
        
        let progress = Arc::new(std::sync::atomic::AtomicU64::new(0));
        {
            let progress = progress.clone();
            let shared = self.shared.clone();
            let ports_total = ports.len() as u64;
            tokio::spawn(async move {
                loop {
                    let cur = progress.load(std::sync::atomic::Ordering::Relaxed);
                    shared.progress("TCP connect scan", cur, ports_total);
                    if cur >= ports_total { break; }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                shared.clear_progress();
            });
        }

        if let Some(ip) = self.target.ip {
            if crate::modules::nmap::nmap_available() {
                let spec = match ports.len() {
                    0..=500 => "top500".to_string(),
                    n if n >= 60000 => "1-65535".to_string(),
                    _ => ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","),
                };
                if let Ok(results) = crate::modules::nmap::nmap_scan(ip, &self.target.hostname.clone().unwrap_or_else(|| ip.to_string()), &spec, 4).await {
                    self.open_ports = results.iter().filter(|p| p.open).map(|p| p.port).collect();
                    self.port_results = results;
                    self.shared.done("Port Scan", &format!("{} open / {} scanned [nmap+NSE]", self.open_ports.len(), ports.len()));
                    return Ok(());
                }
            }

            self.open_ports = crate::modules::portscan::scan_tcp(ip, &ports, self.cfg.scan.max_concurrency, self.cfg.scan.timeout_ms, Some(progress)).await?;
        }

        self.shared.clear_progress();
        self.shared.done("Port Scan", &format!("{} open / {} scanned", self.open_ports.len(), ports.len()));
        
        for p in &self.open_ports {
            self.shared.signal(Severity::Info, "port", &format!("{}/tcp open — {}", p, crate::config::service_for_port(*p)));
        }
        Ok(())
    }

    async fn run_service_detection(&mut self) -> Result<()> {
        self.shared.running("Service & Version Detection");
        if let Some(ip) = self.target.ip {
            let host_header = self.target.hostname.clone().unwrap_or_else(|| ip.to_string());
            self.port_results = crate::modules::banner::detect_services(ip, &host_header, &self.open_ports, self.cfg.scan.http_timeout_ms).await?;

            self.http_infos.clear();
            for pr in &self.port_results {
                if let Some(mut h) = pr.http.clone() {
                    if let Ok(mut full) = crate::modules::banner::probe_http_url(&h.url, ip, pr.port, h.url.starts_with("https"), self.cfg.scan.http_timeout_ms).await {
                        if full.title.is_none() { full.title = h.title.clone(); }
                        h = full;
                    }
                    if h.url.starts_with("https") && h.tls_subject.is_none() {
                        crate::modules::tls_capture::enrich_http_tls(&mut h, ip, pr.port, true).await;
                    }
                    self.http_infos.push(h);
                }
            }

            self.web_bases = crate::modules::subdir::web_bases(&host_header, &self.open_ports);
            // Services that actually answered an HTTP request are
            // authoritative: they cover web servers published on
            // non-standard ports, which no fixed port list can enumerate.
            for h in &self.http_infos {
                let root = h.url.trim_end_matches('/').to_string();
                if !root.is_empty() && !self.web_bases.contains(&root) {
                    self.web_bases.push(root);
                }
            }
            if self.web_bases.is_empty() { self.web_bases = vec![format!("http://{}", ip), format!("https://{}", ip)]; }

            self.shared.done("Service & Version Detection", &format!("{} services fingerprinted", self.port_results.len()));
        }
        Ok(())
    }

    async fn run_geo_lookup(&mut self, ip: IpAddr) -> Result<()> {
        self.shared.running("Geo IP Location & Mapping");
        if let Ok(geo) = crate::modules::geo::geo_lookup(ip).await {
            self.target.geo = Some(geo.clone());
            self.shared.set_geo(geo.clone());
            self.shared.done("Geo IP Location & Mapping", &format!("{} · {}", geo.city.unwrap_or_default(), geo.country.unwrap_or_default()));
        } else {
            self.shared.skipped("Geo IP Location & Mapping", "all providers failed");
        }
        Ok(())
    }

    async fn run_tls_capture(&mut self) -> Result<()> {
        if let Some(ip) = self.target.ip {
            for pr in &self.port_results {
                if [443, 8443, 4443].contains(&pr.port) {
                    if let Ok(der) = crate::modules::tls_capture::capture_tls_cert(ip, pr.port).await {
                        if let Ok((_subject, _issuer, sans, _until)) = crate::modules::tls_capture::parse_cert(&der) {
                            for san in &sans {
                                if san.contains('.') && !self.target.cert_domains.contains(san) {
                                    self.target.cert_domains.push(san.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn get_working_domain(&self) -> Option<String> {
        if self.target.input_kind == "domain" { self.target.hostname.clone() }
        else if self.opts.allow_pivot { self.target.inferred_domain.clone() }
        else { None }
    }

    async fn run_dns_recon(&mut self, domain: &str) -> Result<()> {
        self.shared.running("DNS Recon");
        let resolver = crate::modules::dnsrecon::make_resolver()?;
        let dr = crate::modules::dnsrecon::dns_recon(&resolver, domain).await?;
        
        for r in &dr.records { self.shared.log(format!("{} {} -> {} ({})", r.rtype, r.name, r.value, domain)); }
        
        // A successful zone transfer is a Critical information disclosure.
        // It must land in the findings register, not only in the live feed —
        // otherwise the operator's report silently omits the single most
        // complete DNS disclosure available.
        if dr.axfr_success {
            self.shared.finding(
                Severity::Critical,
                "dns",
                &format!(
                    "Zone transfer SUCCESS against {} — {} records leaked",
                    if dr.axfr_servers.is_empty() { "the authoritative nameserver".to_string() } else { dr.axfr_servers.join(", ") },
                    dr.axfr_records.len()
                ),
            );
            if let Some(v) = crate::orchestrator::axfr_vuln(domain, &dr) {
                if !self
                    .vulns
                    .iter()
                    .any(|e| e.title == v.title && e.affected == v.affected)
                {
                    self.vulns.push(v);
                }
            }
            self.shared.done(
                "Zone Transfer (AXFR)",
                &format!("{} records leaked", dr.axfr_records.len()),
            );
        } else {
            self.shared.done("Zone Transfer (AXFR)", "refused on all NS (good)");
        }
        if let Some(w) = &dr.wildcard {
            self.shared.signal(
                Severity::Info,
                "dns",
                &format!("DNS wildcard detected ({}) — brute results filtered", w),
            );
        }
        self.shared.done("DNS Recon", &format!("{} records for {}", dr.records.len(), domain));
        self.dns_results = Some(dr);
        Ok(())
    }

    async fn run_subdomain_enum(&mut self, domain: &str) -> Result<()> {
        self.shared.running("Subdomain Enumeration");
        let resolver = crate::modules::dnsrecon::make_resolver()?;
        match crate::modules::subdomain::enumerate(&resolver, domain, self.opts.wordlist_subs.clone(), self.cfg.scan.max_subdomains).await {
            Ok(subs) => {
                for s in &subs { self.shared.signal(Severity::Info, "subdomain", &format!("{} [{}] {}", s.name, s.source, s.ips.join(","))); }
                self.subdomains = subs;
                self.shared.done("Subdomain Enumeration", &format!("{} found", self.subdomains.len()));
            }
            Err(e) => self.shared.failed("Subdomain Enumeration", &e.to_string()),
        }
        Ok(())
    }

    async fn run_web_dir_enum(&mut self) -> Result<()> {
        if !self.web_bases.is_empty() {
            self.shared.running("Web & Directory Discovery");
            match crate::modules::subdir::discover(&self.web_bases, self.opts.wordlist_dirs.clone(), self.cfg.scan.max_subdirs, 24).await {
                Ok(dirs) => {
                    for d in &dirs {
                        let sev = if d.status == 200 && (d.url.contains("admin") || d.url.contains("backup") || d.url.contains(".git")) { Severity::Medium } else { Severity::Info };
                        self.shared.signal(sev, "web-path", &format!("{} ({} {})", d.url, d.status, d.note));
                    }
                    self.subdirs = dirs;
                    self.shared.done("Web & Directory Discovery", &format!("{} paths found", self.subdirs.len()));
                }
                Err(e) => self.shared.failed("Web & Directory Discovery", &e.to_string()),
            }
        }
        Ok(())
    }

    async fn run_api_discovery(&mut self) -> Result<()> {
        if !self.http_infos.is_empty() {
            self.shared.running("API Endpoint Discovery");
            match crate::modules::api_discovery::discover_apis(&self.web_bases, &self.port_results, &self.http_infos, Duration::from_secs(self.cfg.scan.http_timeout_ms)).await {
                Ok(result) => {
                    self.shared.log(format!("API discovery: {} endpoints", result.endpoints.len()));
                    for ep in &result.endpoints {
                        let sev = if ep.auth_required { Severity::Medium } else { Severity::Info };
                        self.shared.signal(sev, "api", &format!("{} {} [{:?}]", ep.method, ep.path, ep.api_type));
                    }
                    self.api_results = Some(result);
                    self.shared.done("API Endpoint Discovery", &format!("{} endpoints found", self.api_results.as_ref().map(|r| r.endpoints.len()).unwrap_or(0)));
                }
                Err(e) => self.shared.skipped("API Endpoint Discovery", &e.to_string()),
            }
        }
        Ok(())
    }

    async fn run_zap_scan(&mut self) -> Result<()> {
        if !self.http_infos.is_empty() {
            self.shared.running("ZAP Web Scan");
            let roots: Vec<(String, HttpInfo)> = self.http_infos.iter().map(|h| (h.url.trim_end_matches('/').to_string(), h.clone())).collect();
            match crate::modules::webscan::scan_all(roots, Duration::from_secs(8)).await {
                Ok(scans) => {
                    let mut hi = 0; let mut med = 0;
                    for sc in &scans {
                        for a in &sc.alerts {
                            let sev = match a.risk.as_str() { "High" => { hi += 1; Severity::High }, "Medium" => { med += 1; Severity::Medium }, "Low" => Severity::Low, _ => Severity::Info };
                            self.shared.signal(sev, "zap", &format!("[{}] {} — {}", a.risk, a.plugin, a.url));
                        }
                    }
                    self.shared.done("ZAP Web Scan", &format!("{} alerts ({} high / {} medium)", scans.iter().map(|s| s.alerts.len()).sum::<usize>(), hi, med));
                }
                Err(e) => self.shared.failed("ZAP Web Scan", &e.to_string()),
            }
        }
        Ok(())
    }

    /// Run one of the red-team operation suites against the discovered web
    /// surface and fold the confirmed findings into the primary finding list.
    /// Run one of the red-team operation suites against the discovered web
    /// surface and fold the confirmed findings into the primary finding list.
    ///
    /// Returns `false` when there was no web surface to test. A skipped
    /// suite is *not* a completed action: it is removed from the action
    /// history by the caller so it can be retried once recon has found the
    /// web surface.
    /// Selected suites that have not been executed yet.
    fn pending_redteam_suites(&self) -> Vec<crate::modules::redteam::Suite> {
        self.redteam_suites
            .iter()
            .copied()
            .filter(|s| !self.redteam_suite_ran(*s))
            .collect()
    }

    fn redteam_suite_ran(&self, s: crate::modules::redteam::Suite) -> bool {
        self.state
            .redteam_suites_run
            .iter()
            .any(|n| n.eq_ignore_ascii_case(s.name()))
    }

    /// Execute the given red-team suites, honouring the operator's
    /// selection.
    ///
    /// Returns `false` when the run was deferred because no web surface
    /// exists yet (so the suite is *not* recorded as completed and can be
    /// retried after recon), and `true` when it either ran or was skipped
    /// because the operator did not select it.
    async fn run_redteam_suites(
        &mut self,
        suites: &[crate::modules::redteam::Suite],
    ) -> Result<bool> {
        use crate::modules::redteam::{RedTeamOptions, Suite};

        // Enforce the operator's module selection. A suite the operator
        // did not select is never executed, even when the model asks for
        // it: the selection is an instruction, not a hint.
        let selected: Vec<Suite> = suites
            .iter()
            .copied()
            .filter(|s| self.redteam_suites.contains(s))
            .collect();

        if selected.is_empty() {
            let names: Vec<String> = suites.iter().map(|s| s.name().to_string()).collect();
            self.shared.log(format!(
                "⏭  red-team suite(s) {} not selected by the operator — skipping",
                names.join(", ")
            ));
            // Recorded as a completed (no-op) action so the model cannot
            // loop on a suite the operator excluded.
            return Ok(true);
        }

        if self.http_infos.is_empty() && self.web_bases.is_empty() {
            self.shared
                .skipped("Red Team Operations", "no web surface discovered");
            return Ok(false);
        }

        let phase = if selected.len() == 1 {
            format!("Red Team Operations — {}", selected[0].name())
        } else {
            format!(
                "Red Team Operations — {}",
                selected
                    .iter()
                    .map(|s| s.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        self.shared.running(&phase);

        // Build the probe surface from everything recon discovered.
        let mut bases: Vec<String> = self.web_bases.clone();
        for h in &self.http_infos {
            let root = h.url.trim_end_matches('/').to_string();
            if !bases.contains(&root) {
                bases.push(root);
            }
        }
        let mut urls: Vec<String> = Vec::new();
        for d in &self.subdirs {
            urls.push(d.url.clone());
        }
        for ep in self.api_results.as_ref().map(|r| &r.endpoints).unwrap_or(&Vec::new()) {
            urls.push(ep.url.clone());
        }
        urls.retain(|u| !bases.contains(u));

        let api_endpoints = self
            .api_results
            .as_ref()
            .map(|r| r.endpoints.clone())
            .unwrap_or_default();

        // A focused run uses the tighter preset for that operation class;
        // a grouped run needs the full budget.
        let opts = if selected.len() == 1 {
            match selected[0] {
                Suite::Sqli => RedTeamOptions::sqli_only(),
                Suite::Xss => RedTeamOptions::xss_only(),
                Suite::AccessControl => RedTeamOptions::access_control_only(),
                Suite::Enumeration => RedTeamOptions::enumeration_only(),
                _ => RedTeamOptions::default(),
            }
        } else {
            RedTeamOptions::default()
        };
        // The scope gate is built from the *operator's* target, never from
        // the hosts that recon happened to discover: a discovered host must
        // not be able to widen the authorised perimeter.
        let scope = Arc::new(crate::scope::ScopePolicy::for_target_info(
            &self.target,
            self.opts.allow_pivot,
        ));

        let ctx = match crate::modules::redteam::RedTeamContext::new(
            bases,
            urls,
            api_endpoints,
            self.http_infos.clone(),
            opts,
            scope,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.shared.failed(&phase, &e.to_string());
                return Ok(false);
            }
        };

        let results = crate::modules::redteam::run_suites(&ctx, &selected).await;

        // Promote every red-team test into the primary findings list and
        // the live TUI feed.
        for t in results.all() {
            let v = t.to_vuln();
            self.shared.finding(
                t.severity,
                &t.category.to_ascii_lowercase().replace(' ', "_"),
                &format!("{} — {}", t.technique, t.target_url),
            );
            if !self.vulns.iter().any(|existing| {
                existing.title == v.title && existing.affected == v.affected
            }) {
                self.vulns.push(v);
            }
        }

        // Merge into the stored red-team results.
        merge_redteam(&mut self.redteam, results);

        // Remember that this suite was executed — coverage is proven by
        // running it, not by the number of findings it produced.
        for s in &selected {
            let mut names = vec![s.name().to_string()];
            if *s == crate::modules::redteam::Suite::Full {
                names = crate::modules::redteam::Suite::all()
                    .iter()
                    .map(|x| x.name().to_string())
                    .collect();
            }
            for n in names {
                if !self.state.redteam_suites_run.contains(&n) {
                    self.state.redteam_suites_run.push(n);
                }
            }
        }

        let total = self.redteam.count();
        self.shared.done(
            &phase,
            &format!(
                "{} red-team finding(s) total — {} requests, {} endpoints, {} parameters, {}s",
                total,
                self.redteam.requests_issued,
                self.redteam.endpoints_tested,
                self.redteam.parameters_tested,
                self.redteam.duration_secs
            ),
        );
        Ok(true)
    }

    async fn run_snmp_enum(&mut self) -> Result<()> {        if let Some(ip) = self.target.ip {
            self.shared.running("SNMP Enumeration");
            match crate::modules::snmp::snmp_enum(ip, 161, self.opts.snmp_communities.clone()).await {
                Ok(s) => { self.shared.signal(Severity::High, "snmp", &format!("SNMP accessible with community '{}'", s.community)); self.shared.done("SNMP Enumeration", &format!("community='{}', {} varbinds", s.community, s.varbind_count)); self.snmp_res = Some(s); }
                Err(_) => self.shared.skipped("SNMP Enumeration", "no community accepted"),
            }
        }
        Ok(())
    }

    async fn run_ldap_enum(&mut self) -> Result<()> {
        if let Some(ip) = self.target.ip {
            if self.open_ports.contains(&389) || self.open_ports.contains(&636) || self.open_ports.contains(&3268) {
                self.shared.running("LDAP Enumeration");
                match crate::modules::ldap::ldap_enum(ip, 389).await {
                    Ok(l) => { if l.anonymous_bind { self.shared.signal(Severity::High, "ldap", "LDAP anonymous bind allowed"); } self.shared.done("LDAP Enumeration", &format!("users:{} groups:{} computers:{}", l.users.len(), l.groups.len(), l.computers.len())); self.ldap_res = Some(l); }
                    Err(e) => self.shared.failed("LDAP Enumeration", &e.to_string()),
                }
            }
        }
        Ok(())
    }

    async fn run_netbios_smb(&mut self) -> Result<()> {
        if let Some(ip) = self.target.ip {
            if self.open_ports.contains(&445) || self.open_ports.contains(&139) || self.open_ports.contains(&137) {
                self.shared.running("NetBIOS / SMB Enumeration");
                if let Ok(nb) = crate::modules::netbios::nbns_query(ip, 137).await {
                    self.shared.signal(Severity::Medium, "netbios", &format!("NetBIOS names: {} (MAC {})", nb.names.len(), nb.mac_address));
                    self.netbios_res = Some(nb);
                }
                if let Ok(s) = crate::modules::smb::smb_enum(ip).await {
                    if !s.shares.is_empty() { self.shared.signal(Severity::Medium, "smb", &format!("{} SMB shares visible", s.shares.len())); }
                    self.shared.done("NetBIOS / SMB Enumeration", &format!("shares:{} users:{}", s.shares.len(), s.users.len()));
                    self.smb_res = Some(s);
                }
            }
        }
        Ok(())
    }

    async fn run_whois(&mut self) -> Result<()> {
        if let Some(domain) = self.get_working_domain() {
            self.shared.running("WHOIS (RDAP + Legacy)");
            let base = registrable(&domain);
            match crate::modules::whois::whois_domain(&base).await {
                Ok(w) => {
                    let registrar = w.registrar.clone().unwrap_or_default();
                    self.shared.done("WHOIS", &format!("registrar: {}", registrar));
                    self.whois_res = Some(w);
                }
                Err(e) => self.shared.failed("WHOIS", &e.to_string()),
            }
        } else if self.target.input_kind == "ip" {
            if let Some(ip) = self.target.ip {
                self.shared.running("WHOIS (RDAP + Legacy)");
                match crate::modules::whois::whois_ip(&ip.to_string()).await {
                    Ok(w) => {
                        let org = w.org.clone().unwrap_or_default();
                        self.shared.done("WHOIS", &format!("netblock org: {}", org));
                        self.whois_res = Some(w);
                    }
                    Err(e) => self.shared.failed("WHOIS", &e.to_string()),
                }
            }
        }
        Ok(())
    }

    async fn run_dorking(&mut self) -> Result<()> {
        if let Some(domain) = self.get_working_domain() {
            self.shared.running("OSINT Dorking");
            let base = registrable(&domain);
            match crate::modules::dork::run_dorks(&base, &self.cfg, 10).await {
                Ok(ds) => { let hits: usize = ds.iter().map(|d| d.results.len()).sum(); self.shared.done("OSINT Dorking", &format!("{} result URLs", hits)); self.dorks = ds; }
                Err(e) => self.shared.failed("OSINT Dorking", &e.to_string()),
            }
        }
        Ok(())
    }

    async fn run_traceroute(&mut self) -> Result<()> {
        if let Some(ip) = self.target.ip {
            if !ip.is_loopback() {
                self.target.traceroute = crate::modules::hostinfo::traceroute(&ip.to_string()).await;
                let _ = crate::modules::geo::enrich_traceroute(&mut self.target.traceroute).await;
            }
        }
        Ok(())
    }

    async fn run_vuln_fingerprinting(&mut self) -> Result<()> {
        self.shared.running("Vulnerability Fingerprinting");
        if let Some(ip) = self.target.ip {
            self.vulns = crate::modules::vulns::fingerprint(&self.port_results, ip);
            for v in &self.vulns { self.shared.finding(v.severity, "vuln", &format!("{} — {}", v.title, v.affected)); }
            self.shared.done("Vulnerability Fingerprinting", &format!("{} potential issues", self.vulns.len()));
        }
        Ok(())
    }

    async fn run_cve_mapping(&mut self) -> Result<()> {
        self.shared.running("CVE Mapping (NVD + ExploitDB)");
        let mut products: Vec<(String, Option<String>)> = self.port_results.iter()
            .filter(|p| p.product.is_some())
            .map(|p| (p.product.clone().unwrap(), p.version.clone()))
            .collect();
        for v in &self.vulns { if let Some(cve) = &v.cve { products.push((cve.clone(), None)); } }
        products.truncate(10);

        if !products.is_empty() {
            let nvd = crate::modules::cve::map_cves(&products, Duration::from_secs(20)).await;
            for e in nvd.iter().take(20) {
                if e.id == "NVD-UNAVAILABLE" { continue; }
                let sev = if e.score >= 9.0 { Severity::Critical } else if e.score >= 7.0 { Severity::High } else if e.score >= 4.0 { Severity::Medium } else { Severity::Low };
                self.shared.signal(sev, "cve", &format!("{} [{}] CVSS {:.1} — {}", e.id, e.severity, e.score, e.product));
            }
            self.cves = nvd;

            // Promote NVD product/version matches into the primary findings
            // set so the report's findings table, severity counts, risk score
            // and heatmaps all include the CVEs we actually matched.
            for e in self.cves.iter().filter(|e| e.id != "NVD-UNAVAILABLE").take(20) {
                if self.vulns.iter().any(|v| v.cve.as_deref() == Some(e.id.as_str())) {
                    continue; // already reported by local fingerprint matching
                }
                let sev = if e.score >= 9.0 {
                    Severity::Critical
                } else if e.score >= 7.0 {
                    Severity::High
                } else if e.score >= 4.0 {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let prio = match sev {
                    Severity::Critical => 10u8,
                    Severity::High => 8,
                    Severity::Medium => 5,
                    _ => 3,
                };
                self.vulns.push(VulnFinding {
                    title: format!(
                        "{} — {}",
                        e.id,
                        crate::util::truncate_chars(&e.description, 110)
                    ),
                    severity: sev,
                    confidence: "LIKELY".to_string(),
                    cve: Some(e.id.clone()),
                    affected: format!("{} ({})", self.target.input, e.product),
                    evidence: format!(
                        "NVD product/version match: {} — CVSS {:.1} ({})",
                        e.product, e.score, e.severity
                    ),
                    description: e.description.clone(),
                    reference: Some(e.url.clone()),
                    exploit_available: Some(e.exploit_available),
                    exploit_sources: e.exploit_sources.clone(),
                    remediation_priority: Some(prio),
                    next_steps: vec![
                        format!("Review and patch/upgrade {} on the affected service", e.product),
                        format!(
                            "Validate exploitability of {} against a staging replica before production changes",
                            e.id
                        ),
                    ],
                });
            }
            self.shared.done("CVE Mapping", &format!("{} CVEs matched", self.cves.len()));
        }
        Ok(())
    }

    /// Build attack paths from raw scan evidence without the AI.
    fn deterministic_attack_paths(&self) -> Vec<AttackPath> {
        crate::agent::deterministic_attack_paths(
            &self.target,
            &self.port_results,
            &self.vulns,
            &self.web_bases,
        )
    }

    async fn run_attack_path_gen(&mut self) -> Result<()> {
        {
            self.shared.running("Attack Path Generation");
            let snap = json!({
                "target": self.target.input,
                "open_ports": self.port_results.iter().map(|p| json!({"port": p.port, "service": p.service, "product": p.product, "version": p.version})).collect::<Vec<_>>(),
                "vulns": self.vulns.iter().map(|v| json!({"title": v.title, "severity": v.severity, "confidence": v.confidence, "cve": v.cve, "affected": v.affected, "evidence": v.evidence})).collect::<Vec<_>>(),
                "subdomains": self.subdomains.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
                "geo": self.target.geo,
                "cves": self.cves.iter().map(|c| json!({"id": c.id, "product": c.product, "score": c.score, "exploit_available": c.exploit_available})).collect::<Vec<_>>(),
            });
            
            let mut generated = Vec::new();
            if !self.ai_degraded {
                if let Ok(Ok(paths)) = tokio::time::timeout(Duration::from_secs(300), crate::agent::generate_attack_paths(&self.client, &snap)).await {
                    generated = paths;
                    self.shared.log(format!("Generated {} attack paths", generated.len()));
                } else {
                    self.shared.log("AI attack-path generation unavailable — using deterministic evidence-based paths");
                    self.ai_failures += 1;
                    if self.ai_failures >= MAX_AI_FAILURES {
                        self.ai_degraded = true;
                    }
                }
            }
            if generated.is_empty() {
                generated = self.deterministic_attack_paths();
                self.shared.log(format!(
                    "Generated {} deterministic evidence-based attack paths",
                    generated.len()
                ));
            }
            self.attack_paths = generated;
            self.shared.done("Attack Path Generation", &format!("{} attack paths", self.attack_paths.len()));
        }
        Ok(())
    }

    /// Derive exploitation recommendations from collected evidence without
    /// the AI, so the report's Exploitation Recommendations section is never
    /// empty when the NVIDIA endpoint is unavailable.
    fn deterministic_exploitation_recs(&self) -> Vec<ExploitationRecommendation> {
        crate::agent::deterministic_exploitation_recs(
            &self.target,
            &self.port_results,
            &self.vulns,
            &self.attack_paths,
        )
    }

    async fn run_exploitation_recs(&mut self) -> Result<()> {
        self.shared.running("Exploitation Recommendations");
        let recs = self.deterministic_exploitation_recs();
        self.shared.log(format!(
            "Generated {} evidence-based exploitation recommendations",
            recs.len()
        ));
        self.exploitation_recs = recs;
        self.shared.done(
            "Exploitation Recommendations",
            &format!("{} recommendations", self.exploitation_recs.len()),
        );
        Ok(())
    }

    async fn run_pivot_domain(&mut self, domain: &str) -> Result<()> {
        self.shared.log(format!("Pivoting to domain: {}", domain));
        let _ = self.run_dns_recon(domain).await;
        let _ = crate::modules::dork::run_dorks(&registrable(domain), &self.cfg, 8).await;
        Ok(())
    }

    async fn run_extend_dirs(&mut self, bases: &[String], words: &[String]) -> Result<()> {
        if bases.is_empty() || words.is_empty() { return Ok(()); }
        match crate::modules::subdir::discover(bases, Some(words.to_vec()), 120, 12).await {
            Ok(found) => {
                for d in found { if !self.subdirs.iter().any(|x| x.url == d.url) { self.shared.signal(Severity::Info, "web-path", &format!("{} ({} {}) [extended]", d.url, d.status, d.note)); self.subdirs.push(d); } }
            }
            Err(_) => {}
        }
        Ok(())
    }

    // ========== Analysis Methods ==========

    fn build_evidence_snapshot(&self) -> Value {
        json!({
            "target": {"input": self.target.input, "kind": self.target.input_kind, "ip": self.target.ip.map(|i| i.to_string()), "hostname": self.target.hostname, "geo": self.target.geo, "open_ports": self.open_ports, "cert_domains": self.target.cert_domains},
            "ports": self.port_results.iter().map(|p| json!({"port": p.port, "service": p.service, "product": p.product, "version": p.version, "http": p.http.is_some()})).collect::<Vec<_>>(),
            "vulns": self.vulns.iter().map(|v| json!({"title": v.title, "severity": v.severity, "confidence": v.confidence, "cve": v.cve, "affected": v.affected})).collect::<Vec<_>>(),
            "dns": self.dns_results.as_ref().map(|d| json!({"records": d.records.len(), "axfr": d.axfr_success})),
            "subdomains": self.subdomains.len(),
            "web_bases": self.web_bases.len(),
            "subdirs": self.subdirs.len(),
            "http_services": self.http_infos.len(),
            "api_endpoints": self.api_results.as_ref().map(|r| r.endpoints.len()).unwrap_or(0),
            "snmp": self.snmp_res.is_some(),
            "ldap": self.ldap_res.is_some(),
            "netbios_smb": self.netbios_res.is_some() || self.smb_res.is_some(),
            "whois": self.whois_res.is_some(),
            "dorks": self.dorks.len(),
            "cves": self.cves.len(),
            "coverage": {"has_web": !self.http_infos.is_empty() || !self.web_bases.is_empty(), "has_dns": self.dns_results.is_some(), "has_smb": self.netbios_res.is_some() || self.smb_res.is_some(), "has_ldap": self.ldap_res.is_some(), "has_snmp": self.snmp_res.is_some(), "has_subdomains": !self.subdomains.is_empty(), "has_api": self.api_results.as_ref().map(|r| !r.endpoints.is_empty()).unwrap_or(false), "has_cves": !self.cves.is_empty(), "redteam": {"sqli": self.redteam.sqli.len(), "xss": self.redteam.xss.len(), "access_control": self.redteam.access_control.len(), "enumeration": self.redteam.enumeration.len(), "injection": self.redteam.injection.len()}}
        })
    }

    fn analyze_coverage_gaps(&self) -> Vec<CoverageGap> {
        let mut gaps = Vec::new();
        let ev = &self.state.evidence;

        if ev["coverage"]["has_web"].as_bool().unwrap_or(false) && !ev["coverage"]["has_api"].as_bool().unwrap_or(false) {
            gaps.push(CoverageGap { area: "api".into(), severity: "high".into(), description: "Web services detected but no API endpoint discovery performed".into(), suggested_actions: vec!["api_discovery".into()], evidence_refs: vec!["web_services_detected".into()] });
        }
        if ev["coverage"]["has_web"].as_bool().unwrap_or(false) && ev["http_services"].as_u64().unwrap_or(0) > 0 {
            gaps.push(CoverageGap { area: "web".into(), severity: "medium".into(), description: "Web services found but no active ZAP vulnerability scan".into(), suggested_actions: vec!["zap_scan".into()], evidence_refs: vec!["web_services_detected".into()] });
        }
        if ev["coverage"]["has_dns"].as_bool().unwrap_or(false) && ev["subdomains"].as_u64().unwrap_or(0) == 0 {
            gaps.push(CoverageGap { area: "dns".into(), severity: "high".into(), description: "Domain discovered but no subdomain enumeration".into(), suggested_actions: vec!["subdomain_enum".into()], evidence_refs: vec!["dns_records_found".into()] });
        }
        if ev["coverage"]["has_smb"].as_bool().unwrap_or(false) {
            gaps.push(CoverageGap { area: "smb".into(), severity: "high".into(), description: "SMB/NetBIOS ports open but no enumeration performed".into(), suggested_actions: vec!["netbios_smb".into()], evidence_refs: vec!["smb_ports_open".into()] });
        }
        if ev["coverage"]["has_ldap"].as_bool().unwrap_or(false) {
            gaps.push(CoverageGap { area: "ldap".into(), severity: "high".into(), description: "LDAP ports open but no enumeration performed".into(), suggested_actions: vec!["ldap_enum".into()], evidence_refs: vec!["ldap_ports_open".into()] });
        }
        if ev["coverage"]["has_snmp"].as_bool().unwrap_or(false) {
            gaps.push(CoverageGap { area: "snmp".into(), severity: "medium".into(), description: "SNMP port open but no enumeration performed".into(), suggested_actions: vec!["snmp_enum".into()], evidence_refs: vec!["snmp_port_open".into()] });
        }
        if ev["vulns"].as_array().map(|a| a.len()).unwrap_or(0) > 0 && ev["cves"].as_u64().unwrap_or(0) == 0 {
            gaps.push(CoverageGap { area: "cve".into(), severity: "critical".into(), description: "Vulnerabilities found but no CVE mapping performed".into(), suggested_actions: vec!["cve_mapping".into()], evidence_refs: vec!["vulnerabilities_detected".into()] });
        }
        if ev["coverage"]["has_web"].as_bool().unwrap_or(false) && ev["subdirs"].as_u64().unwrap_or(0) == 0 {
            gaps.push(CoverageGap { area: "web".into(), severity: "medium".into(), description: "Web services found but no directory enumeration".into(), suggested_actions: vec!["web_dir_enum".into()], evidence_refs: vec!["web_services_detected".into()] });
        }
        if self.target.input_kind == "domain" && self.whois_res.is_none() {
            gaps.push(CoverageGap { area: "whois".into(), severity: "low".into(), description: "Target is a domain but no WHOIS lookup performed".into(), suggested_actions: vec!["whois".into()], evidence_refs: vec!["domain_target".into()] });
        }
        if self.target.input_kind == "ip" && self.target.geo.is_none() {
            gaps.push(CoverageGap { area: "geo".into(), severity: "medium".into(), description: "IP target but no geo location lookup".into(), suggested_actions: vec!["geo_lookup".into()], evidence_refs: vec!["ip_target".into()] });
        }
        if ev["vulns"].as_array().map(|a| a.len()).unwrap_or(0) > 0 || ev["cves"].as_u64().unwrap_or(0) > 0 {
            gaps.push(CoverageGap { area: "exploitation".into(), severity: "high".into(), description: "Vulnerabilities/CVEs found but no attack paths or exploitation recommendations generated".into(), suggested_actions: vec!["attack_path_gen".into(), "exploitation_recs".into()], evidence_refs: vec!["vulnerabilities_or_cves".into()] });
        }

        // ---- red-team operation coverage (doctrine: probe the web surface) ----
        //
        // A suite is "covered" when it was executed. Using the *finding
        // count* instead would keep the gap open forever on a clean target,
        // because a suite that correctly finds nothing still reports zero.
        let has_web = ev["coverage"]["has_web"].as_bool().unwrap_or(false);
        if has_web {
            // Only suites the operator selected can close a gap — asking for
            // a suite that was explicitly excluded would keep the gap open
            // forever and stall the OODA loop.
            for s in self.pending_redteam_suites() {
                use crate::modules::redteam::Suite;
                let (area, severity, description, action) = match s {
                    Suite::Sqli => ("sqli", "critical", "Web surface present but SQL injection was never tested against live parameters", "sqli_testing"),
                    Suite::Xss => ("xss", "high", "Web surface present but cross-site scripting was never tested against live parameters", "xss_testing"),
                    Suite::AccessControl => ("access_control", "critical", "Web surface present but broken access control / IDOR was never tested", "access_control_testing"),
                    Suite::Enumeration => ("enumeration", "high", "Web surface present but parameter / hidden-file / user enumeration was never performed", "enumeration"),
                    Suite::Injection => ("injection", "high", "Web surface present but server-side injection (SSTI/SSRF/command injection) was never tested", "injection_testing"),
                    Suite::Full => continue,
                };
                gaps.push(CoverageGap {
                    area: area.into(),
                    severity: severity.into(),
                    description: description.into(),
                    suggested_actions: vec!["redteam_full".into(), action.into()],
                    evidence_refs: vec!["web_services_detected".into()],
                });
            }
        }

        gaps.sort_by_key(|g| match g.severity.as_str() { "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, _ => 4 });
        gaps
    }

    /// Build the OODA decision system prompt.
    ///
    /// The prompt is assembled by [`crate::doctrine`], not by hand: the
    /// operating contract (evidence standard, adversarial gate, quality
    /// gates, untrusted-data boundary) is code-owned so a model can never
    /// be told to skip it, and the same text is what the doctrine file
    /// states. `wrapping_up` switches the agent from *opening routes* to
    /// *landing what it has*.
    fn build_decision_prompt(&self, wrapping_up: bool) -> String {
        let available_actions = self.get_available_actions();
        let actions_str = self.format_actions_for_prompt(&available_actions);

        let _elapsed = (chrono::Local::now().timestamp() - self.state.started_at_ts) as f64;
        let coverage_summary = self.coverage_summary_for_prompt();
        let mut budget_line = self.budget.summary_line();
        if wrapping_up {
            budget_line.push_str(
                "\nWRAP-UP: the budget is in its wrap-up margin. Do NOT open a new route. \
                 Choose \"finish\" if the remaining gaps are low-severity, or choose the \
                 single action that closes the highest-severity remaining gap.",
            );
        }

        crate::doctrine::decision_system_prompt(&actions_str, &coverage_summary, &budget_line)
    }

    /// A human-readable summary of the coverage state for the decision
    /// prompt.
    ///
    /// The summary separates what was *covered* from what is still an open
    /// gap, so the model cannot mistake an unexamined surface for a clean
    /// one (ARTEX's coverage-ledger discipline).
    fn coverage_summary_for_prompt(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "CURRENT STATE:\n- Depth: {}\n- Completed actions: {}\n- Elapsed: {:.0}s\n- Coverage gaps: {}\n",
            self.state.depth,
            self.state.action_history.len(),
            (chrono::Local::now().timestamp() - self.state.started_at_ts) as f64,
            self.state.coverage_gaps.len()
        ));

        // The coverage ledger — what was actually exercised.
        let ledger = crate::coverage::CoverageLedger {
            entries: self.redteam.coverage.clone(),
        };
        let covered = ledger.covered_pairs();
        let gaps = ledger.gaps(&crate::coverage::risk_class::all_web());
        s.push_str(&format!(
            "\nCOVERAGE LEDGER:\n- Examined surface/risk-class pairs: {}\n- Open coverage gaps: {}\n",
            covered.len(),
            gaps.len()
        ));
        if !gaps.is_empty() {
            s.push_str("\nOPEN GAPS (an absent finding is NOT a clean surface):\n");
            for g in gaps.iter().take(15) {
                s.push_str(&format!("  - {}\n", g.reason));
            }
            if gaps.len() > 15 {
                s.push_str(&format!("  - … and {} more\n", gaps.len() - 15));
            }
        }

        // The agent's own gap analysis.
        if !self.state.coverage_gaps.is_empty() {
            s.push_str("\nAGENT-IDENTIFIED GAPS:\n");
            for g in self.state.coverage_gaps.iter().take(15) {
                s.push_str(&format!(
                    "  - [{}] {} — {}\n",
                    g.severity, g.area, g.description
                ));
            }
        }

        // The completed-action ledger (doctrine §7: never repeat).
        if !self.state.action_history.is_empty() {
            s.push_str("\nCOMPLETED ACTIONS (never repeat these):\n");
            for a in &self.state.action_history {
                s.push_str(&format!("  - {}\n", a.action_type));
            }
        }
        s
    }

    fn get_available_actions(&self) -> Vec<String> {
        let mut actions = Vec::new();
        if !self.state.action_history.iter().any(|a| a.action_type == "port_scan") { actions.push("port_scan".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "service_detect") && !self.open_ports.is_empty() { actions.push("service_detect".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "dns_recon") && self.get_working_domain().is_some() { actions.push("dns_recon".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "subdomain_enum") && self.get_working_domain().is_some() && self.subdomains.is_empty() { actions.push("subdomain_enum".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "web_dir_enum") && !self.web_bases.is_empty() && self.subdirs.is_empty() { actions.push("web_dir_enum".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "api_discovery") && !self.http_infos.is_empty() && self.api_results.is_none() { actions.push("api_discovery".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "zap_scan") && !self.http_infos.is_empty() { actions.push("zap_scan".into()); }
        // ---- red-team operation suites (real, evidence-driven validation) ----
        //
        // The doctrine caps the OODA depth at 10, so the five suites are
        // offered as ONE grouped action first: `redteam_full` executes all
        // of them inside a single depth slot. Offering them one at a time
        // let the recon + CVE-mapping work consume the budget and left
        // the enumeration suite never running. Individual suites are still
        // offered afterwards so a suite that was skipped can be retried.
        let has_web = !self.http_infos.is_empty() || !self.web_bases.is_empty();
        if has_web {
            // Only suites the operator selected may be offered. Offering an
            // excluded suite would let the model run it anyway.
            let pending = self.pending_redteam_suites();
            if !pending.is_empty() {
                // Grouped action: one depth slot runs every selected suite.
                actions.push("redteam_full".into());
                // Individual suites remain available so a suite that was
                // deferred (no web surface yet) can be retried on its own.
                for s in &pending {
                    actions.push(s.action_name().to_string());
                }
            }
        }
        if !self.state.action_history.iter().any(|a| a.action_type == "snmp_enum") && self.open_ports.contains(&161) { actions.push("snmp_enum".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "ldap_enum") && (self.open_ports.contains(&389) || self.open_ports.contains(&636)) { actions.push("ldap_enum".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "netbios_smb") && (self.open_ports.contains(&445) || self.open_ports.contains(&139)) { actions.push("netbios_smb".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "whois") && (self.target.input_kind == "domain" || self.target.input_kind == "ip") && self.whois_res.is_none() { actions.push("whois".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "dorking") && self.get_working_domain().is_some() && self.dorks.is_empty() { actions.push("dorking".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "traceroute") && self.target.ip.is_some() && self.target.traceroute.is_empty() { actions.push("traceroute".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "geo_lookup") && self.target.ip.is_some() && self.target.geo.is_none() { actions.push("geo_lookup".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "tls_capture") && self.open_ports.iter().any(|p| [443, 8443, 4443].contains(p)) { actions.push("tls_capture".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "cve_mapping") && (!self.vulns.is_empty() || self.cves.is_empty()) { actions.push("cve_mapping".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "attack_path_gen") && (!self.vulns.is_empty() || !self.cves.is_empty()) { actions.push("attack_path_gen".into()); }
        if !self.state.action_history.iter().any(|a| a.action_type == "exploitation_recs") && (!self.vulns.is_empty() || !self.cves.is_empty()) { actions.push("exploitation_recs".into()); }
        if let Some(domain) = self.get_working_domain() {
            let pivots = pivot_candidates(&crate::types::ReconResults {
                meta: crate::types::Meta { tool: String::new(), version: String::new(), target_input: String::new(), started_at: String::new(), finished_at: String::new(), duration_secs: 0 },
                target: self.target.clone(),
                ports: Vec::new(), vulns: Vec::new(), dns: None, subdomains: Vec::new(), subdirs: Vec::new(), http: Vec::new(), webscan: Vec::new(), snmp: None, ldap: None, netbios: None, smb: None, whois: None, dorks: Vec::new(), graph: crate::types::GraphData::default(), ai_plan: None, ai_report: None, ai_model: None, ai_decisions: Vec::new(), pivots: Vec::new(), cve_refs: Vec::new(), cves: Vec::new(), module_log: Vec::new(), phases: Vec::new(), api_endpoints: Vec::new(), attack_paths: Vec::new(), exploitation_recommendations: Vec::new(), redteam: Default::default(), hypotheses: Vec::new(),
 coverage: Vec::new(),
 scope_denials: Vec::new(),
 egress_profile: String::new(),
 egress_hosts: Vec::new(),
            }, &Some(domain.to_string()));
            for p in pivots { actions.push(format!("pivot_domain:{}", p)); }
        }
        if !self.web_bases.is_empty() && !self.subdirs.is_empty() { actions.push("extend_dirs".into()); }
        actions.push("finish".into());
        actions
    }

    fn format_actions_for_prompt(&self, actions: &[String]) -> String {
        actions.iter().map(|a| format!("  - {}", a)).collect::<Vec<_>>().join("\n")
    }

    async fn build_results(&self) -> Result<ReconResults> {
        let duration = (chrono::Local::now().timestamp() - self.state.started_at_ts) as u64;
        let mut results = ReconResults {
            meta: Meta { tool: "Night Crawler (Recursive Agent)".into(), version: env!("CARGO_PKG_VERSION").into(), target_input: self.target.input.clone(), started_at: crate::util::now_string(), finished_at: crate::util::now_string(), duration_secs: duration },
            target: self.target.clone(),
            ports: self.port_results.clone(),
            vulns: self.vulns.clone(),
            dns: self.dns_results.clone(),
            subdomains: self.subdomains.clone(),
            subdirs: self.subdirs.clone(),
            http: self.http_infos.clone(),
            webscan: vec![],
            snmp: self.snmp_res.clone(),
            ldap: self.ldap_res.clone(),
            netbios: self.netbios_res.clone(),
            smb: self.smb_res.clone(),
            whois: self.whois_res.clone(),
            dorks: self.dorks.clone(),
            graph: self.graph.clone(),
            ai_plan: None,
            ai_report: None,
            ai_model: Some(self.client.model.clone()),
            ai_decisions: self.ai_decisions.clone(),
            pivots: self.pivots.clone(),
            cve_refs: self.cve_refs.clone(),
            cves: self.cves.clone(),
            module_log: self.state.action_history.iter().map(|a| format!("{}: {}", a.action_type, a.rationale)).collect(),
            phases: self.shared.with(|st| st.phases.iter().map(|p| (p.name.clone(), p.summary.clone())).collect()),
            api_endpoints: self.api_results.as_ref().map(|r| r.endpoints.clone()).unwrap_or_default(),
            attack_paths: self.attack_paths.clone(),
            exploitation_recommendations: self.exploitation_recs.clone(),
            redteam: self.redteam.clone(),
            hypotheses: Vec::new(),
            // The coverage ledger, scope-enforcement evidence and egress
            // counters all live on the red-team results and are carried
            // into the run-level results from there.
            coverage: self.redteam.coverage.clone(),
            scope_denials: self.redteam.scope_denials.clone(),
            egress_profile: self.redteam.egress_profile.clone(),
            egress_hosts: self.redteam.egress_hosts.clone(),
        };

        // Attack hypothesis engine (doctrine §27.3 / §27.4). The hypotheses
        // are derived from the evidence and closed out against the red-team
        // results, then persisted with the report.
        results.hypotheses = crate::modules::hypotheses::generate(&results);
        if !results.hypotheses.is_empty() {
            let confirmed = results
                .hypotheses
                .iter()
                .filter(|h| h.status == crate::modules::hypotheses::STATUS_CONFIRMED)
                .count();
            let rejected = results
                .hypotheses
                .iter()
                .filter(|h| h.status == crate::modules::hypotheses::STATUS_REJECTED)
                .count();
            self.shared.log(format!(
                "Attack hypotheses: {} derived ({} confirmed, {} rejected, {} open/unverified)",
                results.hypotheses.len(),
                confirmed,
                rejected,
                results.hypotheses.len() - confirmed - rejected
            ));
        }

        crate::report::write_reports(&results, &self.opts.output_dir, Some(&self.shared))?;
        Ok(results)
    }
}

/// Run the recursive agent
pub async fn run_recursive_agent(
    target_str: &str,
    opts: &Opts,
    cfg: &Config,
    shared: Arc<SharedState>,
    nv: Option<NvClient>,
) -> Result<ReconResults> {
    let target_str = target_str.to_string();
    let cfg = cfg.clone();
    
    let client = if let Some(nv) = nv {
        // Surface the connected NVIDIA model immediately so the operator can
        // see which brain is driving the simulation (doctrine §5 — AI first).
        let model = nv.model.clone();
        shared.with(|s| {
            s.ai_note = Some(format!("🤖 {}", model));
        });
        shared.log(format!("connecting OODA planner to NVIDIA model {}…", model));
        match tokio::time::timeout(Duration::from_secs(60), nv.ping(&model)).await {
            Ok(Ok(())) => shared.log("chat verified — adversary agent online"),
            Ok(Err(e)) => {
                shared.log(format!(
                    "chat ping failed ({}): {} — falling back to deterministic planner",
                    model, e
                ));
            }
            Err(_) => shared.log("chat ping timed out — agent may be slow"),
        }
        Arc::new(nv)
    } else {
        shared.log("⚠️ No AI client provided - using deterministic planner fallback");
        Arc::new(crate::ai::NvClient::new("", "", "")) // dummy client for type
    };

    let resolver = crate::modules::dnsrecon::make_resolver()?;
    let target_str_clean = target_str.trim().trim_start_matches("http://").trim_start_matches("https://").trim_end_matches('/').to_string();

    let target = if let Ok(ip) = target_str_clean.parse::<IpAddr>() {
        let mut t = TargetInfo { input_kind: "ip".into(), input: target_str_clean.clone(), ip: Some(ip), hostname: None, reverse_dns: None, inferred_domain: None, alive: false, liveness_method: String::new(), rtt_ms: None, ptr_domains: Vec::new(), cert_domains: Vec::new(), ttl_guess_os: None, ttl_value: None, traceroute: Vec::new(), geo: None, open_ports: Vec::new(), mac_address: None };
        if let Some(ptr) = crate::modules::dnsrecon::ptr_lookup(&resolver, ip).await { t.reverse_dns = Some(ptr.clone()); t.ptr_domains.push(ptr.clone()); let parts: Vec<&str> = ptr.split('.').collect(); if parts.len() >= 2 { t.inferred_domain = Some(parts[parts.len()-2..].join(".")); } }
        for port in [443u16, 8443] { if let Some((_, _, sans, _)) = crate::modules::tls_capture::tls_identity(ip, port).await { for san in sans.iter().filter(|s| s.contains('.')) { if !t.cert_domains.contains(san) { t.cert_domains.push(san.clone()); } } } }
        t
    } else {
        let ips = crate::modules::dnsrecon::resolve_a(&resolver, &target_str_clean).await;
        let ip = ips.iter().find(|i| matches!(i, IpAddr::V4(_))).copied().or_else(|| ips.first().copied());
        TargetInfo { input_kind: "domain".into(), input: target_str_clean.clone(), ip, hostname: Some(crate::util::strip_domain(&target_str_clean)), reverse_dns: None, inferred_domain: None, alive: false, liveness_method: String::new(), rtt_ms: None, ptr_domains: Vec::new(), cert_domains: Vec::new(), ttl_guess_os: None, ttl_value: None, traceroute: Vec::new(), geo: None, open_ports: Vec::new(), mac_address: None }
    };

    let mut agent = RecursiveAgent::new(client, shared.clone(), opts.clone(), cfg, target);
    agent.run().await
}

/// Merge a freshly executed red-team suite into the accumulated results.
///
/// The per-category vectors are de-duplicated on
/// `(technique, target_url, parameter)` so that repeated runs of the same
/// suite do not multiply the findings.
fn merge_redteam(into: &mut RedTeamResults, from: RedTeamResults) {
    fn merge(dst: &mut Vec<RedTeamTest>, src: Vec<RedTeamTest>) {
        for t in src {
            let dup = dst.iter().any(|existing| {
                existing.technique == t.technique
                    && existing.target_url == t.target_url
                    && existing.parameter == t.parameter
            });
            if !dup {
                dst.push(t);
            }
        }
    }
    merge(&mut into.sqli, from.sqli);
    merge(&mut into.xss, from.xss);
    merge(&mut into.access_control, from.access_control);
    merge(&mut into.enumeration, from.enumeration);
    merge(&mut into.injection, from.injection);
    into.endpoints_tested = into.endpoints_tested.max(from.endpoints_tested);
    into.parameters_tested = into.parameters_tested.max(from.parameters_tested);
    into.requests_issued += from.requests_issued;
    into.duration_secs += from.duration_secs;
    if into.egress_profile.is_empty() {
        into.egress_profile = from.egress_profile.clone();
    }
    for d in from.scope_denials {
        if !into.scope_denials.contains(&d) {
            into.scope_denials.push(d);
        }
    }
    for (host, sent) in from.egress_hosts {
        match into.egress_hosts.iter_mut().find(|(h, _)| *h == host) {
            Some(slot) => slot.1 = slot.1.max(sent),
            None => into.egress_hosts.push((host, sent)),
        }
    }
    // The coverage ledger is additive: every (surface, risk class) pair
    // recorded by one suite must survive the merge into the run-level
    // results.
    for e in from.coverage {
        let dup = into.coverage.iter().any(|existing| {
            existing.surface == e.surface
                && existing.risk_area == e.risk_area
                && existing.outcome == e.outcome
        });
        if !dup {
            into.coverage.push(e);
        }
    }
}

#[cfg(test)]
mod module_selection_tests {
    use super::*;
    use crate::modules::redteam::Suite;

    fn mods(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// The operator's selection must be honoured by the recursive agent —
    /// `--module` and the TUI's module picker are instructions, not hints.
    #[test]
    fn empty_selection_means_every_suite() {
        let s = normalize_redteam_suites(&[]);
        assert_eq!(s.len(), 5);
        assert!(s.contains(&Suite::Sqli));
        assert!(s.contains(&Suite::Xss));
        assert!(s.contains(&Suite::AccessControl));
        assert!(s.contains(&Suite::Enumeration));
        assert!(s.contains(&Suite::Injection));
        // `Full` must be expanded, never kept as an umbrella entry.
        assert!(!s.contains(&Suite::Full));
    }

    #[test]
    fn explicit_selection_is_respected() {
        let s = normalize_redteam_suites(&mods(&["sqli"]));
        assert_eq!(s, vec![Suite::Sqli]);
    }

    #[test]
    fn full_expands_to_all_five_without_duplicates() {
        let s = normalize_redteam_suites(&mods(&["full", "sqli", "full"]));
        assert_eq!(s.len(), 5);
        assert!(!s.contains(&Suite::Full));
    }

    #[test]
    fn unrecognised_selection_falls_back_to_all() {
        let s = normalize_redteam_suites(&mods(&["not_a_module"]));
        assert_eq!(s.len(), 5);
    }

    #[test]
    fn multiple_modules_are_kept_in_order_without_duplicates() {
        let s = normalize_redteam_suites(&mods(&["xss", "sqli", "xss"]));
        assert_eq!(s, vec![Suite::Xss, Suite::Sqli]);
    }
}
