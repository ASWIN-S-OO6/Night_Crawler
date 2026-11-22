//! The planning layer — an ARTEX-style plan-and-attack agent.
//!
//! Ported from `ARTEX/agent/planner.go`. ARTEX's planner is **not** a tool
//! picker: it is the *sole intent generator*. On every wake-up it reads the
//! situation, judges whether the engagement goal has been met, and emits
//! **free-form exploration intents** — natural-language directions such as
//! *"drive the search parameter into a UNION SELECT and read a second
//! table"* — into a frontier. A worker then turns each intent into actual
//! tool calls.
//!
//! Four properties of that architecture matter, and all four are reproduced
//! here:
//!
//! 1. **A persistent plan scratchpad.** ARTEX keeps a `TodoStore` per
//!    engagement. The planner writes its plan into it on one wake-up and
//!    reads it back on the next, so a multi-step chain survives between
//!    turns. See [`PlanStore`].
//! 2. **Serial chains are dispatched step by step.** A dependent chain
//!    (①→②→③) is recorded as three todos and only the step whose
//!    prerequisites exist is dispatched; the next step is dispatched after
//!    the previous one produced its real output.
//! 3. **Goal judgement, not a "finish" button.** ARTEX's `prove_goal`
//!    marks the goal met only against a recorded finding or an observed
//!    fact. Night Crawler's [`EngagementGoal`] carries the same contract,
//!    and the engine verifies the model's claim before honouring it.
//! 4. **Depth over coverage, with diverse routes.** The prompt asks for
//!    two or three routes with *different mechanisms*, and to drive one
//!    route deep once it produces evidence of closing in — never to flatten
//!    coverage by shallow-testing asset after asset.
//!
//! The difference this makes is visible in the artefact the operator reads:
//! the engagement leaves a plan, a set of routes, and the reasoning behind
//! each move, instead of a list of modules that ran.

use crate::types::VulnFinding;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

/// The engagement goal — ARTEX's *goal anchor*.
///
/// The goal is set by the operator (through the engine), never by data. It
/// cannot be widened by a finding, a banner or a redirect.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngagementGoal {
    /// The goal, in one sentence.
    pub statement: String,
    /// Whether the goal has been proven met.
    pub met: bool,
    /// The evidence that proves it — the title of a registered finding, or
    /// a coverage-ledger conclusion.
    pub proof: Vec<String>,
    /// The model's own words for why the goal is met.
    pub reason: String,
}

impl EngagementGoal {
    /// A goal that has not been met yet.
    pub fn new(statement: impl Into<String>) -> Self {
        EngagementGoal {
            statement: statement.into(),
            met: false,
            proof: Vec::new(),
            reason: String::new(),
        }
    }
}

/// The status of a planning step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// Not started; its prerequisites may or may not be met.
    Pending,
    /// Its prerequisites are met and it is the next thing to dispatch.
    Ready,
    /// Executed successfully.
    Completed,
    /// Executed but did not produce what the step needed.
    Failed,
    /// Abandoned — the route is confirmed impassable.
    Blocked,
}

impl StepStatus {
    /// The glyph ARTEX uses for this status in its todo rendering.
    pub fn marker(&self) -> &'static str {
        match self {
            StepStatus::Pending => "☐",
            StepStatus::Ready => "▶",
            StepStatus::Completed => "✔",
            StepStatus::Failed => "✖",
            StepStatus::Blocked => "⊘",
        }
    }
}

/// One step of the plan — ARTEX's `Todo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanStep {
    /// A stable identifier (`s3`).
    pub id: String,
    /// The step, in the model's own words.
    pub content: String,
    pub status: StepStatus,
    /// The serial chain this step belongs to, if any.
    pub chain: Option<String>,
    /// Position within the chain (1-based).
    pub step: usize,
    /// The executable action this step maps to, when one could be resolved.
    pub action: Option<String>,
    /// Why this step exists.
    pub why: String,
}

impl PlanStep {
    /// Whether the step still has work to do.
    pub fn is_open(&self) -> bool {
        !matches!(self.status, StepStatus::Completed | StepStatus::Blocked)
    }
}

/// A free-form exploration intent — ARTEX's `add_intent` entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplorationIntent {
    /// A stable identifier (`i7`).
    pub id: String,
    /// The direction, in the model's own words: what to do, to which target,
    /// and why.
    pub summary: String,
    /// The asset the direction tests.
    pub target: Option<String>,
    /// Why the direction is worth pursuing.
    pub why: String,
    /// The executable action the direction resolved to.
    pub action: Option<String>,
    /// The serial chain the direction belongs to.
    pub chain: Option<String>,
    /// Position within the chain.
    pub step: usize,
    pub status: StepStatus,
    /// The planner round that produced the intent.
    pub round: usize,
}

/// One planner round — the model's own plan narrative.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanRound {
    /// 1-based round number.
    pub round: usize,
    /// The model's one-line summary of the round.
    pub summary: String,
    /// Whether the model claimed the goal was met.
    pub goal_met: bool,
    /// The evidence the model cited for that claim.
    pub goal_evidence: String,
    /// The intent summaries the model proposed.
    pub intents: Vec<String>,
    /// Why the previous proposal was rejected, when it was.
    pub rejected: Option<String>,
}

/// The persistent plan scratchpad — ARTEX's `TodoStore`.
///
/// It survives across planner rounds, so a chain recorded on one turn is
/// still there on the next. That persistence is what turns a sequence of
/// independent decisions into a *plan*.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanStore {
    /// The engagement goal.
    pub goal: EngagementGoal,
    /// The plan steps.
    pub steps: Vec<PlanStep>,
    /// Every intent the model proposed.
    pub intents: Vec<ExplorationIntent>,
    /// One entry per planner round.
    pub rounds: Vec<PlanRound>,
    /// The counter used to mint identifiers.
    pub next_id: usize,
}

impl PlanStore {
    /// Start a plan with a goal and nothing else.
    pub fn new(goal: EngagementGoal) -> Self {
        PlanStore {
            goal,
            steps: Vec::new(),
            intents: Vec::new(),
            rounds: Vec::new(),
            next_id: 1,
        }
    }

    /// The number of planner rounds so far.
    pub fn round_count(&self) -> usize {
        self.rounds.len()
    }

    /// The steps that still have work to do.
    pub fn open_steps(&self) -> Vec<&PlanStep> {
        self.steps.iter().filter(|s| s.is_open()).collect()
    }

    /// The distinct action families currently in flight.
    ///
    /// ARTEX asks for two or three routes with *different mechanisms*. Two
    /// steps that both resolve to `sqli_testing` are one route, not two,
    /// and a plan that only ever names one family is breadth theatre.
    pub fn route_families(&self) -> BTreeSet<&'static str> {
        self.open_steps()
            .iter()
            .filter_map(|s| s.action.as_deref())
            .filter_map(|a| action_family(a))
            .collect()
    }

    /// Merge a planner round into the plan.
    ///
    /// New steps are appended; steps the model reports as already satisfied
    /// are marked complete; steps that map onto an existing open step are
    /// not duplicated. The round's narrative is recorded verbatim so the
    /// report can show what the model was thinking.
    pub fn merge_round(
        &mut self,
        round: PlanRound,
        new_steps: Vec<PlanStep>,
        completed_ids: &[String],
    ) {
        for id in completed_ids {
            if let Some(step) = self.steps.iter_mut().find(|s| &s.id == id) {
                step.status = StepStatus::Completed;
            }
        }
        for mut step in new_steps {
            // A step that is already on the list is *the same step* — the
            // model restates its plan every round, so the same text comes
            // back each time. It must not be duplicated, and its recorded
            // binding must not be rewritten either: a step that was bound to
            // `redteam_full` on one round keeps that binding, even if the
            // wording of the step scores higher on a different primitive
            // when the round is re-merged. A plan whose steps change their
            // meaning between rounds is not a plan.
            if let Some(existing) = self.steps.iter_mut().find(|existing| {
                existing.is_open()
                    && existing
                        .content
                        .trim()
                        .eq_ignore_ascii_case(step.content.trim())
            }) {
                if existing.action.is_none() && step.action.is_some() {
                    existing.action = step.action.take();
                }
                if existing.why.trim().is_empty() && !step.why.trim().is_empty() {
                    existing.why = step.why;
                }
                continue;
            }
            if step.id.is_empty() {
                step.id = self.mint_id("s");
            }
            self.steps.push(step);
        }
        self.rounds.push(round);
    }

    /// The next step to dispatch, honouring serial-chain dependencies.
    ///
    /// A step inside a chain is only dispatchable when every earlier step of
    /// that chain is complete — that is the rule that stops a dependent
    /// chain from being fanned out in parallel and spinning on a
    /// prerequisite that does not exist yet.
    pub fn next_ready(&self, available: &[String]) -> Option<PlanStep> {
        for step in self.steps.iter() {
            if !step.is_open() {
                continue;
            }
            let action = step.action.as_deref()?;
            if !available.iter().any(|a| a == action) {
                continue;
            }
            if !self.chain_prerequisites_met(step) {
                continue;
            }
            return Some(step.clone());
        }
        None
    }

    /// Whether every earlier step of the step's chain has completed.
    fn chain_prerequisites_met(&self, step: &PlanStep) -> bool {
        let Some(chain) = &step.chain else {
            return true;
        };
        self.steps
            .iter()
            .filter(|s| s.chain.as_deref() == Some(chain.as_str()))
            .filter(|s| s.step < step.step)
            .all(|s| s.status == StepStatus::Completed)
    }

    /// Mark every open step that maps onto `action` as completed.
    pub fn complete_action(&mut self, action: &str) {
        for step in self.steps.iter_mut() {
            if step.is_open() && step.action.as_deref() == Some(action) {
                step.status = StepStatus::Completed;
            }
        }
        for intent in self.intents.iter_mut() {
            if intent.is_open() && intent.action.as_deref() == Some(action) {
                intent.status = StepStatus::Completed;
            }
        }
    }

    /// Mark every open step that maps onto `action` as failed.
    pub fn fail_action(&mut self, action: &str) {
        for step in self.steps.iter_mut() {
            if step.is_open() && step.action.as_deref() == Some(action) {
                step.status = StepStatus::Failed;
            }
        }
    }

    /// Render the plan for the planner prompt — ARTEX's
    /// `renderPlannerTodos`.
    pub fn render(&self) -> String {
        if self.steps.is_empty() {
            return String::new();
        }
        let mut s = String::from(
            "\n\n[Your planning todos (kept across turns, written by you last round)]:\n",
        );
        for step in &self.steps {
            s.push_str(&format!(
                "  {} [{}] {}",
                step.status.marker(),
                step.id,
                step.content
            ));
            if let Some(action) = &step.action {
                s.push_str(&format!("  → action: {}", action));
            }
            if let Some(chain) = &step.chain {
                s.push_str(&format!("  (chain {} step {})", chain, step.step));
            }
            s.push('\n');
        }
        s.push_str(
            "Advance accordingly: dispatch only the step whose prerequisites are met; \
             mark steps already satisfied by the evidence as completed; never re-dispatch \
             a completed step; do not split one dependent chain into parallel steps.",
        );
        s
    }

    /// Mint a fresh identifier.
    fn mint_id(&mut self, prefix: &str) -> String {
        let id = format!("{}{}", prefix, self.next_id);
        self.next_id += 1;
        id
    }
}

/// Trait so intents and steps can share the open/complete vocabulary.
trait OpenStatus {
    fn is_open(&self) -> bool;
}

impl OpenStatus for ExplorationIntent {
    fn is_open(&self) -> bool {
        !matches!(self.status, StepStatus::Completed | StepStatus::Blocked)
    }
}

/// One intent as the model proposed it.
#[derive(Debug, Clone, Default)]
pub struct ProposedIntent {
    /// The free-form direction.
    pub summary: String,
    /// The action the model named, if any.
    pub action: Option<String>,
    /// The asset the direction tests.
    pub target: Option<String>,
    /// Why the direction is worth pursuing.
    pub why: String,
    /// The serial chain the direction belongs to.
    pub chain: Option<String>,
    /// Position within the chain.
    pub step: usize,
}

/// One planner round as the model proposed it.
#[derive(Debug, Clone, Default)]
pub struct PlanProposal {
    /// The model's restatement of the goal.
    pub goal: Option<String>,
    /// Whether the model claims the goal is met.
    pub goal_met: bool,
    /// The evidence the model cites for that claim.
    pub goal_evidence: String,
    /// The model's one-line summary of the round.
    pub summary: String,
    /// The proposed intents.
    pub intents: Vec<ProposedIntent>,
    /// The full plan, one entry per step — ARTEX's `TodoWrite`.
    pub steps: Vec<String>,
    /// The step ids the model reports as already satisfied.
    pub completed: Vec<String>,
    /// The specialist sub-agents the model asked for this round.
    ///
    /// The planner is allowed to create workers. It is not allowed to
    /// grant them powers the engagement does not have: the engine
    /// intersects every specialist's action list with what is actually
    /// executable, and clamps its step budget.
    pub agents: Vec<crate::subagent::SubAgentSpec>,
}

/// Parse a planner reply into a proposal.
///
/// Two shapes are accepted:
///
/// * the **plan** shape — `{"intents": [...], "steps": [...], ...}`, which
///   is what the planner prompt asks for; and
/// * the **legacy decision** shape — `{"action_type": ..., "rationale":
///   ...}`, which older models (and the offline mock) still emit.
///
/// The legacy shape is folded into a single-intent plan so the rest of the
/// engine only ever deals with one structure.
pub fn parse_proposal(value: &Value) -> PlanProposal {
    let mut proposal = PlanProposal {
        goal: value
            .get("goal")
            .and_then(|g| g.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        goal_met: value
            .get("goal_met")
            .and_then(|g| g.as_bool())
            .unwrap_or(false),
        goal_evidence: value
            .get("goal_evidence")
            .and_then(|g| g.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        summary: value
            .get("summary")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        ..Default::default()
    };

    if let Some(arr) = value.get("intents").and_then(|i| i.as_array()) {
        for item in arr {
            let summary = item
                .get("summary")
                .or_else(|| item.get("direction"))
                .or_else(|| item.get("intent"))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if summary.is_empty() {
                continue;
            }
            let action = item
                .get("action")
                .or_else(|| item.get("action_type"))
                .and_then(|a| a.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let target = item
                .get("target")
                .or_else(|| item.get("asset"))
                .and_then(|t| t.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let why = item
                .get("why")
                .or_else(|| item.get("rationale"))
                .and_then(|w| w.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let chain = item
                .get("chain")
                .and_then(|c| c.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let step = item.get("step").and_then(|s| s.as_u64()).unwrap_or(1) as usize;
            proposal.intents.push(ProposedIntent {
                summary,
                action,
                target,
                why,
                chain,
                step,
            });
        }
    }

    if let Some(arr) = value.get("steps").and_then(|s| s.as_array()) {
        for item in arr {
            let text = item
                .as_str()
                .map(|s| s.to_string())
                .or_else(|| {
                    item.get("content")
                        .and_then(|c| c.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default();
            if !text.trim().is_empty() {
                proposal.steps.push(text.trim().to_string());
            }
        }
    }
    // `todos` is ARTEX's name for the same thing; accept both.
    if let Some(arr) = value.get("todos").and_then(|s| s.as_array()) {
        for item in arr {
            let text = item
                .as_str()
                .map(|s| s.to_string())
                .or_else(|| {
                    item.get("content")
                        .and_then(|c| c.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default();
            if !text.trim().is_empty() {
                proposal.steps.push(text.trim().to_string());
            }
        }
    }

    if let Some(arr) = value.get("completed").and_then(|c| c.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                proposal.completed.push(s.trim().to_string());
            }
        }
    }

    // Specialist sub-agents.
    //
    // The proposal is parsed here, but it is **not** validated here: the
    // engine's inventory of executable primitives is not known to the
    // parser, and only the engine may intersect a specialist's
    // vocabulary with what can actually run. The parser therefore keeps
    // the raw request, and `subagent::accept_spec` does the accepting.
    if let Some(arr) = value.get("agents").and_then(|a| a.as_array()) {
        for item in arr {
            let name = item
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if name.is_empty() {
                continue;
            }
            let role = item
                .get("role")
                .and_then(|r| r.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let objective = item
                .get("objective")
                .or_else(|| item.get("goal"))
                .and_then(|o| o.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let actions: Vec<String> = item
                .get("actions")
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let max_steps = item.get("max_steps").and_then(|m| m.as_u64()).map(|m| m as u32);
            proposal.agents.push(crate::subagent::SubAgentSpec {
                name,
                role,
                objective,
                actions,
                max_steps: max_steps.unwrap_or(crate::subagent::DEFAULT_SUBAGENT_STEPS),
            });
        }
    }

    // The legacy single-decision shape.
    if proposal.intents.is_empty() {
        if let Some(action) = value.get("action_type").and_then(|a| a.as_str()) {
            let rationale = value
                .get("rationale")
                .and_then(|r| r.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            proposal.intents.push(ProposedIntent {
                summary: if rationale.is_empty() {
                    action.to_string()
                } else {
                    rationale.clone()
                },
                action: Some(action.to_string()),
                target: None,
                why: rationale.clone(),
                chain: None,
                step: 1,
            });
            if proposal.summary.is_empty() {
                proposal.summary = rationale;
            }
        }
    }

    proposal
}

/// A catalogue entry: what an action does and how to recognise it in a
/// free-form direction.
#[derive(Debug, Clone, Copy)]
pub struct ActionSpec {
    /// The action's name, as the engine knows it.
    pub name: &'static str,
    /// The route family the action belongs to.
    pub family: &'static str,
    /// What the action does, in one line.
    pub description: &'static str,
    /// Words that, in a free-form direction, indicate this action.
    pub keywords: &'static [&'static str],
}

/// The action catalogue.
///
/// The catalogue is the *vocabulary* the engine can execute — not the
/// *plan*. The model is free to state its direction in its own words; the
/// catalogue is how that direction is bound to something the engine can
/// actually run. The catalogue is also what the resolver scores a direction
/// against when the model does not name an action.
pub const ACTION_CATALOGUE: &[ActionSpec] = &[
    ActionSpec {
        name: "port_scan",
        family: "recon",
        description: "Discover which TCP ports are open on the target.",
        keywords: &["port", "ports", "tcp", "listen", "listening", "open port", "socket"],
    },
    ActionSpec {
        name: "service_detect",
        family: "recon",
        description: "Fingerprint the services behind the open ports.",
        keywords: &["service", "services", "banner", "version", "fingerprint", "product", "software"],
    },
    ActionSpec {
        name: "dns_recon",
        family: "recon",
        description: "Enumerate the domain's DNS records and attempt a zone transfer.",
        keywords: &["dns", "record", "records", "nameserver", "zone", "axfr", "transfer", "mx", "ns", "txt"],
    },
    ActionSpec {
        name: "subdomain_enum",
        family: "recon",
        description: "Discover subdomains of the authorised domain.",
        keywords: &["subdomain", "subdomains", "host", "hosts", "certificate", "san", "ct", "wildcard"],
    },
    ActionSpec {
        name: "web_dir_enum",
        family: "web",
        description: "Enumerate directories and files on the discovered web surface.",
        keywords: &["directory", "directories", "dir", "path", "paths", "hidden file", "folder", "wordlist", "route", "routes", "endpoint"],
    },
    ActionSpec {
        name: "api_discovery",
        family: "web",
        description: "Discover API endpoints, schemas and parameters.",
        keywords: &["api", "graphql", "openapi", "swagger", "rest", "schema", "parameter", "parameters", "query string"],
    },
    ActionSpec {
        name: "zap_scan",
        family: "vuln",
        description: "Run an automated web vulnerability scan against the surface.",
        keywords: &["zap", "automated scan", "crawler scan", "active scan", "generic scan", "broad scan"],
    },
    ActionSpec {
        name: "sqli_testing",
        family: "redteam",
        description: "Differentially test live parameters for SQL injection.",
        keywords: &["sql", "sqli", "injection", "union", "boolean", "blind sql", "database", "query"],
    },
    ActionSpec {
        name: "xss_testing",
        family: "redteam",
        description: "Differentially test live parameters for cross-site scripting.",
        keywords: &["xss", "cross-site", "cross site", "reflected", "script injection", "html injection"],
    },
    ActionSpec {
        name: "access_control_testing",
        family: "redteam",
        description: "Test object-level and function-level authorisation.",
        keywords: &["idor", "bola", "access control", "authorization", "authorisation", "privilege", "horizontal", "vertical", "other user", "object reference"],
    },
    ActionSpec {
        name: "enumeration",
        family: "redteam",
        description: "Enumerate users, hidden files and metadata.",
        keywords: &["user", "users", "username", "account", "accounts", "metadata", "backup", "comment", "source disclosure"],
    },
    ActionSpec {
        name: "injection_testing",
        family: "redteam",
        description: "Test for server-side injection (SSTI, SSRF, command injection).",
        keywords: &["ssti", "template", "ssrf", "command injection", "rce", "server-side", "remote file", "deserialization"],
    },
    ActionSpec {
        name: "redteam_full",
        family: "redteam",
        description: "Run every selected red-team operation suite in one pass.",
        keywords: &["red team", "redteam", "all suites", "full suite", "everything at once"],
    },
    ActionSpec {
        name: "snmp_enum",
        family: "service",
        description: "Enumerate the SNMP service.",
        keywords: &["snmp", "community string", "oid"],
    },
    ActionSpec {
        name: "ldap_enum",
        family: "service",
        description: "Enumerate the LDAP directory.",
        keywords: &["ldap", "directory", "anonymous bind", "objectclass"],
    },
    ActionSpec {
        name: "netbios_smb",
        family: "service",
        description: "Enumerate NetBIOS and SMB.",
        keywords: &["smb", "netbios", "share", "shares", "pipe", "pipes"],
    },
    ActionSpec {
        name: "whois",
        family: "recon",
        description: "Look up registration and ownership records.",
        keywords: &["whois", "registrar", "registrant", "ownership", "registrar"],
    },
    ActionSpec {
        name: "dorking",
        family: "recon",
        description: "Search engine dorking for leaked material.",
        keywords: &["dork", "dorking", "search engine", "google", "leaked", "paste"],
    },
    ActionSpec {
        name: "traceroute",
        family: "recon",
        description: "Trace the network path to the target.",
        keywords: &["traceroute", "trace route", "hop", "hops", "path", "latency", "asn"],
    },
    ActionSpec {
        name: "geo_lookup",
        family: "recon",
        description: "Look up the target's geographic and network location.",
        keywords: &["geo", "geolocation", "location", "country", "city", "asn", "hosting"],
    },
    ActionSpec {
        name: "tls_capture",
        family: "recon",
        description: "Capture the TLS certificate and its SANs.",
        keywords: &["tls", "ssl", "certificate", "cert", "san", "cipher", "expired"],
    },
    ActionSpec {
        name: "cve_mapping",
        family: "vuln",
        description: "Map the detected versions to known vulnerabilities.",
        keywords: &["cve", "cve mapping", "known vulnerability", "known vulnerabilities", "advisory", "advisories", "cvss"],
    },
    ActionSpec {
        name: "attack_path_gen",
        family: "path",
        description: "Chain the findings into attack paths.",
        keywords: &["attack path", "attack paths", "chain", "kill chain", "attack chain", "pivot", "lateral"],
    },
    ActionSpec {
        name: "exploitation_recs",
        family: "path",
        description: "Produce concrete exploitation commands and validation steps.",
        keywords: &["exploit", "exploitation", "payload", "poc", "proof of concept", "command", "remediation command"],
    },
    ActionSpec {
        name: "extend_dirs",
        family: "web",
        description: "Extend the discovered directories with a second wordlist.",
        keywords: &["deeper", "deeper path", "extend", "extend directories", "more paths", "second wordlist"],
    },
    ActionSpec {
        name: "finish",
        family: "finish",
        description: "Stop opening new routes, land what has been verified, and write the report.",
        keywords: &["finish", "stop", "complete", "conclude", "wrap up", "wrap-up", "land", "report"],
    },
];

/// The catalogue entry for an action name.
pub fn action_spec(name: &str) -> Option<&'static ActionSpec> {
    ACTION_CATALOGUE.iter().find(|a| a.name == name)
}

/// The route family of an action.
pub fn action_family(name: &str) -> Option<&'static str> {
    // `pivot_domain:<host>` belongs to the recon family.
    if name.starts_with("pivot_domain:") {
        return Some("recon");
    }
    action_spec(name).map(|a| a.family)
}

/// Find a catalogue primitive the text *names*.
///
/// A plan step is free-form text, and the model often names the primitive
/// inside it (`"redteam_full: run the full red-team operation set"`). When
/// it does, that name is the model's decision and the engine must honour
/// it: binding the step to a different primitive because the *rest* of the
/// sentence scored higher on keyword specificity is exactly the silent
/// substitution doctrine forbids — the operator would read
/// *"the plan says redteam_full"* next to *"the engine ran api_discovery"*.
///
/// Two tiers, deliberately conservative:
///
/// 1. the **leading token** (`"redteam_full: …"`, `"redteam_full — …"`)
///    matches any catalogue name; and
/// 2. an **identifier-shaped** name anywhere in the text (`api_discovery`,
///    `cve_mapping`, `web_dir_enum` …) — those contain an underscore and
///    cannot be confused with ordinary English.
///
/// Plain-English names such as `finish` or `enumeration` are only honoured
/// in the leading-token position: a step that merely says *"finish the
/// enumeration"* is not a request to finish the engagement.
pub fn named_action_in_text(text: &str) -> Option<&'static str> {
    let trimmed = text.trim_start();

    // Tier 1 — the leading token, when it is clearly a primitive name.
    let leading: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if !leading.is_empty() {
        if let Some(spec) = ACTION_CATALOGUE
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(&leading))
        {
            let rest = trimmed[leading.len()..].trim_start();
            // An identifier-shaped name (`redteam_full`) is always a
            // primitive reference. A plain-English name counts only when
            // it stands alone or is used as a label (`finish:`,
            // `finish — …`). "finish the enumeration" is a *sentence*,
            // and reading it as a request to end the engagement would
            // truncate the assessment on an innocent phrase.
            let strong = spec.name.contains('_')
                || rest.is_empty()
                || rest.starts_with(':')
                || rest.starts_with('—')
                || rest.starts_with('-')
                || rest.starts_with('=');
            if strong {
                return Some(spec.name);
            }
        }
    }

    // Tier 2 — an identifier-shaped catalogue name anywhere in the text.
    let mut best: Option<&'static str> = None;
    for spec in ACTION_CATALOGUE {
        if !spec.name.contains('_') {
            continue;
        }
        if !contains_word(trimmed, spec.name) {
            continue;
        }
        // The longest name wins, so `redteam_full` beats a shorter
        // identifier that happens to be a substring of it.
        match best {
            Some(current) if current.len() >= spec.name.len() => {}
            _ => best = Some(spec.name),
        }
    }
    best
}

/// Whether `needle` appears in `haystack` as a whole word.
///
/// The action names are identifiers, so the word boundary is the set of
/// characters that can appear in an identifier: letters, digits and `_`.
fn contains_word(haystack: &str, needle: &str) -> bool {
    let hay = haystack.to_ascii_lowercase();
    let ned = needle.to_ascii_lowercase();
    if ned.is_empty() {
        return false;
    }
    let bytes = hay.as_bytes();
    let nlen = ned.len();
    let mut start = 0usize;
    while let Some(pos) = hay[start..].find(&ned) {
        let at = start + pos;
        let before_ok = at == 0 || !is_ident_byte(bytes[at - 1]);
        let after = at + nlen;
        let after_ok = after >= bytes.len() || !is_ident_byte(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        start = at + 1;
        if start >= hay.len() {
            break;
        }
    }
    false
}

/// Whether a byte can appear inside an action identifier.
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Render the action catalogue for the planner prompt.
///
/// Only the actions that are executable *right now* are listed, because a
/// primitive the engine cannot run is not vocabulary — it is a promise the
/// engine cannot keep. The list is presented as a description of what each
/// primitive does, not as a numbered menu to pick from: the planner's
/// output is a direction, and the engine binds it afterwards.
pub fn catalogue_for_prompt(available: &[String]) -> String {
    let mut s = String::new();
    for spec in ACTION_CATALOGUE {
        if !available.iter().any(|a| a == spec.name) {
            continue;
        }
        s.push_str(&format!(
            "  - {} [{}]: {}\n",
            spec.name, spec.family, spec.description
        ));
    }
    // Parameterised pivots are not in the static catalogue, so list them
    // explicitly.
    for a in available {
        if a.starts_with("pivot_domain:") {
            s.push_str(&format!(
                "  - {} [recon]: Pivot the engagement to an in-scope host discovered in the \
                 evidence.\n",
                a
            ));
        }
    }
    // Any executable action the catalogue does not describe is still
    // vocabulary the model is allowed to use. Omitting it would make the
    // primitive invisible — the model could not name it, and the keyword
    // scorer could not bind to it either, so the engine would silently lose
    // the ability to run it at all.
    for a in available {
        if a.starts_with("pivot_domain:") || action_spec(a).is_some() {
            continue;
        }
        s.push_str(&format!(
            "  - {} [engine]: An executable primitive of this engine.\n",
            a
        ));
    }
    if s.is_empty() {
        s.push_str("  (no primitive is executable in this round — judge the goal)\n");
    }
    s
}

/// The outcome of binding a free-form direction onto an executable action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentBinding {
    /// The direction was bound to an action the engine can run now.
    Bound {
        /// The action to dispatch.
        action: String,
        /// Why this action was chosen — the model's own wording where it
        /// named the action, the keyword match where it did not.
        why: String,
    },
    /// The model named an action the engine cannot run right now.
    ///
    /// This is **not** a licence to substitute a different action. The
    /// model asked for one thing; running another and narrating it as the
    /// model's direction is a misrepresentation. The caller re-prompts with
    /// the reason so the model can choose again.
    NamedUnavailable {
        /// The action the model named.
        action: String,
    },
    /// The direction could not be tied to any executable primitive.
    Unbound,
}

/// Score the catalogue against a free-form direction.
///
/// The score has two components: how many distinct keywords the direction
/// uses, and how *specific* those keywords are. A direction that says
/// *"known vulnerabilities"* is pointing at the CVE route; a direction
/// that merely mentions a *"version"* is not — yet both score a single hit,
/// and the generic word used to win on catalogue order alone. Specificity
/// is what keeps *"map the detected versions to known vulnerabilities"*
/// bound to the CVE route instead of the service-fingerprinting route.
fn best_catalogue_match(
    haystack: &str,
    allow: impl Fn(&'static ActionSpec) -> bool,
) -> Option<(&'static ActionSpec, usize, usize)> {
    let mut best: Option<(usize, usize, &'static ActionSpec)> = None;
    for spec in ACTION_CATALOGUE {
        if !allow(spec) {
            continue;
        }
        let mut hits = 0usize;
        let mut weight = 0usize;
        for kw in spec.keywords {
            if haystack.contains(*kw) {
                hits += 1;
                weight += kw.len();
            }
        }
        if hits == 0 {
            continue;
        }
        let better = match best {
            None => true,
            Some((best_hits, best_weight, _)) => {
                hits > best_hits || (hits == best_hits && weight > best_weight)
            }
        };
        if better {
            best = Some((hits, weight, spec));
        }
    }
    best.map(|(hits, weight, spec)| (spec, hits, weight))
}

/// Bind a free-form direction onto an executable action.
///
/// The binding is deliberately layered, strongest signal first:
///
/// 1. the action the model named, when it is executable now;
/// 2. the catalogue entry whose keywords the direction uses most — this is
///    what lets the model say *"work the search parameter into a UNION
///    SELECT"* and still get the SQL-injection suite; and
/// 3. nothing, in which case the direction is recorded as an unbound
///    intent and the engine falls back to its own evidence-driven choice.
///
/// The second layer is what makes the planner a planner rather than a menu
/// reader: the *direction* is the unit of thought, and the action is an
/// implementation detail of it.
///
/// The second layer is consulted **only when the model named no action at
/// all**. A named action that is not executable is reported as
/// [`IntentBinding::NamedUnavailable`] rather than being quietly replaced
/// by whatever the direction's keywords happen to match — a model that
/// says *"run the directory enumeration"* must never see a different module
/// execute under its name.
pub fn bind_intent(
    summary: &str,
    named: Option<&str>,
    available: &[String],
) -> IntentBinding {
    // 1. The named action.
    if let Some(name) = named.map(str::trim).filter(|s| !s.is_empty()) {
        if available.iter().any(|a| a == name) {
            return IntentBinding::Bound {
                action: name.to_string(),
                why: "the model named this action".into(),
            };
        }
        // `pivot_domain:example.net` is a parameterised action.
        if let Some(host) = name.strip_prefix("pivot_domain:") {
            let candidate = format!("pivot_domain:{}", host);
            if available.iter().any(|a| a == &candidate) {
                return IntentBinding::Bound {
                    action: candidate,
                    why: "the model named this pivot".into(),
                };
            }
        }
        // Named but not executable: never substitute another action.
        return IntentBinding::NamedUnavailable {
            action: name.to_string(),
        };
    }

    // 2. Keyword scoring over the catalogue.
    //
    //    The score is hits first, then keyword *specificity*. A direction
    //    that says "known vulnerabilities" is pointing at the CVE route; a
    //    direction that merely mentions a "version" is not — yet both score
    //    one hit, and the generic word used to win on catalogue order
    //    alone. Catalogue order remains the final tie-break.
    let haystack = summary.to_ascii_lowercase();
    match best_catalogue_match(&haystack, |spec| {
        available.iter().any(|a| a == spec.name)
    }) {
        Some((spec, hits, weight)) => IntentBinding::Bound {
            action: spec.name.to_string(),
            why: format!(
                "the direction matches the {} route ({} keyword hit(s), specificity {})",
                spec.name, hits, weight
            ),
        },
        None => IntentBinding::Unbound,
    }
}

/// Bind a direction onto a primitive **without** requiring it to be
/// executable right now.
///
/// This is used only to record the *intended* primitive on a plan step, so
/// a direction named while the surface was still being mapped is not lost
/// when the primitive is not runnable yet. It never decides what to
/// dispatch — [`PlanStore::next_ready`] is the gate that refuses a step
/// whose primitive is not executable now.
pub fn bind_intent_unconstrained(summary: &str) -> Option<String> {
    let haystack = summary.to_ascii_lowercase();
    best_catalogue_match(&haystack, |_| true).map(|(spec, _, _)| spec.name.to_string())
}

/// Bind a direction onto an action, discarding the reason for a failure.
///
/// This is the thin wrapper most callers want. A direction that cannot be
/// bound is [`None`] — the caller decides whether that is a veto (the
/// action is already complete) or a re-prompt (the action is not
/// executable).
pub fn resolve_intent(
    summary: &str,
    named: Option<&str>,
    available: &[String],
) -> Option<(String, String)> {
    match bind_intent(summary, named, available) {
        IntentBinding::Bound { action, why } => Some((action, why)),
        IntentBinding::NamedUnavailable { .. } | IntentBinding::Unbound => None,
    }
}

/// Verify a claim that the engagement goal has been met.
///
/// ARTEX's `prove_goal` refuses a proof that came from the target itself
/// and requires a recorded finding or an observed fact. Night Crawler holds
/// the same line: the claim is only honoured when it names something the
/// engine actually recorded. A claim that cannot be verified is *not* a
/// goal completion — it is an unverified trophy, and doctrine §13.5 says an
/// unverified trophy is not grounds.
///
/// **Matching is not verbatim-only.** A model rarely quotes a finding title
/// character-for-character — it writes *"the reflected XSS in /search"*
/// where the register says *"Reflected XSS in /search"*, or *"the SQL
/// injection was confirmed"* where the register says *"SQL Injection —
/// search parameter"*. Demanding a byte-exact title would reject honest
/// claims and force the model into robotic phrasing, which is the opposite
/// of what the planner layer is for.
///
/// So the proof is matched on **significant-token overlap** against the
/// finding's title, affected asset and description:
///
/// - The proof must share **at least two** significant tokens with the
///   finding, or one **distinctive** token (five characters or more).
///   A single common word cannot carry a claim on its own.
/// - At least **half** of the proof's significant tokens must be tokens the
///   finding also carries, so a claim padded with unrelated words cannot
///   slip through on one matching word.
/// - A token the proof carries but the finding does not does not
///   disqualify the match — the model is allowed to abbreviate the path or
///   the technology. It only counts against the half-share threshold.
///
/// The result is the same in both directions: a claim that names nothing
/// the engine recorded is rejected, and a claim that names the recorded
/// finding is honoured.
pub fn verify_goal_proof(proof: &str, findings: &[VulnFinding]) -> Option<String> {
    let needle = proof.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    for finding in findings {
        let title = finding.title.to_ascii_lowercase();
        let affected = finding.affected.to_ascii_lowercase();
        // Verbatim: the proof quotes the title or the asset exactly.
        if !title.is_empty() && needle.contains(&title) {
            return Some(finding.title.clone());
        }
        if !affected.is_empty() && needle.contains(&affected) {
            return Some(finding.title.clone());
        }
        // Paraphrase: the proof names the finding's substance.
        if names_recorded_finding(&needle, finding) {
            return Some(finding.title.clone());
        }
    }
    None
}

/// Does this proof name the finding, by significant-token overlap?
///
/// The rule is deliberately asymmetric: a token the finding carries but
/// the proof does not (the path, the technology) does **not** disqualify
/// the match, because a model is allowed to abbreviate. A token the proof
/// carries but the finding does not *does* disqualify it, because that is
/// the proof asserting something the register does not contain.
fn names_recorded_finding(proof: &str, finding: &VulnFinding) -> bool {
    let proof_tokens = significant_tokens(proof);
    if proof_tokens.is_empty() {
        return false;
    }
    let haystack = format!(
        "{} {} {}",
        finding.title, finding.affected, finding.description
    )
    .to_ascii_lowercase();
    let hay_tokens = significant_tokens(&haystack);

    let mut matched = 0usize;
    let mut distinctive_only = false;
    for token in &proof_tokens {
        if hay_tokens.contains(token) {
            matched += 1;
            if token.len() >= 5 {
                distinctive_only = true;
            }
        }
    }
    if matched == 0 {
        return false;
    }
    // Two shared tokens, or one distinctive one, carry the claim.
    if matched < 2 && !distinctive_only {
        return false;
    }
    // The proof must be substantially about this finding.
    matched * 2 >= proof_tokens.len()
}

/// The meaningful words of a proof: lower-cased, split on non-alphanumerics,
/// stopwords removed, short tokens dropped.
fn significant_tokens(text: &str) -> Vec<String> {
    const STOPWORDS: &[&str] = &[
        "the", "and", "for", "with", "that", "this", "was", "were", "has", "have", "had", "its",
        "from", "into", "onto", "over", "under", "via", "per", "are", "but", "not", "all", "any",
        "can", "did", "does", "done", "found", "just", "now", "one", "our", "out", "run", "see",
        "was", "were", "you", "your", "confirmed", "proved", "exploited",
    ];
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 3)
        .filter(|t| !STOPWORDS.contains(t))
        .map(|t| t.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Severity, VulnFinding};

    fn available() -> Vec<String> {
        vec![
            "web_dir_enum".into(),
            "sqli_testing".into(),
            "xss_testing".into(),
            "access_control_testing".into(),
            "cve_mapping".into(),
            "finish".into(),
        ]
    }

    /// The planner must be able to understand a direction that never names
    /// an action — that is the whole point of an intent layer.
    #[test]
    fn a_free_form_direction_resolves_onto_the_right_action() {
        let direction = "Drive the search parameter into a UNION SELECT and read a second table";
        let (action, why) = resolve_intent(direction, None, &available()).expect("must resolve");
        assert_eq!(action, "sqli_testing");
        assert!(why.contains("sqli_testing"));
    }

    #[test]
    fn a_named_action_wins_over_the_keyword_score() {
        let direction = "run the sql injection suite now";
        let (action, _) =
            resolve_intent(direction, Some("access_control_testing"), &available()).unwrap();
        assert_eq!(action, "access_control_testing");
    }

    /// An action that is not executable right now must not be resolved onto
    /// — the engine would dispatch a module it cannot run.
    #[test]
    fn an_unavailable_action_is_never_resolved() {
        let resolved = resolve_intent("run nmap against the host", Some("port_scan"), &available());
        assert!(resolved.is_none(), "port_scan is not available in this round");
    }

    /// The silent-substitution defect.
    ///
    /// The model named `web_dir_enum`; the engine could not run it, so the
    /// direction's keywords ("directory", "enumeration") matched another
    /// available primitive and *that* ran — under the model's name. A
    /// named action that is not executable must be reported, never
    /// replaced: the model is the sole intent generator, and the engine
    /// constrains it rather than quietly rewriting it.
    #[test]
    fn a_named_action_that_is_not_executable_is_never_replaced() {
        let mut avail = available();
        avail.retain(|a| a != "web_dir_enum");
        let direction = "Directory enumeration is still uncovered and unlocks the web surface.";
        let binding = bind_intent(direction, Some("web_dir_enum"), &avail);
        assert_eq!(
            binding,
            IntentBinding::NamedUnavailable {
                action: "web_dir_enum".into()
            },
            "an unavailable named action must not fall through to keyword scoring"
        );
        assert!(resolve_intent(direction, Some("web_dir_enum"), &avail).is_none());
    }

    /// A named action the engine cannot run is reported as unavailable —
    /// a distinct outcome from a direction that names nothing bindable.
    #[test]
    fn an_unavailable_named_action_is_distinct_from_an_unbound_direction() {
        let binding = bind_intent("anything at all", Some("no_such_action"), &available());
        assert_eq!(
            binding,
            IntentBinding::NamedUnavailable {
                action: "no_such_action".into()
            }
        );
        assert_eq!(
            bind_intent("think harder about the problem", None, &available()),
            IntentBinding::Unbound
        );
    }

    /// `finish` is an executable primitive, so it must be part of the
    /// vocabulary the planner is shown — otherwise the model can never
    /// name it and the keyword scorer can never bind to it.
    #[test]
    fn finish_is_part_of_the_vocabulary() {
        assert!(action_spec("finish").is_some());
        let catalogue = catalogue_for_prompt(&available());
        assert!(
            catalogue.contains("finish"),
            "the finish primitive must be visible to the planner"
        );
    }

    /// An executable action the catalogue does not describe is still
    /// vocabulary: omitting it would make the primitive unusable.
    #[test]
    fn an_uncatalogued_but_executable_action_is_still_listed() {
        let mut avail = available();
        avail.push("brand_new_probe".into());
        let catalogue = catalogue_for_prompt(&avail);
        assert!(catalogue.contains("brand_new_probe"));
    }

    /// The intended primitive of a direction is recorded even when the
    /// primitive is not executable yet, so the plan does not lose it.
    #[test]
    fn an_unconstrained_binding_records_the_intended_primitive() {
        assert_eq!(
            bind_intent_unconstrained("map the detected versions to known vulnerabilities"),
            Some("cve_mapping".into())
        );
    }

    #[test]
    fn a_direction_with_no_keywords_stays_unbound() {
        assert!(resolve_intent("think harder about the problem", None, &available()).is_none());
    }

    /// The legacy single-decision shape must keep working: a model that
    /// answers `{"action_type": ...}` is folded into a one-intent plan.
    #[test]
    fn the_legacy_decision_shape_is_accepted() {
        let value = serde_json::json!({
            "action_type": "sqli_testing",
            "rationale": "the web surface is untested",
            "parameters": {}
        });
        let proposal = parse_proposal(&value);
        assert_eq!(proposal.intents.len(), 1);
        assert_eq!(proposal.intents[0].action.as_deref(), Some("sqli_testing"));
        assert_eq!(proposal.intents[0].why, "the web surface is untested");
    }

    #[test]
    fn the_plan_shape_is_parsed() {
        let value = serde_json::json!({
            "goal": "prove the injection route end to end",
            "goal_met": false,
            "summary": "the parameter reflects a boolean difference",
            "intents": [
                {
                    "summary": "turn the boolean difference into a UNION SELECT",
                    "action": "sqli_testing",
                    "target": "http://h/search?q=1",
                    "why": "the difference is already confirmed",
                    "chain": "c1",
                    "step": 2
                }
            ],
            "steps": ["confirm the boolean difference", "turn it into a UNION SELECT"],
            "completed": ["s1"]
        });
        let proposal = parse_proposal(&value);
        assert_eq!(proposal.goal.as_deref(), Some("prove the injection route end to end"));
        assert!(!proposal.goal_met);
        assert_eq!(proposal.intents.len(), 1);
        assert_eq!(proposal.intents[0].chain.as_deref(), Some("c1"));
        assert_eq!(proposal.intents[0].step, 2);
        assert_eq!(proposal.steps.len(), 2);
        assert_eq!(proposal.completed, vec!["s1"]);
    }

    /// The serial-chain rule: a step whose prerequisite has not completed
    /// must not be dispatchable.
    #[test]
    fn a_serial_chain_dispatches_one_step_at_a_time() {
        let mut plan = PlanStore::new(EngagementGoal::new("prove the chain"));
        plan.steps.push(PlanStep {
            id: "s1".into(),
            content: "confirm the boolean difference".into(),
            status: StepStatus::Pending,
            chain: Some("c1".into()),
            step: 1,
            action: Some("sqli_testing".into()),
            why: String::new(),
        });
        plan.steps.push(PlanStep {
            id: "s2".into(),
            content: "turn it into a UNION SELECT".into(),
            status: StepStatus::Pending,
            chain: Some("c1".into()),
            step: 2,
            action: Some("access_control_testing".into()),
            why: String::new(),
        });

        let avail = available();
        // Step 2 is not dispatchable while step 1 is pending.
        let next = plan.next_ready(&avail).expect("step 1 must be ready");
        assert_eq!(next.id, "s1");

        plan.complete_action("sqli_testing");
        let next = plan.next_ready(&avail).expect("step 2 must now be ready");
        assert_eq!(next.id, "s2");
    }

    /// A goal claim is only honoured when it names something the engine
    /// actually recorded.
    #[test]
    fn an_unverifiable_goal_claim_is_rejected() {
        let findings = vec![VulnFinding {
            title: "SQL Injection — search parameter".into(),
            severity: Severity::Critical,
            confidence: "CONFIRMED".into(),
            cve: None,
            affected: "http://h/search?q=1".into(),
            evidence: "…".into(),
            description: String::new(),
            reference: None,
            exploit_available: None,
            exploit_sources: vec![],
            remediation_priority: None,
            next_steps: vec![],
        }];
        assert!(verify_goal_proof("I feel confident it is done", &findings).is_none());
        assert!(verify_goal_proof("", &findings).is_none());
        assert_eq!(
            verify_goal_proof("SQL Injection — search parameter", &findings).as_deref(),
            Some("SQL Injection — search parameter")
        );
    }

    /// A model rarely quotes a finding title character-for-character. A
    /// claim that paraphrases the recorded finding must still be honoured —
    /// otherwise the goal-claim path is unusable and the model is pushed
    /// into robotic phrasing.
    #[test]
    fn a_paraphrased_goal_claim_is_honoured() {
        let findings = vec![VulnFinding {
            title: "Reflected XSS in /search".into(),
            severity: Severity::High,
            confidence: "CONFIRMED".into(),
            cve: None,
            affected: "http://h/search?q=1".into(),
            evidence: "…".into(),
            description: "The parameter is reflected unencoded.".into(),
            reference: None,
            exploit_available: None,
            exploit_sources: vec![],
            remediation_priority: None,
            next_steps: vec![],
        }];
        assert_eq!(
            verify_goal_proof("Reflected XSS", &findings).as_deref(),
            Some("Reflected XSS in /search")
        );
        assert_eq!(
            verify_goal_proof("the reflected xss in /search was exploited", &findings).as_deref(),
            Some("Reflected XSS in /search")
        );
        // A claim that names nothing the engine recorded stays rejected.
        assert!(verify_goal_proof("nothing recorded here", &findings).is_none());
        assert!(verify_goal_proof("the target is vulnerable", &findings).is_none());
    }

    /// Two steps on the same route are one route, not two.
    #[test]
    fn route_diversity_counts_families_not_steps() {
        let mut plan = PlanStore::new(EngagementGoal::new("test"));
        for (i, action) in ["sqli_testing", "sqli_testing"].iter().enumerate() {
            plan.steps.push(PlanStep {
                id: format!("s{}", i + 1),
                content: format!("step {}", i + 1),
                status: StepStatus::Pending,
                chain: None,
                step: 1,
                action: Some((*action).to_string()),
                why: String::new(),
            });
        }
        assert_eq!(plan.route_families().len(), 1);

        plan.steps.push(PlanStep {
            id: "s3".into(),
            content: "different route".into(),
            status: StepStatus::Pending,
            chain: None,
            step: 1,
            action: Some("cve_mapping".into()),
            why: String::new(),
        });
        assert_eq!(plan.route_families().len(), 2);
    }

    /// A re-phrased step is not new work.
    #[test]
    fn a_rephrased_step_is_not_duplicated() {
        let mut plan = PlanStore::new(EngagementGoal::new("test"));
        let round = PlanRound {
            round: 1,
            summary: String::new(),
            goal_met: false,
            goal_evidence: String::new(),
            intents: vec![],
            rejected: None,
        };
        let step = |content: &str| PlanStep {
            id: String::new(),
            content: content.into(),
            status: StepStatus::Pending,
            chain: None,
            step: 1,
            action: Some("sqli_testing".into()),
            why: String::new(),
        };
        plan.merge_round(round.clone(), vec![step("confirm the difference")], &[]);
        plan.merge_round(round, vec![step("CONFIRM THE DIFFERENCE")], &[]);
        assert_eq!(plan.steps.len(), 1);
    }

    /// A plan step that **names** a primitive keeps that primitive.
    ///
    /// The step text is free-form, and models routinely write the
    /// primitive's name into the step (`"redteam_full: run the full
    /// red-team operation set"`). Keyword scoring used to override that,
    /// because the *rest* of the sentence could contain a longer keyword
    /// match — so the plan said one thing while the engine ran another.
    /// A named primitive is the strongest signal there is.
    #[test]
    fn a_named_primitive_in_step_text_is_honoured() {
        assert_eq!(
            named_action_in_text("redteam_full: run the full red-team operation set"),
            Some("redteam_full")
        );
        assert_eq!(
            named_action_in_text("api_discovery — enumerate the REST endpoints"),
            Some("api_discovery")
        );
        assert_eq!(
            named_action_in_text("Now run cve_mapping against the collected banners"),
            Some("cve_mapping")
        );
    }

    /// The leading-token tier is the only place a plain-English primitive
    /// name is honoured, and only when it stands alone or is used as a
    /// label: a step that merely says *"finish the enumeration"* is a
    /// sentence, not a request to finish the engagement.
    #[test]
    fn a_plain_english_name_is_only_honoured_as_a_label() {
        assert_eq!(named_action_in_text("finish"), Some("finish"));
        assert_eq!(named_action_in_text("finish: wrap up the engagement"), Some("finish"));
        assert_eq!(named_action_in_text("finish the engagement"), None);
        assert_eq!(named_action_in_text("finish the enumeration"), None);
        assert_eq!(named_action_in_text("now finish"), None);
    }

    /// A step with no identifier in it binds to nothing by name — the
    /// engine falls back to keyword scoring or re-prompting.
    #[test]
    fn a_step_without_a_primitive_name_names_nothing() {
        assert_eq!(named_action_in_text("map the admin surface and check it"), None);
    }

    /// Re-merging a round must not rewrite a step's binding.
    ///
    /// The model restates its plan every round. If the merge rebound the
    /// step on the second pass, the plan's steps would silently change
    /// meaning between rounds — and the operator would read *"the plan says
    /// redteam_full"* next to *"the engine ran api_discovery"*.
    #[test]
    fn a_merged_step_keeps_its_earlier_binding() {
        let mut plan = PlanStore::new(EngagementGoal::new("test"));
        let round = PlanRound {
            round: 1,
            summary: String::new(),
            goal_met: false,
            goal_evidence: String::new(),
            intents: vec![],
            rejected: None,
        };
        let step = |content: &str, action: Option<&str>| PlanStep {
            id: String::new(),
            content: content.into(),
            status: StepStatus::Pending,
            chain: None,
            step: 1,
            action: action.map(str::to_string),
            why: String::new(),
        };
        plan.merge_round(
            round.clone(),
            vec![step("redteam_full: validate the web surface", Some("redteam_full"))],
            &[],
        );
        // The second round restates the same step but scores it onto a
        // different primitive. The recorded binding must survive.
        plan.merge_round(
            round,
            vec![step(
                "redteam_full: validate the web surface",
                Some("api_discovery"),
            )],
            &[],
        );
        assert_eq!(plan.steps.len(), 1, "the same step must not be duplicated");
        assert_eq!(
            plan.steps[0].action.as_deref(),
            Some("redteam_full"),
            "a re-merged step must keep the binding it was given"
        );
    }
}
