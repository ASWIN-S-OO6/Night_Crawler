//! Specialist sub-agents the planner can create.
//!
//! The doctrine requires the planner to be the **sole intent generator**
//! and to decide what the next move is. It does not require every move to
//! be executed by the same worker: a large surface often has several
//! fundamentally different questions ("is the search parameter
//! injectable?", "does the REST surface expose an unauthenticated
//! object?", "does the TLS configuration leak anything?"), and answering
//! them one at a time in a single context loses the specialisation.
//!
//! So the planner may **propose a sub-agent**: a named specialist with a
//! role, an objective, a bounded action list and a step budget. The
//! engine then runs that specialist against the *same* rails — the same
//! scope gate, the same egress governor, the same request budget, the
//! same read-only probes. A sub-agent is not a privileged second
//! operator; it is a focused worker inside the engagement's perimeter.
//!
//! Three rules keep this honest:
//!
//! 1. **The sub-agent's vocabulary is bounded.** The planner names the
//!    primitives the specialist may use; the engine intersects that list
//!    with what is actually executable. A sub-agent cannot reach a
//!    primitive the main loop cannot reach.
//! 2. **The sub-agent's step budget is bounded.** `max_steps` is clamped
//!    to [`MAX_SUBAGENT_STEPS`], so a specialist cannot consume the whole
//!    engagement.
//! 3. **A sub-agent's work is attributed.** Every finding produced while
//!    the specialist is running is recorded against it, so the report can
//!    say *which* worker established *which* condition.

use serde::{Deserialize, Serialize};

/// The hard ceiling on a sub-agent's step budget.
///
/// The specialist is a *helper*, not a second engagement. A worker that
/// may run fifteen steps will quietly take over the run.
pub const MAX_SUBAGENT_STEPS: u32 = 5;

/// The default step budget when the planner does not state one.
pub const DEFAULT_SUBAGENT_STEPS: u32 = 3;

/// The hard ceiling on how many sub-agents one engagement may create.
///
/// Every specialist costs the AI budget, the request budget and the
/// operator's time. A planner that proposes twenty workers is not
/// planning, it is spawning.
pub const MAX_SUBAGENTS: usize = 6;

/// What the planner asked a specialist to do.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubAgentSpec {
    /// The specialist's name, as the planner chose it.
    pub name: String,
    /// What kind of specialist this is ("injection specialist", "TLS
    /// reviewer", …). The role shapes the specialist's own prompt.
    pub role: String,
    /// The question this specialist must answer.
    pub objective: String,
    /// The primitives the specialist may use.
    pub actions: Vec<String>,
    /// How many actions the specialist may take.
    pub max_steps: u32,
}

/// The lifecycle state of a sub-agent.
///
/// The serialized form is the same uppercase label the report and the TUI
/// display. The default serde form (`"Completed"`) disagreed with the
/// label (`"COMPLETED"`), so a consumer reading the JSON saw a status
/// string that appeared nowhere in the operator-facing output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SubAgentStatus {
    /// Accepted and queued, not yet started.
    Planned,
    /// Currently executing.
    Running,
    /// Finished its step budget (or concluded earlier).
    Completed,
    /// The specialist could not be run — an unusable action list, or the
    /// model could not produce a usable direction.
    Failed,
    /// Refused by the engine: duplicate name, empty vocabulary, or the
    /// per-engagement sub-agent cap.
    Rejected,
}

impl SubAgentStatus {
    /// A short human-readable label for the report and the TUI.
    pub fn label(&self) -> &'static str {
        match self {
            SubAgentStatus::Planned => "PLANNED",
            SubAgentStatus::Running => "RUNNING",
            SubAgentStatus::Completed => "COMPLETED",
            SubAgentStatus::Failed => "FAILED",
            SubAgentStatus::Rejected => "REJECTED",
        }
    }
}

/// One action a sub-agent took.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubAgentStep {
    pub order: usize,
    /// The primitive that ran.
    pub action: String,
    /// The specialist's own reason for choosing it.
    pub rationale: String,
    /// What the action produced.
    pub outcome: String,
    /// The titles of findings this action established.
    pub findings: Vec<String>,
}

/// A finding a specialist established, with the evidence that identifies it.
///
/// The title alone is **not** an identity: two different probes can
/// produce findings with the same title ("Broken Access Control —
/// missing authentication on object endpoint" from a specialist and from
/// the main suite, say). Attributing by title alone would credit one
/// finding to the wrong worker, and the report would name a specialist
/// that never established it. The evidence disambiguates: it is the exact
/// string the register holds for that finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimedFinding {
    pub title: String,
    pub evidence: String,
}

/// The record of one sub-agent's execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubAgentRun {
    pub name: String,
    pub role: String,
    pub objective: String,
    pub status: SubAgentStatus,
    /// The primitives the specialist was allowed to use, after the
    /// engine intersected the request with what is executable.
    pub actions_allowed: Vec<String>,
    /// The actions the specialist actually took.
    pub steps: Vec<SubAgentStep>,
    /// The titles of the findings attributed to this specialist.
    pub findings: Vec<String>,
    /// The findings this specialist established, with the evidence that
    /// identifies each one.
    ///
    /// This is the *attribution key*: the title list above is for display,
    /// this is what the engine matches on.
    #[serde(default)]
    pub claimed: Vec<ClaimedFinding>,
    /// The evidence the specialist produced.
    pub evidence: Vec<String>,
    /// A one-line note: why it was rejected, or why it stopped early.
    pub note: String,
}

impl SubAgentRun {
    /// A rejected run, for the report's "requested but refused" list.
    pub fn rejected(name: &str, reason: &str) -> Self {
        SubAgentRun {
            name: name.to_string(),
            role: String::new(),
            objective: String::new(),
            status: SubAgentStatus::Rejected,
            actions_allowed: Vec::new(),
            steps: Vec::new(),
            findings: Vec::new(),
            claimed: Vec::new(),
            evidence: Vec::new(),
            note: reason.to_string(),
        }
    }
}

/// Why a proposed sub-agent could not be accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecRejection {
    /// The name is empty or contains characters that are not identifier
    /// characters.
    BadName(String),
    /// A specialist with this name already exists in the engagement.
    DuplicateName(String),
    /// The requested action list contains no primitive the engine can run.
    EmptyVocabulary(String),
    /// The engagement has already created its quota of specialists.
    TooMany(String),
}

impl SpecRejection {
    /// The operator-facing explanation.
    pub fn reason(&self) -> String {
        match self {
            SpecRejection::BadName(n) => {
                format!("the sub-agent name '{}' is not a usable identifier", n)
            }
            SpecRejection::DuplicateName(n) => {
                format!("a sub-agent named '{}' already exists", n)
            }
            SpecRejection::EmptyVocabulary(n) => format!(
                "the sub-agent '{}' requested no primitive the engine can execute",
                n
            ),
            SpecRejection::TooMany(n) => format!(
                "the sub-agent '{}' was refused: this engagement already created the maximum \
                 of {} specialists",
                n, MAX_SUBAGENTS
            ),
        }
    }
}

/// Sanitise a planner-chosen sub-agent name.
///
/// The name appears in the report, in the persisted state and in the
/// operator's log. It must not be able to smuggle a newline, a path
/// separator or a control character into any of those.
pub fn sanitise_agent_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    for c in trimmed.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ' ' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    let out = out.trim().to_string();
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Validate a planner-proposed specialist against what the engine can
/// actually run.
///
/// Returns the accepted specification, or the reason it was refused.
///
/// The intersection with `available` is the important part: a specialist
/// may only use primitives the engagement can execute *right now*. The
/// planner's request is a wish; the engine's inventory is the fact.
pub fn accept_spec(
    raw_name: &str,
    role: &str,
    objective: &str,
    actions: &[String],
    max_steps: Option<u32>,
    available: &[String],
    existing_names: &[String],
    created_count: usize,
) -> Result<SubAgentSpec, SpecRejection> {
    accept_spec_against(
        raw_name,
        role,
        objective,
        actions,
        max_steps,
        available,
        existing_names,
        created_count,
    )
}

/// Accept a specialist whose vocabulary is checked against the engine's
/// **executable inventory** rather than its not-yet-run list.
///
/// The two paths differ in one way, and the difference matters. A
/// planner-requested specialist is granted only what has *not* run yet,
/// because the planner is choosing the next move and doctrine §7 says a
/// completed action is not repeated. A scenario specialist answers a
/// **different question** about the same target — the origin hunt asks
/// what the edge hides, the edge mapper asks what the edge publishes — so
/// a primitive the main loop already ran for its own reasons may still be
/// the right tool for the specialist's question.
///
/// The repeat rule still applies, and it applies where it can actually be
/// enforced: `RecursiveAgent::run_subagent()` refuses a completed action
/// at dispatch time and says so. Refusing at *acceptance* time would
/// empty a legitimate vocabulary and record a refusal that says nothing
/// true.
pub fn accept_spec_against(
    raw_name: &str,
    role: &str,
    objective: &str,
    actions: &[String],
    max_steps: Option<u32>,
    available: &[String],
    existing_names: &[String],
    created_count: usize,
) -> Result<SubAgentSpec, SpecRejection> {
    let name = sanitise_agent_name(raw_name)
        .ok_or_else(|| SpecRejection::BadName(raw_name.trim().to_string()))?;

    if existing_names
        .iter()
        .any(|n| n.eq_ignore_ascii_case(&name))
    {
        return Err(SpecRejection::DuplicateName(name));
    }

    if created_count >= MAX_SUBAGENTS {
        return Err(SpecRejection::TooMany(name));
    }

    // Intersect the requested vocabulary with what is executable, keeping
    // the planner's order and dropping duplicates.
    //
    // `finish` is excluded on purpose. It is a *control* action, not a
    // work action: only the main loop may decide that the engagement is
    // over, and only after doctrine §9's stop conditions have been checked
    // against the coverage ledger. A specialist that could name `finish`
    // would be able to end the engagement from inside a bounded worker,
    // with no stop-condition check at all.
    let mut allowed: Vec<String> = Vec::new();
    for a in actions {
        let a = a.trim();
        if a.is_empty() {
            continue;
        }
        if a == "finish" {
            continue;
        }
        if !available.iter().any(|av| av == a) {
            continue;
        }
        if !allowed.iter().any(|x| x == a) {
            allowed.push(a.to_string());
        }
    }

    if allowed.is_empty() {
        return Err(SpecRejection::EmptyVocabulary(name));
    }

    let steps = max_steps
        .unwrap_or(DEFAULT_SUBAGENT_STEPS)
        .clamp(1, MAX_SUBAGENT_STEPS);

    Ok(SubAgentSpec {
        name,
        role: role.trim().to_string(),
        objective: objective.trim().to_string(),
        actions: allowed,
        max_steps: steps,
    })
}

/// Build the specialist's own system prompt.
///
/// The specialist is a *worker*, not a second planner: it gets one
/// question, a bounded vocabulary and the doctrine's evidence standard,
/// and it is told that its job is to **establish existence**, not to
/// exploit.
pub fn specialist_system_prompt(spec: &SubAgentSpec) -> String {
    let actions = spec.actions.join(", ");
    format!(
        r#"You are a specialist sub-agent working inside an authorized security assessment.

ROLE: {role}
OBJECTIVE: {objective}

You are given ONE bounded vocabulary of executable actions:
  {actions}

Rules:
1. You may ONLY request actions from that list. Asking for anything else is rejected.
2. Your job is to answer your objective by ESTABLISHING WHETHER A CONDITION EXISTS.
   Prove existence with read-only, non-destructive probes. Never propose payload
   delivery, credential attacks, persistence, or data modification.
3. Every claim you make must cite evidence you actually observed. If the answer is
   "the condition does not exist", say exactly that — a clean negative is a result.
4. You have at most {steps} action(s). Spend them on the question, not on breadth.
5. Reply with ONLY a JSON object:
   {{"summary": "<one line on what you did and found>", "action": "<one action from the list>", "why": "<why that action answers the objective>", "done": <true when the objective is answered>}}
"#,
        role = if spec.role.is_empty() {
            "specialist investigator"
        } else {
            spec.role.as_str()
        },
        objective = if spec.objective.is_empty() {
            "establish the condition you were asked about"
        } else {
            spec.objective.as_str()
        },
        actions = actions,
        steps = spec.max_steps
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn available() -> Vec<String> {
        vec![
            "sqli_testing".into(),
            "xss_testing".into(),
            "web_dir_enum".into(),
        ]
    }

    #[test]
    fn a_spec_is_accepted_with_its_requested_vocabulary() {
        let spec = accept_spec(
            "sqli-confirmer",
            "injection specialist",
            "Prove whether /search is injectable",
            &["sqli_testing".into()],
            Some(2),
            &available(),
            &[],
            0,
        )
        .expect("must accept");
        assert_eq!(spec.name, "sqli-confirmer");
        assert_eq!(spec.actions, vec!["sqli_testing".to_string()]);
        assert_eq!(spec.max_steps, 2);
    }

    /// A specialist may only use primitives the engine can actually run.
    #[test]
    fn a_spec_cannot_reach_an_unavailable_primitive() {
        let spec = accept_spec(
            "hunter",
            "recon",
            "map the web",
            &["sqli_testing".into(), "not_a_real_action".into()],
            None,
            &available(),
            &[],
            0,
        )
        .expect("must accept");
        assert_eq!(spec.actions, vec!["sqli_testing".to_string()]);
    }

    /// A specialist is a worker, not the engagement's controller. It must
    /// not be able to end the engagement from inside its bounded vocabulary
    /// — `finish` is a control action the main loop owns, and it is only
    /// legitimate after doctrine §9's stop conditions have been checked.
    #[test]
    fn a_spec_cannot_be_granted_the_finish_control_action() {
        let mut avail = available();
        avail.push("finish".into());
        let spec = accept_spec(
            "finisher",
            "control",
            "end the engagement",
            &["finish".into(), "sqli_testing".into()],
            None,
            &avail,
            &[],
            0,
        )
        .expect("must accept");
        assert!(
            !spec.actions.iter().any(|a| a == "finish"),
            "a specialist must never hold the finish action: {:?}",
            spec.actions
        );
        assert_eq!(spec.actions, vec!["sqli_testing".to_string()]);
    }

    /// A specialist whose *only* requested primitive is `finish` has no
    /// work to do, so the spec is refused rather than granted an empty
    /// vocabulary.
    #[test]
    fn a_spec_that_asks_only_for_finish_is_refused() {
        let mut avail = available();
        avail.push("finish".into());
        let err = accept_spec(
            "finisher",
            "control",
            "end the engagement",
            &["finish".into()],
            None,
            &avail,
            &[],
            0,
        )
        .expect_err("must refuse");
        assert!(matches!(err, SpecRejection::EmptyVocabulary(_)));
    }

    #[test]
    fn a_spec_with_no_executable_action_is_refused() {
        let err = accept_spec(
            "ghost",
            "recon",
            "do impossible things",
            &["not_a_real_action".into()],
            None,
            &available(),
            &[],
            0,
        )
        .expect_err("must refuse");
        assert!(matches!(err, SpecRejection::EmptyVocabulary(_)));
    }

    #[test]
    fn a_duplicate_agent_name_is_refused() {
        let err = accept_spec(
            "sqli-confirmer",
            "injection",
            "prove it",
            &["sqli_testing".into()],
            None,
            &available(),
            &["sqli-confirmer".into()],
            0,
        )
        .expect_err("must refuse");
        assert!(matches!(err, SpecRejection::DuplicateName(_)));
    }

    #[test]
    fn the_step_budget_is_clamped() {
        let spec = accept_spec(
            "greedy",
            "recon",
            "do everything",
            &["web_dir_enum".into()],
            Some(99),
            &available(),
            &[],
            0,
        )
        .expect("must accept");
        assert_eq!(spec.max_steps, MAX_SUBAGENT_STEPS);
    }

    #[test]
    fn the_per_engagement_quota_is_enforced() {
        let err = accept_spec(
            "too-many",
            "recon",
            "map the web",
            &["web_dir_enum".into()],
            None,
            &available(),
            &[],
            MAX_SUBAGENTS,
        )
        .expect_err("must refuse");
        assert!(matches!(err, SpecRejection::TooMany(_)));
    }

    /// A planner-chosen name must not be able to smuggle a newline or a
    /// path separator into the report, the log or the persisted state.
    #[test]
    fn a_hostile_agent_name_is_sanitised() {
        let name = sanitise_agent_name("evil\n../../etc/passwd").expect("sanitised");
        assert!(!name.contains('\n'));
        assert!(!name.contains('/'));
        assert!(!name.contains(".."));
        assert!(sanitise_agent_name("").is_none());
        assert!(sanitise_agent_name("   ").is_none());
    }

    #[test]
    fn the_specialist_prompt_states_the_existence_standard() {
        let spec = SubAgentSpec {
            name: "x".into(),
            role: "injection specialist".into(),
            objective: "prove /search is injectable".into(),
            actions: vec!["sqli_testing".into()],
            max_steps: 2,
        };
        let prompt = specialist_system_prompt(&spec);
        assert!(prompt.contains("ESTABLISHING WHETHER A CONDITION EXISTS"));
        assert!(prompt.contains("sqli_testing"));
        assert!(prompt.contains("at most 2 action"));
    }
}
