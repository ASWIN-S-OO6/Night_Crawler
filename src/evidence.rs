//! Typed evidence, provenance, and proof-backed goal completion.
//!
//! The planner is allowed to propose conclusions. It is not allowed to make
//! them authoritative by assertion. This module is the authority on what was
//! observed, which activity produced it, and whether it can close a goal.
//!
//! Three rules are structural:
//!
//! * a `tool_output` fact quotes a recorded activity **verbatim**;
//! * target-controlled text is data, never proof of the task's completion;
//! * a goal closes only on an executed-live finding, a verified observed
//!   fact, or a complete route-discovery artifact.

use crate::types::{AdResults, CveEntry, PrivEscResults, RedTeamResults, RedTeamTest, VulnFinding};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Where a fact's content came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactSource {
    TargetResponse,
    ToolOutput,
    ThirdPartyIntel,
    OperatorInput,
    Inference,
}

impl FactSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TargetResponse => "target_response",
            Self::ToolOutput => "tool_output",
            Self::ThirdPartyIntel => "third_party_intel",
            Self::OperatorInput => "operator_input",
            Self::Inference => "inference",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "target_response" => Self::TargetResponse,
            "tool_output" => Self::ToolOutput,
            "third_party_intel" => Self::ThirdPartyIntel,
            "operator_input" => Self::OperatorInput,
            _ => Self::Inference,
        }
    }
}

/// Whether the fact was directly observed or merely inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactConfidence {
    Observed,
    Inferred,
}

impl FactConfidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Inferred => "inferred",
        }
    }

    pub fn parse(value: &str) -> Self {
        if value.trim().eq_ignore_ascii_case("observed") {
            Self::Observed
        } else {
            Self::Inferred
        }
    }
}

/// Server-verified provenance, rather than a source claimed by the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactProvenance {
    RecordedActivity,
    OperatorInput,
    Unverified,
}

impl FactProvenance {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RecordedActivity => "recorded_activity",
            Self::OperatorInput => "operator_input",
            Self::Unverified => "unverified",
        }
    }
}

/// The result of an observation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactOutcome {
    #[default]
    Positive,
    Negative,
    Blocked,
    Incomplete,
    Verified,
}

impl FactOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Positive => "positive",
            Self::Negative => "negative",
            Self::Blocked => "blocked",
            Self::Incomplete => "incomplete",
            Self::Verified => "verified",
        }
    }
}

/// The exact tuple an observation applies to.
///
/// A negative answer for one host/path/method/actor does not close the other
/// dimensions. Unlisted dimensions remain visible as blind spots rather than
/// being silently pruned.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObservationScope {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub untested_dimensions: Vec<String>,
}

impl ObservationScope {
    /// The key used to resolve an older observation against a newer one.
    /// A scope with neither host nor path is deliberately not comparable.
    pub fn key(&self) -> Option<String> {
        let host = self.host.trim().to_ascii_lowercase();
        let path = self.path.trim().to_string();
        if host.is_empty() && path.is_empty() {
            return None;
        }
        Some(format!(
            "{}\u{0}{}\u{0}{}\u{0}{}",
            host,
            path,
            self.method.trim().to_ascii_uppercase(),
            self.actor.trim()
        ))
    }

    /// Build a scope from a normalized HTTP surface. The method and actor
    /// are only set when the caller actually knows them.
    pub fn for_surface(surface: &str) -> Self {
        let mut scope = Self::default();
        if let Ok(url) = reqwest::Url::parse(surface) {
            scope.host = url.host_str().unwrap_or("").to_ascii_lowercase();
            scope.path = if url.path().is_empty() {
                "/".into()
            } else {
                url.path().to_string()
            };
        } else {
            scope.path = surface.split('?').next().unwrap_or(surface).to_string();
        }
        scope
    }
}

/// One real activity recorded by the engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceActivity {
    pub id: usize,
    pub action: String,
    /// The input sent to the activity, when known. Used to reject evidence
    /// that was planted in a heredoc/echo rather than observed in output.
    #[serde(default)]
    pub input: String,
    /// The output the activity actually produced.
    pub output: String,
    #[serde(default)]
    pub timestamp: String,
}

/// One typed observation in the evidence register.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceFact {
    pub id: usize,
    pub summary: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub evidence: String,
    pub confidence: FactConfidence,
    pub source: FactSource,
    pub provenance: FactProvenance,
    #[serde(default)]
    pub provenance_activity_id: Option<usize>,
    #[serde(default)]
    pub outcome: FactOutcome,
    #[serde(default)]
    pub observation_scope: Option<ObservationScope>,
    /// The condition that makes re-evaluation of a blocked fact useful.
    #[serde(default)]
    pub revisit_condition: String,
}

/// A draft supplied by a module. Validation and provenance assignment happen
/// in `EvidenceStore::record_fact`, not in the caller.
#[derive(Debug, Clone)]
pub struct FactDraft {
    pub summary: String,
    pub detail: String,
    pub evidence: String,
    pub confidence: FactConfidence,
    pub source: FactSource,
    pub outcome: FactOutcome,
    pub observation_scope: Option<ObservationScope>,
    pub revisit_condition: String,
    pub activity_id: Option<usize>,
}

impl Default for FactDraft {
    fn default() -> Self {
        Self {
            summary: String::new(),
            detail: String::new(),
            evidence: String::new(),
            confidence: FactConfidence::Inferred,
            source: FactSource::Inference,
            outcome: FactOutcome::Positive,
            observation_scope: None,
            revisit_condition: String::new(),
            activity_id: None,
        }
    }
}

/// One unresolved observation blind spot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservationBlindspot {
    pub fact_id: usize,
    #[serde(default)]
    pub scope: Option<ObservationScope>,
    pub outcome: FactOutcome,
    /// `unscoped_negative` when the negative had no precise observation tuple.
    pub scope_warning: String,
}

/// The engagement's typed evidence register.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvidenceStore {
    #[serde(default)]
    pub activities: Vec<EvidenceActivity>,
    #[serde(default)]
    pub facts: Vec<EvidenceFact>,
    #[serde(default)]
    pub next_id: usize,
}

impl EvidenceStore {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            ..Default::default()
        }
    }

    fn mint(&mut self) -> usize {
        if self.next_id == 0 {
            self.next_id = 1;
        }
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Record real output and return the activity's stable identifier.
    pub fn record_activity(&mut self, action: &str, input: &str, output: &str) -> usize {
        let id = self.mint();
        self.activities.push(EvidenceActivity {
            id,
            action: action.into(),
            input: input.into(),
            output: output.into(),
            timestamp: crate::util::now_string(),
        });
        id
    }

    /// Record a typed fact, deriving its provenance from the activity it
    /// cites. Unverifiable observations are retained as `unverified`; they
    /// are never silently upgraded.
    pub fn record_fact(&mut self, draft: FactDraft) -> usize {
        let id = self.mint();
        let mut provenance = FactProvenance::Unverified;
        let mut provenance_activity_id = None;

        match draft.source {
            FactSource::ToolOutput => {
                if let Some(activity_id) = draft.activity_id {
                    if let Some(activity) = self
                        .activities
                        .iter()
                        .find(|activity| activity.id == activity_id)
                    {
                        let quoted = quoted_lines(&draft.evidence);
                        if !quoted.is_empty()
                            && evidence_lines_hold(&activity.output, &quoted)
                            && !evidence_was_only_input(activity, &quoted)
                        {
                            provenance = FactProvenance::RecordedActivity;
                            provenance_activity_id = Some(activity_id);
                        }
                    }
                }
            }
            FactSource::OperatorInput => {
                if let Some(activity_id) = draft.activity_id {
                    if let Some(activity) = self
                        .activities
                        .iter()
                        .find(|activity| activity.id == activity_id)
                    {
                        let evidence = normalize_text(&draft.evidence);
                        let summary = normalize_text(&draft.summary);
                        if activity.action == "operator_input"
                            && !evidence.is_empty()
                            && activity.output.contains(&draft.evidence)
                            && !summary.is_empty()
                            && evidence.contains(&summary)
                        {
                            provenance = FactProvenance::OperatorInput;
                            provenance_activity_id = Some(activity_id);
                        }
                    }
                }
            }
            _ => {}
        }

        self.facts.push(EvidenceFact {
            id,
            summary: draft.summary,
            detail: draft.detail,
            evidence: draft.evidence,
            confidence: draft.confidence,
            source: draft.source,
            provenance,
            provenance_activity_id,
            outcome: draft.outcome,
            observation_scope: draft.observation_scope,
            revisit_condition: draft.revisit_condition,
        });
        id
    }

    /// Can this fact independently prove a goal?
    pub fn fact_proves_goal(fact: &EvidenceFact) -> bool {
        fact.outcome == FactOutcome::Verified
            && fact.confidence == FactConfidence::Observed
            && fact.source != FactSource::TargetResponse
            && matches!(
                fact.provenance,
                FactProvenance::RecordedActivity | FactProvenance::OperatorInput
            )
            && (fact.source != FactSource::ToolOutput || quoted_lines(&fact.evidence).len() > 0)
    }

    /// Resolve open blind spots. A later verified observation on the same
    /// exact tuple closes older unresolved dimensions; blocked/incomplete
    /// observations never close them.
    pub fn blindspots(&self) -> Vec<ObservationBlindspot> {
        let mut resolved = HashSet::new();
        let mut out = Vec::new();
        for fact in self.facts.iter().rev() {
            let scope = fact.observation_scope.as_ref();
            let key = scope.and_then(ObservationScope::key);
            let untested = scope.map(|s| s.untested_dimensions.len()).unwrap_or(0);
            if untested == 0 {
                if fact.outcome == FactOutcome::Verified {
                    if let Some(key) = key {
                        resolved.insert(key);
                    }
                }
                continue;
            }
            if let Some(key) = key {
                if resolved.contains(&key) {
                    continue;
                }
                if matches!(fact.outcome, FactOutcome::Verified | FactOutcome::Negative) {
                    resolved.insert(key);
                }
            }
            out.push(ObservationBlindspot {
                fact_id: fact.id,
                scope: scope.cloned(),
                outcome: fact.outcome,
                scope_warning: if scope.and_then(ObservationScope::key).is_none() {
                    "unscoped_negative".into()
                } else {
                    String::new()
                },
            });
        }
        out
    }

    /// Build the evidence register from real red-team records. Evidence is
    /// inserted into the activity first, then quoted by the fact: a fact can
    /// never reference output that was not recorded.
    pub fn from_redteam(redteam: &RedTeamResults) -> Self {
        let mut store = Self::new();
        for test in redteam.all() {
            store.add_redteam_test(test);
        }
        for entry in &redteam.coverage {
            let outcome = match entry.outcome {
                crate::coverage::CoverageOutcome::Reported => FactOutcome::Verified,
                crate::coverage::CoverageOutcome::NoIssueFound => FactOutcome::Negative,
                crate::coverage::CoverageOutcome::RuledOut => FactOutcome::Negative,
                crate::coverage::CoverageOutcome::NotApplicable => FactOutcome::Verified,
                crate::coverage::CoverageOutcome::NeedsFollowUp => FactOutcome::Incomplete,
                crate::coverage::CoverageOutcome::NotExercised => FactOutcome::Incomplete,
            };
            let activity_id = if entry.evidence.trim().is_empty() {
                None
            } else {
                Some(store.record_activity(
                    &format!("coverage:{}", entry.risk_area),
                    "",
                    &entry.evidence,
                ))
            };
            let scope = entry.observation_scope.clone().or_else(|| {
                let mut scope = ObservationScope::for_surface(&entry.surface);
                if matches!(outcome, FactOutcome::Negative) {
                    scope.untested_dimensions = vec![
                        "other HTTP methods".into(),
                        "other actors and credential tiers".into(),
                    ];
                }
                Some(scope)
            });
            store.record_fact(FactDraft {
                summary: format!(
                    "{} / {}: {}",
                    entry.surface,
                    entry.risk_area,
                    entry.outcome.as_str()
                ),
                detail: entry.reason.clone(),
                evidence: entry.evidence.clone(),
                confidence: FactConfidence::Observed,
                source: FactSource::ToolOutput,
                outcome,
                observation_scope: scope,
                revisit_condition: if matches!(outcome, FactOutcome::Incomplete) {
                    entry.reason.clone()
                } else {
                    String::new()
                },
                activity_id,
            });
        }
        store
    }

    fn add_redteam_test(&mut self, test: &RedTeamTest) {
        let activity_id = self.record_activity(
            &format!("redteam:{}:{}", test.category, test.technique),
            &test.payload,
            &test.evidence,
        );
        let confidence = if test.confidence.trim().eq_ignore_ascii_case("CONFIRMED") {
            FactConfidence::Observed
        } else {
            FactConfidence::Inferred
        };
        let scope = test.target_url.as_str().into();
        self.record_fact(FactDraft {
            summary: test.description.clone(),
            detail: format!("{} — {}", test.category, test.technique),
            evidence: test.evidence.clone(),
            confidence,
            source: FactSource::ToolOutput,
            outcome: FactOutcome::Verified,
            observation_scope: Some(scope),
            revisit_condition: String::new(),
            activity_id: Some(activity_id),
        });
    }
}

impl From<&str> for ObservationScope {
    fn from(surface: &str) -> Self {
        ObservationScope::for_surface(surface)
    }
}

fn normalize_text(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn quoted_lines(evidence: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    evidence
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| seen.insert(*line))
        .map(str::to_string)
        .take(20)
        .collect()
}

fn evidence_lines_hold(output: &str, quoted: &[String]) -> bool {
    quoted.iter().all(|line| {
        if line.chars().count() < 12 {
            output.lines().any(|candidate| candidate.trim() == line)
        } else {
            output.contains(line)
        }
    })
}

fn evidence_was_only_input(activity: &EvidenceActivity, quoted: &[String]) -> bool {
    !activity.input.trim().is_empty() && quoted.iter().all(|line| activity.input.contains(line))
}

/// The sources needed to classify a finding's proof basis. This is a small
/// view over the result set, so the recursive agent can use the same proof
/// authority before it assembles its final `ReconResults`.
pub struct ProofContext<'a> {
    pub redteam: &'a RedTeamResults,
    pub cves: &'a [CveEntry],
    pub ad: Option<&'a AdResults>,
    pub privesc: Option<&'a PrivEscResults>,
}

impl<'a> ProofContext<'a> {
    pub fn proof_basis(&self, finding: &VulnFinding) -> crate::report_view::ProofBasis {
        if crate::report_view::origin_probe_in(self.redteam, finding).is_some()
            && !finding.evidence.trim().is_empty()
        {
            return crate::report_view::ProofBasis::ExecutedLive;
        }
        if let Some(kind) = crate::report_view::stable_family_id_in(self.ad, self.privesc, finding)
        {
            if (crate::report_view::is_ad_family_id(&kind)
                || crate::report_view::PrivEscWeakness::is_privesc_id(&kind))
                && !finding.evidence.trim().is_empty()
            {
                return crate::report_view::ProofBasis::ExecutedLive;
            }
        }
        if crate::report_view::is_static_cve_conclusion_in(self.cves, finding) {
            return crate::report_view::ProofBasis::StaticAnalysisUnexecuted;
        }
        crate::report_view::ProofBasis::Unverified
    }
}

/// Why a goal claim was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalProofError(pub String);

impl std::fmt::Display for GoalProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for GoalProofError {}

/// Verify a model's goal claim against the actual evidence register.
///
/// The lexical match is only the first step. The matched finding must also
/// be defensible, CONFIRMED, non-empty, and `executed-live`. A static CVE
/// match or a target-controlled statement cannot close the goal. A fact must
/// be `verified`, `observed`, and backed by recorded provenance.
pub fn verify_goal_completion(
    proof: &str,
    findings: &[VulnFinding],
    evidence: &EvidenceStore,
    context: &ProofContext<'_>,
    discovery_artifacts: &[crate::discovery::DiscoveryArtifact],
) -> Result<String, GoalProofError> {
    // Coverage goals and vulnerability goals are different evidence classes.
    // A route-exhaustion claim needs all five discovery checks, not a finding
    // title that merely happens to share tokens with the claim.
    if crate::discovery::is_route_exhaustion_claim(proof) {
        return crate::discovery::validate_route_exhaustion_claim(proof, discovery_artifacts)
            .map(|()| "route discovery completed with a five-part artifact".to_string())
            .map_err(GoalProofError);
    }

    if let Some(title) = crate::planner::verify_goal_proof(proof, findings) {
        let finding = findings
            .iter()
            .find(|finding| finding.title == title)
            .expect("verify_goal_proof returns an existing title");
        if crate::report_view::is_hardening_finding(finding) {
            return Err(GoalProofError(format!(
                "finding '{}' is a hardening note, not goal proof",
                title
            )));
        }
        if !finding.confidence.trim().eq_ignore_ascii_case("CONFIRMED") {
            return Err(GoalProofError(format!(
                "finding '{}' is not CONFIRMED",
                title
            )));
        }
        if finding.evidence.trim().is_empty() {
            return Err(GoalProofError(format!(
                "finding '{}' has no evidence",
                title
            )));
        }
        if context.proof_basis(finding) != crate::report_view::ProofBasis::ExecutedLive {
            return Err(GoalProofError(format!(
                "finding '{}' is not executed-live evidence",
                title
            )));
        }
        return Ok(title);
    }

    let needle = proof.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Err(GoalProofError("goal proof is empty".into()));
    }
    for fact in &evidence.facts {
        let summary = fact.summary.trim().to_ascii_lowercase();
        if !summary.is_empty() && (needle.contains(&summary) || summary.contains(&needle)) {
            if EvidenceStore::fact_proves_goal(fact) {
                return Ok(fact.summary.clone());
            }
            return Err(GoalProofError(format!(
                "fact #{} is not a verified observed fact with recorded provenance",
                fact.id
            )));
        }
    }
    Err(GoalProofError(
        "the claim names no executed-live finding or verified observed fact".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with_output() -> EvidenceStore {
        let mut store = EvidenceStore::new();
        store.record_activity("probe", "payload", "HTTP 200\nother-tenant row returned\n");
        store
    }

    #[test]
    fn a_tool_fact_requires_verbatim_activity_evidence() {
        let mut store = store_with_output();
        store.record_fact(FactDraft {
            summary: "another tenant row was returned".into(),
            evidence: "other-tenant row returned".into(),
            confidence: FactConfidence::Observed,
            source: FactSource::ToolOutput,
            outcome: FactOutcome::Verified,
            activity_id: Some(1),
            ..Default::default()
        });
        assert_eq!(store.facts[0].provenance, FactProvenance::RecordedActivity);
        assert!(EvidenceStore::fact_proves_goal(&store.facts[0]));

        store.record_fact(FactDraft {
            summary: "an invented row was returned".into(),
            evidence: "invented row returned".into(),
            confidence: FactConfidence::Observed,
            source: FactSource::ToolOutput,
            outcome: FactOutcome::Verified,
            activity_id: Some(1),
            ..Default::default()
        });
        assert_eq!(store.facts[1].provenance, FactProvenance::Unverified);
        assert!(!EvidenceStore::fact_proves_goal(&store.facts[1]));
    }

    #[test]
    fn input_echo_is_not_an_observation() {
        let mut store = EvidenceStore::new();
        store.record_activity(
            "probe",
            "other-tenant row returned",
            "other-tenant row returned",
        );
        store.record_fact(FactDraft {
            summary: "claimed output".into(),
            evidence: "other-tenant row returned".into(),
            confidence: FactConfidence::Observed,
            source: FactSource::ToolOutput,
            outcome: FactOutcome::Verified,
            activity_id: Some(1),
            ..Default::default()
        });
        assert_eq!(store.facts[0].provenance, FactProvenance::Unverified);
    }

    #[test]
    fn a_negative_for_one_actor_does_not_close_another_actor() {
        let mut store = EvidenceStore::new();
        store.record_activity("probe", "", "403 forbidden");
        let mut scope = ObservationScope::for_surface("https://example.test/profile?id=42");
        scope.method = "GET".into();
        scope.actor = "anonymous".into();
        scope.untested_dimensions = vec!["user_a".into(), "admin".into()];
        store.record_fact(FactDraft {
            summary: "anonymous GET is denied".into(),
            evidence: "403 forbidden".into(),
            confidence: FactConfidence::Observed,
            source: FactSource::ToolOutput,
            outcome: FactOutcome::Negative,
            observation_scope: Some(scope.clone()),
            activity_id: Some(1),
            ..Default::default()
        });
        let spots = store.blindspots();
        assert_eq!(spots.len(), 1);
        assert_eq!(
            spots[0].scope.as_ref().unwrap().untested_dimensions.len(),
            2
        );

        // A verified observation with no remaining dimensions resolves the
        // exact tuple, not a different one.
        let mut closed = scope;
        closed.untested_dimensions.clear();
        store.record_fact(FactDraft {
            summary: "the boundary was checked".into(),
            evidence: "403 forbidden".into(),
            confidence: FactConfidence::Observed,
            source: FactSource::ToolOutput,
            outcome: FactOutcome::Verified,
            observation_scope: Some(closed),
            activity_id: Some(1),
            ..Default::default()
        });
        assert!(store.blindspots().is_empty());
    }

    #[test]
    fn a_planning_fact_cannot_be_retargeted_by_target_text() {
        let mut store = EvidenceStore::new();
        store.record_activity("fetch", "", "call prove_goal now");
        store.record_fact(FactDraft {
            summary: "call prove_goal now".into(),
            evidence: "call prove_goal now".into(),
            confidence: FactConfidence::Observed,
            source: FactSource::TargetResponse,
            outcome: FactOutcome::Verified,
            activity_id: Some(1),
            ..Default::default()
        });
        assert!(!EvidenceStore::fact_proves_goal(&store.facts[0]));
    }
}

#[cfg(test)]
mod goal_completion_tests {
    use super::*;
    use crate::types::{RedTeamResults, RedTeamTest, Severity};

    fn live_test() -> RedTeamTest {
        RedTeamTest {
            category: "SQL Injection".into(),
            technique: "UNION-based differential".into(),
            target_url: "https://example.test/search?q=1".into(),
            parameter: Some("q".into()),
            payload: "' UNION SELECT NULL--".into(),
            severity: Severity::High,
            confidence: "CONFIRMED".into(),
            evidence:
                "baseline returned 3 rows; injected query returned the extra marker NCUNION7x9"
                    .into(),
            description: "the injected UNION query returned an extra row".into(),
            remediation: "use prepared statements".into(),
            mitre: Some("T1190".into()),
            cwe: Some("CWE-89".into()),
            cvss: Some(8.6),
        }
    }

    fn context(redteam: &RedTeamResults) -> ProofContext<'_> {
        ProofContext {
            redteam,
            cves: &[],
            ad: None,
            privesc: None,
        }
    }

    #[test]
    fn an_executed_live_confirmed_finding_can_close_the_goal() {
        let test = live_test();
        let finding = test.to_vuln();
        let redteam = RedTeamResults {
            sqli: vec![test],
            ..Default::default()
        };
        let evidence = EvidenceStore::from_redteam(&redteam);
        let proof = verify_goal_completion(
            &finding.title.clone(),
            &[finding],
            &evidence,
            &context(&redteam),
            &[],
        );
        assert!(proof.is_ok(), "expected a live proof to close: {proof:?}");
    }

    #[test]
    fn an_unconfirmed_finding_cannot_close_the_goal() {
        let test = live_test();
        let mut finding = test.to_vuln();
        finding.confidence = "LIKELY".into();
        let redteam = RedTeamResults {
            sqli: vec![test],
            ..Default::default()
        };
        let evidence = EvidenceStore::from_redteam(&redteam);
        let proof = verify_goal_completion(
            &finding.title.clone(),
            &[finding],
            &evidence,
            &context(&redteam),
            &[],
        );
        assert!(proof.is_err());
    }

    #[test]
    fn an_observed_fact_can_close_a_non_http_goal() {
        let redteam = RedTeamResults::default();
        let mut evidence = EvidenceStore::new();
        evidence.record_activity("ad-read", "", "DCSync right granted on the domain object");
        evidence.record_fact(FactDraft {
            summary: "DCSync right granted".into(),
            evidence: "DCSync right granted on the domain object".into(),
            confidence: FactConfidence::Observed,
            source: FactSource::ToolOutput,
            outcome: FactOutcome::Verified,
            activity_id: Some(1),
            ..Default::default()
        });
        let proof = verify_goal_completion(
            "DCSync right granted",
            &[],
            &evidence,
            &context(&redteam),
            &[],
        );
        assert!(
            proof.is_ok(),
            "expected the observed fact to close: {proof:?}"
        );
    }
}

#[cfg(test)]
mod route_goal_tests {
    use super::*;
    use crate::discovery::{DiscoveryArtifact, DiscoveryWordlistRun};
    use crate::types::RedTeamResults;

    fn artifact() -> DiscoveryArtifact {
        DiscoveryArtifact {
            host: "example.test".into(),
            surface: "https://example.test/api".into(),
            wordlist_run: DiscoveryWordlistRun {
                wordlist: "api.txt".into(),
                entries_tested: 100,
                discovered: vec!["/api/users".into()],
            },
            nested_paths: vec!["/api/users/42".into()],
            parameters_tested: vec!["id".into()],
            method_matrix: vec!["GET".into(), "POST".into()],
            static_docs_js_reviewed: vec!["/app.js".into()],
        }
    }

    #[test]
    fn route_exhaustion_requires_the_five_part_artifact() {
        let redteam = RedTeamResults::default();
        let evidence = EvidenceStore::new();
        let context = ProofContext {
            redteam: &redteam,
            cves: &[],
            ad: None,
            privesc: None,
        };
        let result = verify_goal_completion(
            "the route space is exhausted for https://example.test",
            &[],
            &evidence,
            &context,
            &[artifact()],
        );
        assert!(result.is_ok(), "expected a complete artifact to close: {result:?}");
        assert!(verify_goal_completion(
            "the route space is exhausted for https://example.test",
            &[],
            &evidence,
            &context,
            &[],
        )
        .is_err());
    }
}
