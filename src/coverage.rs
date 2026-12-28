//! Coverage ledger — what was actually examined, per surface and risk class.
//!
//! Ported from ARTEX's `agent/coverage_ledger.go` and the matching
//! `db/coverage_ledger.go`. ARTEX's ledger exists to solve one specific
//! problem: *an absent finding must never be read as a clean target.* A
//! scanner that probes a login form for SQL injection and finds nothing is
//! not the same as a scanner that never looked at the login form — and the
//! report has to be able to say which one happened.
//!
//! Every entry therefore names:
//!
//! * the **surface** that was examined (a URL, endpoint, parameter, host or
//!   feature),
//! * the **risk class** it was examined for (`sqli`, `xss`, `access_control`,
//!   `enumeration`, `injection`, …),
//! * the **outcome** — one of `reported`, `no_issue_found`, `ruled_out`,
//!   `not_applicable`, `needs_follow_up`,
//! * the **evidence** (required for `no_issue_found`) and the **reason**
//!   (required for `ruled_out` and `not_applicable`).
//!
//! An entry that is missing its evidence or reason is still recorded, but it
//! is surfaced as a *gap* — exactly as in ARTEX, where a missing justification
//! is a warning, not a block.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// The risk classes the red-team suites cover.
pub mod risk_class {
    pub const SQLI: &str = "sqli";
    pub const XSS: &str = "xss";
    pub const ACCESS_CONTROL: &str = "access_control";
    pub const ENUMERATION: &str = "enumeration";
    pub const INJECTION: &str = "injection";

    /// Every risk class a web surface is expected to be covered against.
    pub fn all_web() -> Vec<&'static str> {
        vec![SQLI, XSS, ACCESS_CONTROL, ENUMERATION, INJECTION]
    }
}

/// The result of examining one surface against one risk class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageOutcome {
    /// A finding was produced on this surface.
    Reported,
    /// The class was tested and nothing was found.
    NoIssueFound,
    /// The class does not apply to this surface (and why).
    RuledOut,
    /// The class does not apply to this surface at all.
    NotApplicable,
    /// Testing was inconclusive and needs another pass.
    NeedsFollowUp,
    /// The class *would* apply to this surface, but no test was run against
    /// it at all.
    ///
    /// This is deliberately distinct from `NeedsFollowUp`: "a test ran and
    /// gave an ambiguous answer" and "no test ran" call for different
    /// operator responses, and collapsing them into one phrase tells the
    /// reader that a pass happened when none did. Both are always gaps.
    NotExercised,
}

impl CoverageOutcome {
    /// The wire / display name.
    pub fn as_str(&self) -> &'static str {
        match self {
            CoverageOutcome::Reported => "reported",
            CoverageOutcome::NoIssueFound => "no_issue_found",
            CoverageOutcome::RuledOut => "ruled_out",
            CoverageOutcome::NotApplicable => "not_applicable",
            CoverageOutcome::NeedsFollowUp => "needs_follow_up",
            CoverageOutcome::NotExercised => "not_exercised",
        }
    }

    /// Parse a wire name.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "reported" => Some(CoverageOutcome::Reported),
            "no_issue_found" | "noissuefound" => Some(CoverageOutcome::NoIssueFound),
            "ruled_out" | "ruledout" => Some(CoverageOutcome::RuledOut),
            "not_applicable" | "notapplicable" => Some(CoverageOutcome::NotApplicable),
            "needs_follow_up" | "needsfollowup" => Some(CoverageOutcome::NeedsFollowUp),
            "not_exercised" | "notexercised" => Some(CoverageOutcome::NotExercised),
            _ => None,
        }
    }

    /// Does this outcome need a reason to be explained?
    pub fn needs_reason(&self) -> bool {
        matches!(
            self,
            CoverageOutcome::RuledOut
                | CoverageOutcome::NotApplicable
                | CoverageOutcome::NeedsFollowUp
                | CoverageOutcome::NotExercised
        )
    }

    /// Does this outcome need evidence of the test?
    pub fn needs_evidence(&self) -> bool {
        matches!(self, CoverageOutcome::NoIssueFound)
    }

    /// Does this outcome close the (surface, risk class) pair?
    ///
    /// Only a positive or a reasoned negative closes it. `NeedsFollowUp` and
    /// `NotExercised` never do — an absent finding is never a clean surface.
    pub fn closes_pair(&self) -> bool {
        matches!(
            self,
            CoverageOutcome::Reported
                | CoverageOutcome::NoIssueFound
                | CoverageOutcome::RuledOut
                | CoverageOutcome::NotApplicable
        )
    }
}

/// One ledger entry: a surface examined against one risk class.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageEntry {
    /// What was examined (URL, endpoint, parameter, host or feature).
    pub surface: String,
    /// The risk class it was examined for.
    pub risk_area: String,
    /// The outcome.
    pub outcome: CoverageOutcome,
    /// Evidence that the test actually ran (required for `no_issue_found`).
    pub evidence: String,
    /// Why the outcome applies (required for `ruled_out` / `not_applicable`).
    pub reason: String,
    /// The precise tuple this observation applies to. A negative answer for
    /// one host/path/method/actor does not close the other dimensions.
    #[serde(default)]
    pub observation_scope: Option<crate::evidence::ObservationScope>,
    /// `unscoped_negative` when a negative entry carries no exact tuple.
    #[serde(default)]
    pub scope_warning: String,
    /// When the entry was recorded.
    pub timestamp: String,
}

impl CoverageEntry {
    /// Build an entry with the current timestamp.
    pub fn new(surface: &str, risk_area: &str, outcome: CoverageOutcome) -> Self {
        CoverageEntry {
            surface: surface.to_string(),
            risk_area: risk_area.to_string(),
            outcome,
            evidence: String::new(),
            reason: String::new(),
            observation_scope: None,
            scope_warning: if outcome == CoverageOutcome::NoIssueFound {
                "unscoped_negative".into()
            } else {
                String::new()
            },
            timestamp: crate::util::now_string(),
        }
    }

    /// Attach the evidence of the test.
    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = evidence.into();
        self
    }

    /// Attach the reason for the outcome.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = reason.into();
        self
    }

    /// Attach the exact observation tuple. Supplying a scope clears the
    /// unscoped-negative warning; unlisted dimensions stay open as blind spots.
    pub fn with_observation_scope(mut self, scope: crate::evidence::ObservationScope) -> Self {
        self.observation_scope = Some(scope);
        self.scope_warning.clear();
        self
    }

    /// The gap this entry opens, if it opens one.
    ///
    /// ARTEX accepts a missing evidence/reason but surfaces it as a gap —
    /// the entry is recorded, yet the surface cannot be called covered.
    ///
    /// `needs_follow_up` is *always* a gap, even with a reason attached:
    /// the reason explains why the pass was inconclusive, it does not close
    /// the gap. `not_exercised` is always a gap too — and it says so in its
    /// own words, because "a test ran and was inconclusive" and "no test
    /// ran at all" call for different operator responses.
    ///
    /// Only `reported`, `no_issue_found` (with evidence), `ruled_out` and
    /// `not_applicable` (with a reason) close a pair.
    pub fn gap_reason(&self) -> Option<String> {
        if self.outcome == CoverageOutcome::NeedsFollowUp {
            let why = if self.reason.trim().is_empty() {
                "testing was inconclusive and requires another pass".to_string()
            } else {
                format!("testing was inconclusive: {}", self.reason.trim())
            };
            return Some(format!("{} / {}: {}", self.surface, self.risk_area, why));
        }
        if self.outcome == CoverageOutcome::NotExercised {
            let why = if self.reason.trim().is_empty() {
                "the risk class was never exercised against this surface".to_string()
            } else {
                format!("not exercised: {}", self.reason.trim())
            };
            return Some(format!("{} / {}: {}", self.surface, self.risk_area, why));
        }
        if self.outcome.needs_evidence() && self.evidence.trim().is_empty() {
            return Some(format!(
                "{} / {}: outcome '{}' was recorded without evidence of the test",
                self.surface,
                self.risk_area,
                self.outcome.as_str()
            ));
        }
        if self.outcome.needs_reason() && self.reason.trim().is_empty() {
            return Some(format!(
                "{} / {}: outcome '{}' was recorded without a reason",
                self.surface,
                self.risk_area,
                self.outcome.as_str()
            ));
        }
        // Safety net: an outcome that cannot close a pair and did not match
        // one of the explicit branches above is still a gap. If a future
        // outcome is added, it becomes a gap by default rather than
        // silently closing a pair that was never examined.
        if !self.outcome.closes_pair() {
            return Some(format!(
                "{} / {}: outcome '{}' does not close this pair",
                self.surface,
                self.risk_area,
                self.outcome.as_str()
            ));
        }
        None
    }
}

/// A gap in the coverage: a risk class that was not (validly) examined.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageGap {
    pub surface: String,
    pub risk_area: String,
    pub reason: String,
}

/// The ledger itself.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub entries: Vec<CoverageEntry>,
}

impl CoverageLedger {
    /// An empty ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an entry.
    pub fn record(&mut self, entry: CoverageEntry) {
        self.entries.push(entry);
    }

    /// Record a simple outcome.
    pub fn record_outcome(
        &mut self,
        surface: &str,
        risk_area: &str,
        outcome: CoverageOutcome,
        evidence: &str,
        reason: &str,
    ) {
        let mut e = CoverageEntry::new(surface, risk_area, outcome);
        e.evidence = evidence.to_string();
        e.reason = reason.to_string();
        self.record(e);
    }

    /// The number of recorded entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing was recorded.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The risk areas that have at least one entry.
    pub fn covered_risk_areas(&self) -> HashSet<String> {
        self.entries.iter().map(|e| e.risk_area.clone()).collect()
    }

    /// The `(surface, risk_area)` pairs that have at least one entry.
    pub fn covered_pairs(&self) -> HashSet<(String, String)> {
        self.entries
            .iter()
            .map(|e| (e.surface.clone(), e.risk_area.clone()))
            .collect()
    }

    /// Entries for one risk area.
    pub fn entries_for(&self, risk_area: &str) -> Vec<&CoverageEntry> {
        self.entries
            .iter()
            .filter(|e| e.risk_area.eq_ignore_ascii_case(risk_area))
            .collect()
    }

    /// Outcome counts per outcome.
    pub fn counts(&self) -> BTreeMap<String, usize> {
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        for e in &self.entries {
            *m.entry(e.outcome.as_str().to_string()).or_insert(0) += 1;
        }
        m
    }

    /// The gaps in the ledger.
    ///
    /// A gap is:
    /// * an entry whose outcome requires evidence or a reason and has none, or
    /// * a required risk class that has no entry at all.
    pub fn gaps(&self, required: &[&str]) -> Vec<CoverageGap> {
        let mut gaps: Vec<CoverageGap> = Vec::new();

        for e in &self.entries {
            if let Some(reason) = e.gap_reason() {
                gaps.push(CoverageGap {
                    surface: e.surface.clone(),
                    risk_area: e.risk_area.clone(),
                    reason,
                });
            }
        }

        // A required risk class with no entry at all is a gap. The surface is
        // reported as "all" because the class was never examined anywhere.
        let covered = self.covered_risk_areas();
        for rc in required {
            if !covered.iter().any(|c| c.eq_ignore_ascii_case(rc)) {
                gaps.push(CoverageGap {
                    surface: "(all)".to_string(),
                    risk_area: (*rc).to_string(),
                    reason: format!("risk class '{rc}' was never examined"),
                });
            }
        }

        gaps
    }

    /// A one-line summary for the agent prompt.
    pub fn summary_line(&self) -> String {
        if self.entries.is_empty() {
            return "Coverage ledger: empty — nothing has been examined yet, so no surface may be called clean.".to_string();
        }
        let counts = self.counts();
        let parts: Vec<String> = counts.iter().map(|(k, v)| format!("{k} {v}")).collect();
        let gaps = self.gaps(&[]);
        format!(
            "Coverage ledger: {} entries ({}); gaps {}",
            self.entries.len(),
            parts.join(", "),
            gaps.len()
        )
    }

    /// A multi-line summary with the top gaps, for the report and the prompt.
    pub fn summary_block(&self, required: &[&str], max_gaps: usize) -> String {
        let mut s = self.summary_line();
        let gaps = self.gaps(required);
        if !gaps.is_empty() {
            s.push_str("\nTop gaps (agent-reported data):");
            for g in gaps.iter().take(max_gaps) {
                s.push_str(&format!("\n- {}", g.reason));
            }
            if gaps.len() > max_gaps {
                s.push_str(&format!("\n… and {} more", gaps.len() - max_gaps));
            }
        }
        s
    }

    /// Merge another ledger into this one, dropping exact duplicates.
    pub fn merge(&mut self, other: &CoverageLedger) {
        let mut seen: HashSet<(String, String, String)> = self
            .entries
            .iter()
            .map(|e| {
                (
                    e.surface.clone(),
                    e.risk_area.clone(),
                    e.outcome.as_str().to_string(),
                )
            })
            .collect();
        for e in &other.entries {
            let key = (
                e.surface.clone(),
                e.risk_area.clone(),
                e.outcome.as_str().to_string(),
            );
            if seen.insert(key) {
                self.entries.push(e.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_ledger_reports_every_required_class_as_a_gap() {
        let l = CoverageLedger::new();
        let gaps = l.gaps(&risk_class::all_web());
        assert_eq!(gaps.len(), 5);
        assert!(gaps.iter().all(|g| g.surface == "(all)"));
    }

    #[test]
    fn a_covered_class_is_not_a_gap() {
        let mut l = CoverageLedger::new();
        l.record_outcome(
            "https://t/login",
            risk_class::SQLI,
            CoverageOutcome::NoIssueFound,
            "12 differential payloads, no behavioural delta",
            "",
        );
        let gaps = l.gaps(&risk_class::all_web());
        assert!(!gaps.iter().any(|g| g.risk_area == risk_class::SQLI));
        assert_eq!(gaps.len(), 4);
    }

    #[test]
    fn no_issue_found_without_evidence_is_a_gap() {
        let mut l = CoverageLedger::new();
        l.record_outcome(
            "https://t/x",
            risk_class::XSS,
            CoverageOutcome::NoIssueFound,
            "",
            "",
        );
        let gaps = l.gaps(&[]);
        assert_eq!(gaps.len(), 1);
        assert!(gaps[0].reason.contains("without evidence"));
    }

    #[test]
    fn ruled_out_without_reason_is_a_gap() {
        let mut l = CoverageLedger::new();
        l.record_outcome(
            "https://t/static",
            risk_class::INJECTION,
            CoverageOutcome::RuledOut,
            "",
            "",
        );
        let gaps = l.gaps(&[]);
        assert_eq!(gaps.len(), 1);
        assert!(gaps[0].reason.contains("without a reason"));
    }

    #[test]
    fn needs_follow_up_is_always_a_gap() {
        let mut l = CoverageLedger::new();
        l.record_outcome(
            "https://t/x",
            risk_class::ACCESS_CONTROL,
            CoverageOutcome::NeedsFollowUp,
            "id 2 was not readable",
            "",
        );
        let gaps = l.gaps(&[]);
        assert_eq!(gaps.len(), 1);
    }

    #[test]
    fn needs_follow_up_stays_a_gap_even_with_a_reason() {
        let mut l = CoverageLedger::new();
        l.record_outcome(
            "https://t/x",
            risk_class::ACCESS_CONTROL,
            CoverageOutcome::NeedsFollowUp,
            "id 2 was not readable",
            "the identifier set was exhausted before a second object was found",
        );
        let gaps = l.gaps(&[]);
        assert_eq!(gaps.len(), 1, "an inconclusive pass must remain a gap");
        assert!(gaps[0].reason.contains("inconclusive"));
    }

    #[test]
    fn not_applicable_with_a_reason_is_not_a_gap() {
        let mut l = CoverageLedger::new();
        l.record_outcome(
            "https://t/static",
            risk_class::ACCESS_CONTROL,
            CoverageOutcome::NotApplicable,
            "",
            "surface exposes no object identifier",
        );
        assert!(l.gaps(&[]).is_empty());
    }

    /// A pair that was never exercised is always a gap — but it must say
    /// so. "testing was inconclusive" tells the operator a probe fired and
    /// gave an ambiguous answer; "not exercised" tells them no probe fired
    /// at all. The two call for different responses.
    #[test]
    fn not_exercised_is_a_gap_and_says_so() {
        let mut l = CoverageLedger::new();
        l.record_outcome(
            "https://t/x",
            risk_class::ENUMERATION,
            CoverageOutcome::NotExercised,
            "",
            "the 'enumeration' risk class was not exercised against this surface",
        );
        let gaps = l.gaps(&[]);
        assert_eq!(gaps.len(), 1, "an unexercised pair must remain a gap");
        assert!(
            gaps[0].reason.contains("not exercised"),
            "the gap must say the pair was not exercised: {}",
            gaps[0].reason
        );
        assert!(
            !gaps[0].reason.contains("inconclusive"),
            "an absent pass must not be described as an inconclusive test: {}",
            gaps[0].reason
        );
    }

    /// The outcome must survive the wire round-trip, because the ledger is
    /// persisted to JSON and read back by the next run.
    #[test]
    fn not_exercised_round_trips_through_the_wire_name() {
        let name = CoverageOutcome::NotExercised.as_str();
        assert_eq!(name, "not_exercised");
        assert_eq!(
            CoverageOutcome::parse(name),
            Some(CoverageOutcome::NotExercised)
        );
        let json = serde_json::to_string(&CoverageOutcome::NotExercised).unwrap();
        assert_eq!(json, "\"not_exercised\"");
        let back: CoverageOutcome = serde_json::from_str(&json).unwrap();
        assert_eq!(back, CoverageOutcome::NotExercised);
    }

    /// `not_exercised` and `needs_follow_up` are both always gaps; the
    /// closing outcomes are the only ones that can close a pair.
    #[test]
    fn only_positive_or_reasoned_negative_outcomes_close_a_pair() {
        assert!(CoverageOutcome::Reported.closes_pair());
        assert!(CoverageOutcome::NoIssueFound.closes_pair());
        assert!(CoverageOutcome::RuledOut.closes_pair());
        assert!(CoverageOutcome::NotApplicable.closes_pair());
        assert!(!CoverageOutcome::NeedsFollowUp.closes_pair());
        assert!(!CoverageOutcome::NotExercised.closes_pair());
    }

    #[test]
    fn summary_line_mentions_the_entry_count() {
        let mut l = CoverageLedger::new();
        l.record_outcome(
            "https://t/x",
            risk_class::SQLI,
            CoverageOutcome::Reported,
            "payload returned rows",
            "",
        );
        assert!(l.summary_line().contains("1 entries"));
        assert!(l.summary_line().contains("reported 1"));
    }

    #[test]
    fn merge_drops_duplicates() {
        let mut a = CoverageLedger::new();
        a.record_outcome("s", "sqli", CoverageOutcome::Reported, "e", "");
        let mut b = CoverageLedger::new();
        b.record_outcome("s", "sqli", CoverageOutcome::Reported, "e", "");
        b.record_outcome("s2", "xss", CoverageOutcome::Reported, "e", "");
        a.merge(&b);
        assert_eq!(a.len(), 2);
    }
}
