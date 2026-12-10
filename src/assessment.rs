//! Persistent assessment state (doctrine §30).
//!
//! A scan that only leaves a PDF behind cannot be continued. The doctrine
//! requires every engagement to leave a *resumable* trail:
//!
//! ```text
//! assessments/<assessment-id>/
//!     scope.md            — what was authorised, and on what basis
//!     state.md            — where the engagement stands right now
//!     assets.json         — the discovered attack surface
//!     hypotheses.json     — the hypothesis register
//!     findings.json       — the validated findings
//!     attack-paths.json   — the attack paths (validated and theoretical)
//!     evidence/           — one file per piece of raw evidence
//!     reports/            — the generated reports
//! ```
//!
//! The state is deliberately plain-text and JSON so it can be inspected,
//! diffed and hand-edited by an operator between runs. It is written at the
//! end of every run, and the `state.md` records what the *next* run should
//! pick up — which is what makes `CONTINUE` meaningful.

use crate::types::{AttackHypothesis, AttackPath, ReconResults, VulnFinding};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// The on-disk assessment state.
#[derive(Debug, Clone)]
pub struct AssessmentStore {
    /// The `assessments/` directory (the parent of every assessment).
    pub root: PathBuf,
    /// The assessment identifier, e.g. `example.com_20261120_143000`.
    pub id: String,
    /// `<root>/<id>`.
    pub dir: PathBuf,
}

impl AssessmentStore {
    /// Build a store rooted at `root` for the assessment `id`.
    pub fn new(root: impl Into<PathBuf>, id: &str) -> Self {
        let root = root.into();
        let id = sanitize_id(id);
        let dir = root.join(&id);
        Self { root, id, dir }
    }

    /// Build a store for a target, deriving the identifier from the target
    /// name and the start time of the run.
    pub fn for_results(root: impl Into<PathBuf>, results: &ReconResults) -> Self {
        let id = format!(
            "{}_{}",
            crate::util::safe_dir_name(&results.target.input),
            compact_timestamp(&results.meta.started_at)
        );
        Self::new(root, &id)
    }

    /// Create the directory tree. Safe to call repeatedly.
    pub fn ensure(&self) -> Result<()> {
        std::fs::create_dir_all(self.dir.join("evidence"))
            .with_context(|| format!("creating {}", self.dir.join("evidence").display()))?;
        std::fs::create_dir_all(self.dir.join("reports"))
            .with_context(|| format!("creating {}", self.dir.join("reports").display()))?;
        Ok(())
    }

    /// Write the scope document.
    pub fn write_scope(&self, md: &str) -> Result<()> {
        self.write("scope.md", md)
    }

    /// Write the engagement state document.
    pub fn write_state(&self, md: &str) -> Result<()> {
        self.write("state.md", md)
    }

    /// Write a JSON artefact.
    pub fn write_json<T: serde::Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let body = serde_json::to_string_pretty(value).context("serializing assessment artefact")?;
        self.write(name, &body)
    }

    /// Write a raw evidence file.
    pub fn write_evidence(&self, name: &str, content: &str) -> Result<()> {
        let dir = self.dir.join("evidence");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.md", sanitize_id(name)));
        std::fs::write(&path, content)
            .with_context(|| format!("writing evidence {}", path.display()))?;
        Ok(())
    }

    /// Copy a generated report into the assessment's `reports/` directory.
    pub fn copy_report(&self, name: &str, from: &Path) -> Result<Option<PathBuf>> {
        if !from.exists() {
            return Ok(None);
        }
        let dir = self.dir.join("reports");
        std::fs::create_dir_all(&dir)?;
        let dest = dir.join(name);
        std::fs::copy(from, &dest)
            .with_context(|| format!("copying report {} -> {}", from.display(), dest.display()))?;
        Ok(Some(dest))
    }

    /// Read the persisted state document, if any.
    pub fn read_state(&self) -> Option<String> {
        std::fs::read_to_string(self.dir.join("state.md")).ok()
    }

    /// Write a file at the root of the assessment directory.
    fn write(&self, name: &str, content: &str) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let path = self.dir.join(name);
        std::fs::write(&path, content)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

/// Persist the complete assessment state for a finished run.
///
/// Returns the assessment directory so the caller can report it.
pub fn persist(
    results: &ReconResults,
    out_root: &Path,
    report_dir: Option<&Path>,
) -> Result<PathBuf> {
    let store = AssessmentStore::for_results(out_root.join("assessments"), results);
    store.ensure()?;

    store.write_scope(&render_scope_md(results))?;
    store.write_state(&render_state_md(results))?;
    store.write_json("assets.json", &assets_json(results))?;
    store.write_json("hypotheses.json", &results.hypotheses)?;
    store.write_json("findings.json", &findings_json(results))?;
    store.write_json("attack-paths.json", &attack_paths_json(results))?;

    // Raw evidence: one file per finding, plus one for the coverage ledger.
    //
    // The file name is derived from the finding's *identity* (title +
    // affected asset + a content digest), not from its title alone — see
    // `evidence_name()` for why the title alone is not enough.
    for v in &results.vulns {
        store.write_evidence(&evidence_name(v), &finding_evidence_md(v))?;
    }
    if !results.coverage.is_empty() {
        store.write_evidence("coverage_ledger", &coverage_md(results))?;
    }

    if let Some(dir) = report_dir {
        let _ = store.copy_report("report.md", &dir.join("report.md"));
        let _ = store.copy_report("report.html", &dir.join("report.html"));
        let _ = store.copy_report("findings.json", &dir.join("findings.json"));
        // The CSV belongs to the same set: the assessment tree is the
        // resumable archive of the engagement, and an archive that carries
        // the HTML and the JSON but not the spreadsheet is missing half of
        // the handover.
        let _ = store.copy_report("findings.csv", &dir.join("findings.csv"));
    }

    Ok(store.dir)
}

/// The scope document.
pub fn render_scope_md(results: &ReconResults) -> String {
    let t = &results.target;
    let mut s = String::new();
    s.push_str("# Scope\n\n");
    s.push_str("## Authorised target\n\n");
    s.push_str(&format!("- **Input**: `{}`\n", t.input));
    s.push_str(&format!("- **Type**: {}\n", t.input_kind));
    s.push_str(&format!(
        "- **Resolved IP**: {}\n",
        t.ip.map(|i| i.to_string()).unwrap_or_else(|| "unresolved".into())
    ));
    s.push_str(&format!(
        "- **Hostname**: {}\n",
        t.hostname.as_deref().unwrap_or("-")
    ));
    s.push_str(&format!(
        "- **Registrable domain**: {}\n",
        t.inferred_domain.as_deref().unwrap_or("-")
    ));
    s.push_str(&format!("- **Assessment start**: {}\n", results.meta.started_at));
    s.push_str(&format!("- **Duration**: {}s\n", results.meta.duration_secs));

    s.push_str("\n## Authorisation basis\n\n");
    s.push_str(
        "The operator supplied the target and attests that it is owned by them or \
         explicitly authorised for testing. Every request issued by this engagement \
         is checked against the authorised perimeter at dial time; requests whose \
         destination (or whose redirect target) falls outside it are refused and \
         recorded below.\n",
    );

    s.push_str("\n## Safety profile\n\n");
    s.push_str("- Read-only reconnaissance and bounded, differential validation only.\n");
    s.push_str("- No destructive SQL, no credential spraying, no external SSRF pivots.\n");
    s.push_str("- A global request budget bounds every probe.\n");
    s.push_str(&format!(
        "- Egress noise profile: `{}`.\n",
        if results.egress_profile.is_empty() {
            "balanced (default)"
        } else {
            results.egress_profile.as_str()
        }
    ));

    s.push_str("\n## Out of scope\n\n");
    s.push_str("- Hosts outside the target's registrable domain.\n");
    s.push_str("- Third-party services reached through a redirect or a page link.\n");
    s.push_str("- Uncontrolled credential attacks, denial of service, data destruction.\n");

    if !results.scope_denials.is_empty() {
        s.push_str("\n## Scope enforcement — refused requests\n\n");
        s.push_str("These requests were refused by the dial-time scope gate:\n\n");
        for d in &results.scope_denials {
            s.push_str(&format!("- {}\n", d));
        }
    } else {
        s.push_str("\n## Scope enforcement\n\n");
        s.push_str("No request was refused by the scope gate during this engagement.\n");
    }
    s
}

/// The engagement-state document.
pub fn render_state_md(results: &ReconResults) -> String {
    let mut s = String::new();
    s.push_str("# Assessment state\n\n");

    s.push_str("## Objective\n\n");
    s.push_str(
        "Maximum evidence-driven coverage of the authorised attack surface, with every \
         reported finding backed by reproducible evidence and every unexamined surface \
         recorded as an explicit gap.\n",
    );

    s.push_str("\n## Completed phases\n\n");
    if results.phases.is_empty() {
        s.push_str("- (no phase records were captured)\n");
    } else {
        for (name, summary) in &results.phases {
            s.push_str(&format!(
                "- **{}** — {}\n",
                name,
                if summary.trim().is_empty() {
                    "done"
                } else {
                    summary.as_str()
                }
            ));
        }
    }

    s.push_str("\n## Current phase\n\n");
    // `state.md` is written at the end of the run, so the engagement has
    // finished by the time this document exists. Naming the last phase as
    // the *current* one left an operator resuming the engagement unable to
    // tell a completed run from one that stopped mid-phase.
    let last_phase = results.phases.last();
    match last_phase {
        Some((name, summary)) => {
            s.push_str(
                "**Complete** — the engagement finished; the artefacts below are final. \
                 The last recorded phase was:\n\n",
            );
            s.push_str(&format!(
                "- **{}** — {}\n",
                name,
                if summary.trim().is_empty() {
                    "done"
                } else {
                    summary.as_str()
                }
            ));
        }
        None => s.push_str(
            "**Complete** — the engagement finished without recording a phase.\n",
        ),
    }

    s.push_str("\n## Discovered assets\n\n");
    s.push_str(&format!("- Hosts: {}\n", results.http.len()));
    s.push_str(&format!("- Open ports: {}\n", results.ports.len()));
    s.push_str(&format!("- Subdomains: {}\n", results.subdomains.len()));
    s.push_str(&format!("- Web paths: {}\n", results.subdirs.len()));
    s.push_str(&format!("- API endpoints: {}\n", results.api_endpoints.len()));
    s.push_str(&format!("- CVE references: {}\n", results.cves.len()));

    s.push_str("\n## Important findings\n\n");
    if results.vulns.is_empty() {
        s.push_str("- No validated finding was recorded.\n");
    } else {
        for v in results.vulns.iter().take(25) {
            s.push_str(&format!(
                "- [{}] {} — {}\n",
                v.severity.label(),
                v.title,
                v.affected
            ));
        }
        if results.vulns.len() > 25 {
            s.push_str(&format!("- … and {} more\n", results.vulns.len() - 25));
        }
    }

    s.push_str("\n## Pending hypotheses\n\n");
    let pending: Vec<&AttackHypothesis> = results
        .hypotheses
        .iter()
        .filter(|h| h.status != "CONFIRMED" && h.status != "REJECTED")
        .collect();
    if pending.is_empty() {
        s.push_str("- Every derived hypothesis was either confirmed or rejected.\n");
    } else {
        for h in pending.iter().take(25) {
            s.push_str(&format!(
                "- **{}** [{} / {}] {} — {}\n",
                h.id, h.status, h.confidence, h.potential_weakness, h.target
            ));
        }
        if pending.len() > 25 {
            s.push_str(&format!("- … and {} more\n", pending.len() - 25));
        }
    }

    s.push_str("\n## Coverage gaps\n\n");
    let ledger = crate::coverage::CoverageLedger {
        entries: results.coverage.clone(),
    };
    let gaps = ledger.gaps(&crate::coverage::risk_class::all_web());
    if gaps.is_empty() {
        s.push_str(
            "- No coverage gap was recorded: every examined surface carries an explicit outcome.\n",
        );
    } else {
        for g in gaps.iter().take(40) {
            s.push_str(&format!("- {}\n", g.reason));
        }
        if gaps.len() > 40 {
            s.push_str(&format!("- … and {} more\n", gaps.len() - 40));
        }
    }

    s.push_str("\n## Last completed action\n\n");
    match results.module_log.last() {
        Some(line) => s.push_str(&format!("- {}\n", line)),
        None => s.push_str("- (no action was recorded)\n"),
    }

    // The plan the agent wrote. §30 requires the state to record where the
    // engagement stands; the plan is the engagement's own account of what
    // it intended to do and which steps are still open.
    s.push_str("\n## Agent plan\n\n");
    match &results.plan {
        None => s.push_str("- No plan was recorded (this run did not use the planner loop).\n"),
        Some(plan) => {
            s.push_str(&format!(
                "- **Goal** ({}): {}\n",
                if plan.goal.met { "met" } else { "open" },
                plan.goal.statement
            ));
            if !plan.goal.proof.is_empty() {
                s.push_str(&format!("- **Proof**: {}\n", plan.goal.proof.join("; ")));
            }
            let families = plan.route_families();
            if !families.is_empty() {
                s.push_str(&format!(
                    "- **Routes in flight**: {}\n",
                    families.into_iter().collect::<Vec<_>>().join(", ")
                ));
            }
            if plan.steps.is_empty() {
                s.push_str("- The planner recorded no steps.\n");
            } else {
                for step in &plan.steps {
                    s.push_str(&format!(
                        "- {} **{}** — {}{}\n",
                        step.status.marker(),
                        step.content,
                        step.action.as_deref().unwrap_or("(unbound)"),
                        if step.why.trim().is_empty() {
                            String::new()
                        } else {
                            format!(" — {}", step.why)
                        }
                    ));
                }
            }
            if !plan.rounds.is_empty() {
                // Rejected rounds are counted separately: a round the
                // engine refused is a fact about the engagement, and the
                // operator has to be able to see that some of the
                // planner's turns produced no work and why.
                let refused = plan
                    .rounds
                    .iter()
                    .filter(|r| r.rejected.is_some())
                    .count();
                let most_recent = plan
                    .rounds
                    .last()
                    .map(|r| match &r.rejected {
                        Some(reason) => format!("rejected — {}", reason),
                        None => r.summary.clone(),
                    })
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "(no summary)".to_string());
                s.push_str(&format!(
                    "- **Planner rounds**: {}{} (the most recent: {})\n",
                    plan.rounds.len(),
                    if refused > 0 {
                        format!(" — {} rejected", refused)
                    } else {
                        String::new()
                    },
                    most_recent
                ));
            }
        }
    }

    s.push_str("\n## Next recommended action\n\n");
    s.push_str(&next_recommended_action(results));

    s.push_str("\n## Outstanding approvals\n\n");
    s.push_str(
        "- None requested by this run. Actions that would require explicit operator \
         approval (credential attacks, lateral movement, destructive validation, \
         exploitation beyond a minimal proof) were **not** performed.\n",
    );

    s.push_str("\n## Notes\n\n");
    s.push_str(&format!(
        "- Engine: {} v{}\n",
        results.meta.tool, results.meta.version
    ));
    s.push_str(&format!(
        "- Model: {}\n",
        results
            .ai_model
            .as_deref()
            .unwrap_or("deterministic planner (no model connected)")
    ));
    s.push_str(&format!(
        "- Red-team operations: {} finding(s) across {} endpoint(s) / {} parameter(s), {} request(s) issued.\n",
        results.redteam.count(),
        results.redteam.endpoints_tested,
        results.redteam.parameters_tested,
        results.redteam.requests_issued
    ));
    s.push_str(&format!(
        "- Attack paths recorded: {}.\n",
        results.attack_paths.len()
    ));
    s
}

/// The next action the next run should pick up.
fn next_recommended_action(results: &ReconResults) -> String {
    let ledger = crate::coverage::CoverageLedger {
        entries: results.coverage.clone(),
    };
    let gaps = ledger.gaps(&crate::coverage::risk_class::all_web());
    if let Some(g) = gaps.first() {
        return format!(
            "Close the first coverage gap: **{}** — {}\n",
            g.risk_area, g.reason
        );
    }
    let pending = results
        .hypotheses
        .iter()
        .find(|h| h.status != "CONFIRMED" && h.status != "REJECTED");
    if let Some(h) = pending {
        return format!(
            "Validate hypothesis **{}**: {}. Method: {}\n",
            h.id, h.potential_weakness, h.validation_method
        );
    }
    if results.attack_paths.is_empty() && !results.vulns.is_empty() {
        return "Generate attack paths from the confirmed findings.\n".to_string();
    }
    "The engagement reached the coverage its configured budget allowed. \
     Re-run with a larger budget or a broader module selection to extend it.\n"
        .to_string()
}

/// The asset inventory.
pub fn assets_json(results: &ReconResults) -> Value {
    let hosts: Vec<Value> = results
        .http
        .iter()
        .map(|h| {
            json!({
                "url": h.url,
                "status": h.status,
                "title": h.title,
                "server": h.server,
                "powered_by": h.powered_by,
                "tls_issuer": h.tls_issuer,
                "tls_san": h.tls_san,
                "security_headers": h.security_headers,
            })
        })
        .collect();

    let ports: Vec<Value> = results
        .ports
        .iter()
        .map(|p| {
            json!({
                "port": p.port,
                "protocol": p.proto,
                "service": p.service,
                "product": p.product,
                "version": p.version,
                "open": p.open,
            })
        })
        .collect();

    let subdomains: Vec<Value> = results
        .subdomains
        .iter()
        .map(|s| json!({ "name": s.name, "source": s.source, "ips": s.ips }))
        .collect();

    let paths: Vec<Value> = results
        .subdirs
        .iter()
        .map(|d| json!({ "url": d.url, "status": d.status, "length": d.length, "title": d.title }))
        .collect();

    let apis: Vec<Value> = results
        .api_endpoints
        .iter()
        .map(|e| {
            json!({
                "url": e.url,
                "type": e.api_type,
                "method": e.method,
                "parameters": e.parameters,
                "auth_required": e.auth_required,
            })
        })
        .collect();

    json!({
        "target": {
            "input": results.target.input,
            "kind": results.target.input_kind,
            "ip": results.target.ip.map(|i| i.to_string()),
            "hostname": results.target.hostname,
            "registrable_domain": results.target.inferred_domain,
        },
        "hosts": hosts,
        "ports": ports,
        "subdomains": subdomains,
        "web_paths": paths,
        "api_endpoints": apis,
        "coverage": results.coverage,
        "scope_denials": results.scope_denials,
        "egress": {
            "profile": results.egress_profile,
            "per_host_requests": results.egress_hosts,
        },
    })
}

/// The findings register.
pub fn findings_json(results: &ReconResults) -> Value {
    let confirmed: Vec<&VulnFinding> = results
        .vulns
        .iter()
        .filter(|v| v.confidence.eq_ignore_ascii_case("CONFIRMED"))
        .collect();
    // Each finding carries the name of its raw-evidence file, so an
    // operator can navigate from the JSON register straight to the proof.
    let findings: Vec<Value> = results
        .vulns
        .iter()
        .map(|v| {
            let mut obj = serde_json::to_value(v).unwrap_or(Value::Null);
            if let Some(map) = obj.as_object_mut() {
                map.insert(
                    "evidence_file".to_string(),
                    Value::String(format!("{}.md", evidence_name(v))),
                );
            }
            obj
        })
        .collect();
    json!({
        "count": results.vulns.len(),
        "confirmed_count": confirmed.len(),
        "findings": findings,
        "red_team": results.redteam,
    })
}

/// The attack-path register.
pub fn attack_paths_json(results: &ReconResults) -> Value {
    // A path is "validated" when its confidence says the whole chain was
    // exercised; "LIKELY" and below are theoretical relationships.
    let validated: Vec<&AttackPath> = results
        .attack_paths
        .iter()
        .filter(|p| p.confidence.eq_ignore_ascii_case("CONFIRMED"))
        .collect();
    json!({
        "count": results.attack_paths.len(),
        "validated_count": validated.len(),
        "theoretical_count": results.attack_paths.len() - validated.len(),
        "paths": results.attack_paths,
    })
}

/// One evidence file per finding.
pub fn finding_evidence_md(v: &VulnFinding) -> String {
    let mut s = String::new();
    s.push_str(&format!("# {}\n\n", v.title));
    s.push_str(&format!("- **Severity**: {}\n", v.severity.label()));
    s.push_str(&format!("- **Confidence**: {}\n", v.confidence));
    s.push_str(&format!("- **Affected asset**: {}\n", v.affected));
    s.push_str(&format!("- **CVE**: {}\n", v.cve.as_deref().unwrap_or("-")));
    s.push_str(&format!(
        "- **Reference**: {}\n",
        v.reference.as_deref().unwrap_or("-")
    ));
    s.push_str(&format!(
        "- **Exploit available**: {}\n",
        v.exploit_available
            .map(|b| b.to_string())
            .unwrap_or_else(|| "unknown".into())
    ));
    s.push_str("\n## Description\n\n");
    s.push_str(&format!("{}\n\n", v.description));
    s.push_str("## Evidence\n\n");
    s.push_str("```\n");
    s.push_str(&format!("{}\n", v.evidence));
    s.push_str("```\n\n");
    s.push_str("## Next steps\n\n");
    if v.next_steps.is_empty() {
        s.push_str("- No next step was recorded for this finding.\n");
    } else {
        for step in &v.next_steps {
            s.push_str(&format!("- {}\n", step));
        }
    }
    if !v.exploit_sources.is_empty() {
        s.push_str("\n## Exploit references\n\n");
        for src in &v.exploit_sources {
            s.push_str(&format!("- {}\n", src));
        }
    }
    s
}

/// The coverage ledger, rendered for human review.
pub fn coverage_md(results: &ReconResults) -> String {
    let mut s = String::new();
    s.push_str("# Coverage ledger\n\n");
    s.push_str(
        "Each row names a surface, the risk class it was examined against, and the \
         outcome. An absent finding is never a clean surface: a row with outcome \
         `needs_follow_up` is an open gap.\n\n",
    );
    s.push_str("| Surface | Risk class | Outcome | Evidence / reason |\n");
    s.push_str("|---|---|---|---|\n");
    for e in &results.coverage {
        let detail = if !e.evidence.is_empty() {
            e.evidence.as_str()
        } else {
            e.reason.as_str()
        };
        s.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            md_cell(&e.surface),
            md_cell(&e.risk_area),
            e.outcome.as_str(),
            md_cell(detail)
        ));
    }
    s
}

/// Escape a value for a markdown table cell.
fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Make a filesystem-safe identifier.
fn sanitize_id(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    // Collapse dot runs and strip the separators from both ends, so the
    // identifier can never be `.` or `..` and can never escape the output
    // directory it is joined onto.
    let collapsed = crate::util::collapse_dots(&out);
    let trimmed = collapsed.trim_matches(|c| c == '.' || c == '_').to_string();
    if trimmed.is_empty() {
        "assessment".to_string()
    } else {
        trimmed
    }
}

/// A compact timestamp for an identifier (`2026-11-20 14:30:00` →
/// `20261120_143000`).
fn compact_timestamp(ts: &str) -> String {
    let digits: String = ts.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 14 {
        format!("{}_{}", &digits[0..8], &digits[8..14])
    } else if digits.len() >= 8 {
        digits
    } else {
        crate::util::timestamp_slug()
    }
}

/// The evidence filename for a finding.
///
/// A finding's **title is not unique**. The red-team modules legitimately
/// report the same weakness against different assets: two object endpoints
/// that both allow an unauthenticated read, two parameters that both
/// reflect unsanitised input, two hosts that expose the same
/// misconfiguration. Naming the file after the title alone therefore made
/// the second finding **overwrite** the first one's evidence, silently
/// destroying the proof for one of them — the findings register said the
/// finding existed, but its evidence was gone.
///
/// The name therefore combines three parts:
///
/// * the **title slug**, so a human can find the file by eye;
/// * the **affected-asset slug**, so two findings on the same weakness but
///   different assets are distinguishable; and
/// * a short **content digest**, so that even two findings that share a
///   title *and* an asset keep separate files.
///
/// The result is deterministic: the same finding always produces the same
/// filename, so re-running an engagement overwrites its own evidence
/// instead of accumulating near-duplicates.
pub fn evidence_name(v: &VulnFinding) -> String {
    let title = slugify_bounded(&v.title, 40);
    let asset = slugify_bounded(&v.affected, 40);
    // The NUL separator keeps the three components unambiguous: no title
    // or asset can contain one, so `("ab", "c")` and `("a", "bc")` never
    // hash to the same digest.
    let digest = short_digest(&format!(
        "{}\x00{}\x00{}",
        v.title, v.affected, v.evidence
    ));
    if asset.is_empty() {
        format!("finding_{}_{}", title, digest)
    } else {
        format!("finding_{}_{}_{}", title, asset, digest)
    }
}

/// A short, deterministic, content-derived suffix.
///
/// This is FNV-1a (64-bit) truncated to 32 bits and rendered as eight hex
/// characters. It is a **non-cryptographic** hash: it exists only to make
/// evidence filenames unique and reproducible, never to provide integrity
/// or collision-resistance guarantees for an adversary.
fn short_digest(s: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:08x}", h as u32)
}

/// A slug suitable for a filename, bounded to `max` characters.
///
/// An input that contains no alphanumeric character yields an empty string
/// rather than a placeholder — the affected-asset component must be able to
/// be absent. The caller appends a content digest, so two findings with
/// similar titles cannot collide on disk.
fn slugify_bounded(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    trimmed.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Meta, TargetInfo};

    fn target() -> TargetInfo {
        TargetInfo {
            input_kind: "domain".into(),
            input: "example.com".into(),
            ip: None,
            hostname: Some("example.com".into()),
            reverse_dns: None,
            inferred_domain: Some("example.com".into()),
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
        }
    }

    fn results() -> ReconResults {
        ReconResults {
            meta: Meta {
                schema_version: crate::types::RESULTS_SCHEMA_VERSION,
                tool: "Night Crawler".into(),
                version: "0.1.0".into(),
                target_input: "example.com".into(),
                started_at: "2026-11-20 14:30:00".into(),
                finished_at: "2026-11-20 14:35:00".into(),
                duration_secs: 300,
            },
            target: target(),
            ports: vec![],
            vulns: vec![],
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
            attack_paths: vec![],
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
            subagents: Vec::new(),
            adjudication: None,
            rejected_findings: Vec::new(),
            coverage_gaps: Vec::new(),
            completion_reason: String::new(),
        }
    }

    #[test]
    fn assessment_id_is_derived_from_target_and_start_time() {
        let r = results();
        // `root` is the `assessments/` directory itself — `persist()` is
        // what joins it onto the report root.
        let store = AssessmentStore::for_results("/tmp/nc/assessments", &r);
        assert_eq!(store.id, "example.com_20261120_143000");
        assert!(store
            .dir
            .ends_with("assessments/example.com_20261120_143000"));
    }

    #[test]
    fn persist_places_the_assessment_under_the_assessments_directory() {
        let dir = std::env::temp_dir().join(format!(
            "nc-assessment-layout-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = persist(&results(), &dir, None).unwrap();
        assert!(
            p.starts_with(&dir.join("assessments")),
            "assessment must live under <out>/assessments: {}",
            p.display()
        );
        assert!(p.ends_with("example.com_20261120_143000"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scope_document_names_the_target_and_the_refusals() {
        let mut r = results();
        r.scope_denials = vec!["scope: refusing https://evil.test/x".into()];
        let md = render_scope_md(&r);
        assert!(md.contains("example.com"));
        assert!(md.contains("evil.test"));
        assert!(md.contains("Authorisation basis"));
    }

    #[test]
    fn state_document_reports_the_coverage_gaps() {
        let mut r = results();
        r.coverage = vec![crate::coverage::CoverageEntry::new(
            "https://example.com/login",
            "sqli",
            crate::coverage::CoverageOutcome::NeedsFollowUp,
        )
        .with_reason("the 'sqli' risk class was not exercised against this surface")];
        let md = render_state_md(&r);
        assert!(md.contains("Coverage gaps"));
        assert!(md.contains("sqli"));
        assert!(md.contains("Next recommended action"));
    }

    #[test]
    fn assets_json_is_valid_and_carries_the_target() {
        let v = assets_json(&results());
        assert_eq!(v["target"]["input"], "example.com");
        assert!(v["hosts"].is_array());
    }

    #[test]
    fn persist_writes_the_full_artefact_set() {
        let dir = std::env::temp_dir().join(format!(
            "nc-assessment-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let out = dir.join("reports");
        std::fs::create_dir_all(&out).unwrap();
        let p = persist(&results(), &out, None).unwrap();
        for f in [
            "scope.md",
            "state.md",
            "assets.json",
            "hypotheses.json",
            "findings.json",
            "attack-paths.json",
        ] {
            assert!(p.join(f).exists(), "missing {f}");
        }
        assert!(p.join("evidence").is_dir());
        assert!(p.join("reports").is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The evidence-file slug must be filename-safe and bounded: the title
    /// component is capped so a long title cannot push the content digest
    /// off the end of the filesystem's name limit.
    #[test]
    fn slugify_is_filename_safe() {
        assert_eq!(
            slugify_bounded("SQL Injection - /login!", 40),
            "sql_injection_login"
        );
        assert_eq!(slugify_bounded("", 40), "");
        assert_eq!(slugify_bounded("SQL Injection - /login!", 8), "sql_inje");
    }

    /// Build a finding for the evidence-naming tests.
    fn finding(title: &str, affected: &str, evidence: &str) -> crate::types::VulnFinding {
        crate::types::VulnFinding {
            title: title.to_string(),
            severity: crate::types::Severity::High,
            confidence: "CONFIRMED".into(),
            cve: None,
            affected: affected.to_string(),
            evidence: evidence.to_string(),
            description: "test finding".into(),
            reference: None,
            exploit_available: None,
            exploit_sources: vec![],
            remediation_priority: Some(1),
            next_steps: vec!["fix it".into()],
        }
    }

    /// Two findings can share a title while referring to different assets.
    ///
    /// The red-team modules legitimately report the same weakness against
    /// several endpoints (two object endpoints that both allow an
    /// unauthenticated read, two parameters that both reflect unsanitised
    /// input). The evidence file name therefore cannot be derived from the
    /// title alone.
    #[test]
    fn evidence_names_are_unique_for_same_title_different_asset() {
        let a = finding(
            "Broken Access Control — missing authentication on object endpoint",
            "http://127.0.0.1:8766/item?id=42",
            "GET .../item?id=42 -> HTTP 200 with no session",
        );
        let b = finding(
            "Broken Access Control — missing authentication on object endpoint",
            "http://127.0.0.1:8766/profile?id=42",
            "GET .../profile?id=42 -> HTTP 200 with no session",
        );

        assert_ne!(
            evidence_name(&a),
            evidence_name(&b),
            "same title on different assets must not share an evidence file"
        );
        assert!(
            evidence_name(&a).contains("item"),
            "the asset must be visible in the file name: {}",
            evidence_name(&a)
        );
        assert!(
            evidence_name(&b).contains("profile"),
            "the asset must be visible in the file name: {}",
            evidence_name(&b)
        );
    }

    /// The same finding must always produce the same file name, so that
    /// re-running an engagement replaces its own evidence instead of
    /// accumulating near-duplicates.
    #[test]
    fn evidence_name_is_deterministic() {
        let a = finding("XSS", "http://h/page?q=1", "reflected");
        let b = finding("XSS", "http://h/page?q=1", "reflected");
        assert_eq!(evidence_name(&a), evidence_name(&b));
    }

    /// Two findings that share a title *and* an asset but differ in their
    /// evidence must still get separate files.
    #[test]
    fn evidence_names_differ_when_only_the_evidence_differs() {
        let a = finding("SQLi", "http://h/search?q=1", "payload 1 returned 5 rows");
        let b = finding("SQLi", "http://h/search?q=1", "payload 2 returned 5 rows");
        assert_ne!(evidence_name(&a), evidence_name(&b));
    }

    /// The name must stay inside sane filename limits and contain only
    /// characters that survive `sanitize_id()` unchanged.
    #[test]
    fn evidence_name_is_filename_safe_and_bounded() {
        let long_title = "A".repeat(400);
        let long_asset = format!("http://h/{}", "b".repeat(400));
        let v = finding(&long_title, &long_asset, "evidence");
        let name = evidence_name(&v);
        assert!(name.len() <= 120, "evidence name is too long: {}", name.len());
        assert!(
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'),
            "evidence name has unsafe characters: {name}"
        );
        assert_eq!(sanitize_id(&name), name);
    }

    /// Regression test for the silent evidence-loss bug: the evidence
    /// directory must contain **one file per finding**, with each file's
    /// body intact. Naming files after the title alone made the second
    /// finding overwrite the first one's evidence, so the register claimed
    /// a finding existed while its proof had been destroyed.
    #[test]
    fn persist_writes_one_evidence_file_per_finding() {
        let dir = std::env::temp_dir().join(format!(
            "nc-assessment-evidence-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut r = results();
        r.vulns = vec![
            finding(
                "Broken Access Control — missing authentication on object endpoint",
                "http://127.0.0.1:8766/item?id=42",
                "EVIDENCE-ITEM-42",
            ),
            finding(
                "Broken Access Control — missing authentication on object endpoint",
                "http://127.0.0.1:8766/profile?id=42",
                "EVIDENCE-PROFILE-42",
            ),
        ];

        let p = persist(&r, &dir, None).unwrap();
        let evidence_dir = p.join("evidence");
        let files: Vec<String> = std::fs::read_dir(&evidence_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("finding_"))
            .collect();

        assert_eq!(
            files.len(),
            2,
            "each finding needs its own evidence file, got: {files:?}"
        );

        // Both bodies must be present and intact — no overwriting.
        let bodies: Vec<String> = files
            .iter()
            .map(|f| {
                std::fs::read_to_string(evidence_dir.join(f)).unwrap_or_default()
            })
            .collect();
        assert!(
            bodies.iter().any(|b| b.contains("EVIDENCE-ITEM-42")),
            "the first finding's evidence was lost: {bodies:?}"
        );
        assert!(
            bodies.iter().any(|b| b.contains("EVIDENCE-PROFILE-42")),
            "the second finding's evidence was lost: {bodies:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The JSON register must point at the evidence file so an operator can
    /// navigate from a finding to its proof.
    #[test]
    fn findings_json_points_at_the_evidence_file() {
        let mut r = results();
        r.vulns = vec![finding("XSS", "http://h/page?q=1", "reflected")];
        let j = findings_json(&r);
        let name = j["findings"][0]["evidence_file"].as_str().unwrap();
        assert_eq!(name, format!("{}.md", evidence_name(&r.vulns[0])));
        assert!(name.starts_with("finding_"));
    }
}
