//! Skill execution pipeline — coordinates running multiple skills
//! against a target for a given task, prioritizing by relevance.

use super::types::{SkillCategory, SkillContext, SkillRegistry, SkillResult};
use futures::future::BoxFuture;
use std::collections::HashMap;
use std::pin::Pin;

/// Run skills in priority order for a task.
/// Returns results sorted by relevance/success.
pub async fn run_skill_pipeline(
    registry: &SkillRegistry,
    task: &str,
    target: &str,
    http_client: reqwest::Client,
) -> Vec<SkillResult> {
    let ctx = SkillContext::new(target.to_string(), task.to_string());
    let ctx = std::sync::Arc::new(ctx);

    let matching = registry.find_for_task(task, &ctx);
    let mut results = Vec::new();

    // Sort: exploitation skills first, then recon, then others
    let mut ordered: Vec<_> = matching.into_iter().collect();
    ordered.sort_by(|a, b| {
        let a_prio = match a.category() {
            SkillCategory::Exploitation => 0,
            SkillCategory::CredentialAccess => 1,
            SkillCategory::PostExploitation => 2,
            SkillCategory::Exfiltration => 3,
            SkillCategory::Reconnaissance => 4,
            _ => 5,
        };
        let b_prio = match b.category() {
            SkillCategory::Exploitation => 0,
            SkillCategory::CredentialAccess => 1,
            SkillCategory::PostExploitation => 2,
            SkillCategory::Exfiltration => 3,
            SkillCategory::Reconnaissance => 4,
            _ => 5,
        };
        a_prio.cmp(&b_prio)
    });

    for skill in ordered {
        let mut params = HashMap::new();
        params.insert("target".to_string(), target.to_string());
        let fut: BoxFuture<'_, SkillResult> = skill.execute(&params, &ctx);
        let result = fut.await;
        results.push(result);

        // Stop early if we got a critical success
        if results.last().unwrap().success {
            let output_lower = results.last().unwrap().output.to_ascii_lowercase();
            if output_lower.contains("credential") || output_lower.contains("/etc/passwd") || output_lower.contains("ssh") {
                break;
            }
        }
    }

    results
}

/// Extract extracted data from skill results into a structured format.
pub fn extract_data_from_results(results: &[SkillResult]) -> Vec<serde_json::Value> {
    let mut data = Vec::new();
    for result in results {
        if let Some(d) = &result.data {
            data.push(d.clone());
        }
    }
    data
}

/// Summarize skill results for the report.
pub fn summarize_results(results: &[SkillResult]) -> String {
    let total = results.len();
    let success = results.iter().filter(|r| r.success).count();
    let failures = total - success;

    let mut lines = Vec::new();
    lines.push(format!("Skills executed: {} ({} succeeded, {} failed)", total, success, failures));

    for result in results {
        let status = if result.success { "✔" } else { "✘" };
        lines.push(format!(
            "  [{}] {}: {}",
            status, result.skill_id, result.output
        ));
        for e in &result.evidence {
            lines.push(format!("      └─ {}", e));
        }
    }

    lines.join("\n")
}
