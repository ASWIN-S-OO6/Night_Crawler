//! Route-discovery completion proof.
//!
//! A shallow wordlist and a collection of 404s do not prove that a route
//! space is exhausted. This artifact names the work that was actually done,
//! and the engine refuses an exhaustion claim until all five parts exist and
//! are non-trivial.

use serde::{Deserialize, Serialize};

/// The smallest wordlist run that can count as a real discovery pass.
pub const MIN_DISCOVERY_WORDLIST_ENTRIES: usize = 50;

/// One real wordlist run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveryWordlistRun {
    pub wordlist: String,
    pub entries_tested: usize,
    #[serde(default)]
    pub discovered: Vec<String>,
}

/// The five-part proof of route discovery.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveryArtifact {
    pub host: String,
    pub surface: String,
    pub wordlist_run: DiscoveryWordlistRun,
    #[serde(default)]
    pub nested_paths: Vec<String>,
    #[serde(default)]
    pub parameters_tested: Vec<String>,
    #[serde(default)]
    pub method_matrix: Vec<String>,
    #[serde(default)]
    pub static_docs_js_reviewed: Vec<String>,
}

impl DiscoveryArtifact {
    /// Missing checks, in operator-readable form. An empty list means the
    /// artifact is complete.
    pub fn missing_checks(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.wordlist_run.wordlist.trim().is_empty()
            || self.wordlist_run.entries_tested < MIN_DISCOVERY_WORDLIST_ENTRIES
        {
            missing.push(format!(
                "(a) a real wordlist run with at least {} entries",
                MIN_DISCOVERY_WORDLIST_ENTRIES
            ));
        }
        if non_empty(&self.nested_paths).is_empty() {
            missing.push("(b) nested paths under discovered routes".into());
        }
        if non_empty(&self.parameters_tested).is_empty() {
            missing.push("(c) parameters actually tested".into());
        }
        if non_empty(&self.method_matrix).is_empty() {
            missing.push("(d) the HTTP method matrix".into());
        }
        if non_empty(&self.static_docs_js_reviewed).is_empty() {
            missing.push("(e) static documentation or JavaScript reviewed".into());
        }
        missing
    }

    pub fn is_complete(&self) -> bool {
        self.missing_checks().is_empty()
    }

    /// A compact factual summary, never a completion claim by itself.
    pub fn compact_summary(&self) -> String {
        format!(
            "wordlist={}({}) nested={} params={} methods={} docs_js={}",
            self.wordlist_run.wordlist.trim(),
            self.wordlist_run.entries_tested,
            non_empty(&self.nested_paths).len(),
            non_empty(&self.parameters_tested).len(),
            non_empty(&self.method_matrix).join(","),
            non_empty(&self.static_docs_js_reviewed).len()
        )
    }
}

fn non_empty(values: &[String]) -> Vec<&str> {
    values
        .iter()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .collect()
}

/// True when the text claims that routes or the attack surface are exhausted.
pub fn is_route_exhaustion_claim(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "route space exhausted",
        "route space is exhausted",
        "surface is exhausted",
        "endpoint space is exhausted",
        "routes exhausted",
        "surface exhausted",
        "endpoint space exhausted",
        "all routes are exhausted",
        "no more routes",
        "wordlist exhausted",
        "every available route was exhausted",
    ]
    .iter()
    .any(|phrase| lower.contains(phrase))
}

/// Refuse a route-exhaustion claim unless every named host has a complete
/// artifact. When no host is named, at least one complete artifact is needed.
pub fn validate_route_exhaustion_claim(
    claim: &str,
    artifacts: &[DiscoveryArtifact],
) -> Result<(), String> {
    if !is_route_exhaustion_claim(claim) {
        return Ok(());
    }
    let complete: Vec<_> = artifacts
        .iter()
        .filter(|artifact| artifact.is_complete())
        .collect();
    if complete.is_empty() {
        return Err(
            "route space cannot be declared exhausted without a complete discovery artifact: \
             a shallow 404 sweep is not exhaustive"
                .into(),
        );
    }
    let hosts = claim_hosts(claim);
    if hosts.is_empty() {
        return Ok(());
    }
    for host in hosts {
        if !complete.iter().any(|artifact| {
            artifact.host.eq_ignore_ascii_case(&host)
                || artifact.surface.to_ascii_lowercase().contains(&host)
        }) {
            return Err(format!(
                "route space cannot be declared exhausted for {}: its five-part discovery artifact is missing or incomplete",
                host
            ));
        }
    }
    Ok(())
}

/// Extract the URL hosts named by a claim. Bare domains are intentionally not
/// guessed: a claim with no parseable host is evaluated conservatively.
fn claim_hosts(claim: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in claim.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| {
            matches!(
                c,
                '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\'' | ',' | ';' | '.'
            )
        });
        let candidate = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_string()
        } else {
            continue;
        };
        if let Ok(url) = reqwest::Url::parse(&candidate) {
            if let Some(host) = url.host_str() {
                let host = host.trim_end_matches('.').to_ascii_lowercase();
                if !out.contains(&host) {
                    out.push(host);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete() -> DiscoveryArtifact {
        DiscoveryArtifact {
            host: "example.test".into(),
            surface: "https://example.test/api".into(),
            wordlist_run: DiscoveryWordlistRun {
                wordlist: "api.txt".into(),
                entries_tested: 120,
                discovered: vec!["/api/users".into()],
            },
            nested_paths: vec!["/api/users/42".into()],
            parameters_tested: vec!["id".into(), "org".into()],
            method_matrix: vec!["GET".into(), "POST".into(), "OPTIONS".into()],
            static_docs_js_reviewed: vec!["/app.js".into(), "/openapi.json".into()],
        }
    }

    #[test]
    fn a_complete_artifact_allows_the_claim() {
        let artifact = complete();
        assert!(artifact.is_complete());
        assert!(validate_route_exhaustion_claim(
            "the route space is exhausted for https://example.test",
            &[artifact]
        )
        .is_ok());
    }

    #[test]
    fn a_shallow_wordlist_is_not_exhaustion() {
        let mut artifact = complete();
        artifact.wordlist_run.entries_tested = 12;
        artifact.nested_paths.clear();
        let error = validate_route_exhaustion_claim(
            "route space exhausted for https://example.test",
            &[artifact],
        )
        .unwrap_err();
        assert!(error.contains("cannot be declared exhausted"));
    }

    #[test]
    fn one_host_cannot_borrow_another_hosts_artifact() {
        let error = validate_route_exhaustion_claim(
            "route space exhausted for https://other.test",
            &[complete()],
        )
        .unwrap_err();
        assert!(error.contains("other.test"));
    }

    #[test]
    fn a_goal_that_is_not_about_exhaustion_is_unaffected() {
        assert!(validate_route_exhaustion_claim("a finding was confirmed", &[]).is_ok());
    }
}
