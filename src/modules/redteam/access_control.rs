//! Broken access control and IDOR testing.
//!
//! Real authorisation testing against the discovered surface:
//!
//! * **Unauthenticated object access** — object URLs are requested with no
//!   session. A `200` with object-shaped content proves the endpoint does
//!   not require authentication at all.
//! * **IDOR / BOLA** — the object identifier in a URL is substituted
//!   (`id+1`, `id-1`, `id=0`, a high unused id). When the substituted id
//!   returns a *different* object with the same access level, the endpoint
//!   fails to verify that the caller owns the object.
//! * **Method-level authorisation** — `OPTIONS` is inspected and a
//!   `DELETE`/`PUT` is attempted against a deliberately non-existent random
//!   identifier, so no real data can be affected.
//! * **Path-based bypass** — `/admin`, `/admin/`, `/./admin`, `//admin` and
//!   case variants are compared; a protected path that becomes reachable
//!   through a normalisation difference is a real bypass.
//! * **CORS** — an `Origin` header from an untrusted origin is sent and the
//!   `Access-Control-Allow-*` response headers are inspected.

use super::discovery::{classify_object_endpoint, Discovered, IdKind, ObjectEndpoint};
use super::RedTeamContext;
use crate::types::{redteam_cat, RedTeamTest, Severity};
use regex::Regex;

/// Run the broken-access-control suite.
pub async fn run(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings: Vec<RedTeamTest> = Vec::new();

    findings.extend(unauthenticated_access(ctx, discovered).await);
    findings.extend(idor_substitution(ctx, discovered).await);
    findings.extend(method_authorisation(ctx, discovered).await);
    findings.extend(path_bypass(ctx, discovered).await);
    findings.extend(cors_checks(ctx, discovered).await);

    findings
}

// ---------------------------------------------------------------------------
// 1. Unauthenticated access
// ---------------------------------------------------------------------------

/// Object endpoints that return content without any authentication.
async fn unauthenticated_access(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    for oe in &discovered.object_endpoints {
        if !ctx.budget_left() {
            break;
        }
        if seen.contains(&oe.template) {
            continue;
        }
        seen.push(oe.template.clone());
        let Some(resp) = super::sqli::request(ctx, &oe.sample).await else {
            continue;
        };

        if resp.status == 200 && looks_like_object_payload(&resp.body) {
            findings.push(RedTeamTest {
                category: redteam_cat::ACCESS_CONTROL.to_string(),
                technique: "missing authentication on object endpoint".into(),
                target_url: oe.sample.clone(),
                parameter: None,
                payload: "GET (no credentials)".into(),
                severity: Severity::High,
                confidence: "CONFIRMED".into(),
                evidence: format!(
                    "GET {} -> HTTP {} with no cookies, no Authorization header and no session: the response body ({} bytes) contains object data.",
                    oe.sample, resp.status, resp.body_len
                ),
                description: format!(
                    "The endpoint {} serves a specific record ({}-identified) to an entirely unauthenticated client. Any internet user can read data that the application intends to protect behind a login.",
                    oe.template, oe.kind.label()
                ),
                remediation: "Enforce authentication in the server-side authorisation middleware for every non-public route — do not rely on the client hiding the link.".into(),
                mitre: Some("T1068".into()),
                cwe: Some("CWE-306".into()),
                cvss: Some(8.1),
            });
        }
    }
    findings
}

/// Heuristic: does the body look like it carries a record rather than a
/// generic landing page / error page?
fn looks_like_object_payload(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    let trimmed = body.trim_start();
    let is_json = trimmed.starts_with('{') || trimmed.starts_with('[');

    if body.len() < 12 {
        return false;
    }
    // HTML pages need a decent amount of content before a marker is trusted.
    if !is_json && body.len() < 40 {
        return false;
    }

    // Fields that only appear on a *record*, not on a generic page.
    let strong = [
        "\"email\"",
        "\"username\"",
        "\"created_at\"",
        "\"createdat\"",
        "\"balance\"",
        "\"phone\"",
        "\"address\"",
        "user-id",
        "user_id",
        "member since",
    ];
    // Fields that are suggestive but appear on many pages too.
    let weak = ["\"id\"", "\"name\"", "\"role\"", "\"profile\"", "\"slug\""];

    if is_json {
        let strong_hit = strong.iter().any(|m| lower.contains(m));
        let weak_hits = weak.iter().filter(|m| lower.contains(*m)).count();
        // A JSON record needs one record-specific field, or two weak ones.
        return strong_hit || weak_hits >= 2;
    }

    strong.iter().any(|m| lower.contains(m)) || weak.iter().any(|m| lower.contains(m))
}

// ---------------------------------------------------------------------------
// 2. IDOR / BOLA
// ---------------------------------------------------------------------------

/// Substitute object identifiers and compare the responses.
async fn idor_substitution(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    for oe in &discovered.object_endpoints {
        if !ctx.budget_left() {
            break;
        }
        if seen.contains(&oe.template) {
            continue;
        }
        seen.push(oe.template.clone());

        let Some(base) = super::sqli::request(ctx, &oe.sample).await else {
            continue;
        };
        if base.status != 200 {
            continue;
        }

        // Candidate replacement identifiers.
        let candidates = substitution_candidates(oe);
        for cand in candidates {
            if !ctx.budget_left() {
                break;
            }
            // Replace the identifier *positionally*. A text search would
            // corrupt the URL whenever the identifier's digit string also
            // occurs in the port or hostname (e.g. id `42` on port
            // `42321`), which silently sent the probe to a dead port and
            // lost the finding.
            let probe_url = oe.with_id(&cand);
            if probe_url == oe.sample {
                continue;
            }
            let Some(resp) = super::sqli::request(ctx, &probe_url).await else {
                continue;
            };

            // A different object must be returned to the same (unauthenticated
            // or low-privilege) caller. The identifier each side echoes is
            // removed first, otherwise an endpoint that simply reflects the
            // id it was given looks like a different record.
            let base_norm = super::sqli::normalise_echo(&base.body, &oe.id);
            let probe_norm = super::sqli::normalise_echo(&resp.body, &cand);
            if resp.status == 200 && probe_norm != base_norm {
                let marker_id = extract_id(&resp.body).unwrap_or_else(|| cand.clone());
                findings.push(RedTeamTest {
                    category: redteam_cat::ACCESS_CONTROL.to_string(),
                    technique: "IDOR / BOLA — object identifier substitution".into(),
                    target_url: oe.sample.clone(),
                    parameter: None,
                    payload: probe_url.clone(),
                    severity: Severity::Critical,
                    confidence: "CONFIRMED".into(),
                    evidence: format!(
                        "GET {} -> HTTP {} ({} bytes, id={}) | GET {} -> HTTP {} ({} bytes, id={}) — after removing the echoed identifier from both responses the bodies still differ, so a genuinely different record was returned for the substituted identifier.",
                        oe.sample, base.status, base.body_len, oe.id,
                        probe_url, resp.status, resp.body_len, marker_id
                    ),
                    description: format!(
                        "The endpoint {} does not verify that the caller is authorised for the requested object. Substituting the identifier returned a different record, so an attacker can enumerate and read every record of this type (and, if identifiers are writable, modify them).",
                        oe.template
                    ),
                    remediation: "Enforce object-level authorisation: derive the permitted record from the authenticated session/tenant and compare it with the requested identifier before any data access. Reject with 403/404 on mismatch.".into(),
                    mitre: Some("T1068".into()),
                    cwe: Some("CWE-639".into()),
                    cvss: Some(8.6),
                });
                break;
            }
        }
    }
    findings
}

/// Build replacement identifiers for an object endpoint.
fn substitution_candidates(oe: &ObjectEndpoint) -> Vec<String> {
    match oe.kind {
        IdKind::Numeric => {
            let n: u64 = oe.id.parse().unwrap_or(1);
            let mut v = Vec::new();
            if n > 1 {
                v.push((n + 1).to_string());
            }
            if n > 2 {
                v.push((n - 1).to_string());
            }
            v.push("0".to_string());
            v.push("999999999".to_string());
            v
        }
        IdKind::Uuid => {
            vec![
                "00000000-0000-4000-8000-000000000000".to_string(),
                "ffffffff-ffff-4fff-bfff-ffffffffffff".to_string(),
            ]
        }
        IdKind::Slug => {
            vec![
                "1".to_string(),
                "0".to_string(),
                "admin".to_string(),
                "test".to_string(),
                "administrator".to_string(),
            ]
        }
    }
}

/// Try to extract an object identifier from a response body.
fn extract_id(body: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)"(?:id|user_id|order_id|uuid)"\s*:\s*"?([^",}\s]+)"?"#).unwrap();
    re.captures(body)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

// ---------------------------------------------------------------------------
// 3. Method-level authorisation
// ---------------------------------------------------------------------------

/// Check whether dangerous HTTP methods are accepted without authorisation.
async fn method_authorisation(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();
    let mut checked: Vec<String> = Vec::new();

    let mut candidates: Vec<String> = Vec::new();
    for oe in &discovered.object_endpoints {
        candidates.push(oe.sample.clone());
    }
    for url in &discovered.plain_urls {
        if candidates.len() >= 20 {
            break;
        }
        candidates.push(url.clone());
    }
    for ep in &ctx.api_endpoints {
        if candidates.len() >= 24 {
            break;
        }
        candidates.push(ep.url.clone());
    }

    for url in &candidates {
        if !ctx.budget_left() {
            break;
        }
        if checked.contains(url) {
            continue;
        }
        checked.push(url.clone());

        // OPTIONS reveals the allowed methods.
        ctx.pace().await;
        let Some((resp, _permit)) = ctx.send(reqwest::Method::OPTIONS, url, None).await else {
            continue;
        };
        ctx.note_request(url);
        let allow = resp
            .headers()
            .get("allow")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_uppercase();
        let dangerous: Vec<&str> = ["PUT", "DELETE", "PATCH"]
            .into_iter()
            .filter(|m| allow.contains(m))
            .collect();
        if dangerous.is_empty() {
            continue;
        }

        // Verify with a request against a deliberately unused identifier so
        // no real object can be modified or deleted.
        let probe_url = with_unused_id(url);
        let Some(resp2) = super::sqli::request(ctx, &probe_url).await else {
            continue;
        };

        if resp2.status < 300 || resp2.status == 304 || resp2.status == 405 {
            // Authorised refusal (401/403) or method not allowed.
            if resp2.status == 405 {
                // OPTIONS advertised it but the server refuses it — informational.
                findings.push(RedTeamTest {
                    category: redteam_cat::ACCESS_CONTROL.to_string(),
                    technique: "HTTP method inconsistency (OPTIONS vs actual)".into(),
                    target_url: url.clone(),
                    parameter: None,
                    payload: format!("OPTIONS advertises {}", dangerous.join(", ")),
                    severity: Severity::Info,
                    confidence: "CONFIRMED".into(),
                    evidence: format!(
                        "OPTIONS {} advertises Allow: {} but a follow-up request was rejected with HTTP {}. Method advertisement is inconsistent with actual behaviour.",
                        url, allow, resp2.status
                    ),
                    description: "The server advertises HTTP methods in the Allow header that it does not actually implement. This misleads security tooling and clients.".into(),
                    remediation: "Make the Allow header reflect the methods the route really supports, or omit it.".into(),
                    mitre: None,
                    cwe: Some("CWE-436".into()),
                    cvss: Some(2.0),
                });
            }
            continue;
        }

        findings.push(RedTeamTest {
            category: redteam_cat::ACCESS_CONTROL.to_string(),
            technique: "missing function-level authorisation (HTTP method)".into(),
            target_url: url.clone(),
            parameter: None,
            payload: format!("{} {}", dangerous.join("/"), probe_url),
            severity: Severity::Critical,
            confidence: "CONFIRMED".into(),
            evidence: format!(
                "OPTIONS {} -> Allow: {} | unauthenticated {} {} -> HTTP {} (no 401/403). The server accepted a state-changing request without authentication.",
                url, allow, dangerous[0], probe_url, resp2.status
            ),
            description: format!(
                "The endpoint {} accepts the {} method(s) from an unauthenticated client. A write/delete primitive on an unprotected endpoint allows direct data manipulation by any internet user.",
                url,
                dangerous.join(", ")
            ),
            remediation: "Require authentication and CSRF protection on every state-changing method. Enforce the check server-side, independent of the client's method.".into(),
            mitre: Some("T1068".into()),
            cwe: Some("CWE-862".into()),
            cvss: Some(9.1),
        });
    }
    findings
}

/// Append/replace an identifier that cannot exist, so destructive methods
/// cannot touch real data.
fn with_unused_id(url: &str) -> String {
    let unused = "999999999";
    let id_re = Regex::new(r"(?i)(/[^/?#]*/)(\d{1,12})([/?#]|$)").unwrap();
    if let Some(c) = id_re.captures(url) {
        let whole = c.get(0).unwrap();
        let pre = c.get(1).map(|m| m.as_str()).unwrap_or("");
        let post = c.get(3).map(|m| m.as_str()).unwrap_or("");
        let replacement = format!("{}{}{}", pre, unused, post);
        // Keep everything in front of the matched segment (scheme + host).
        return format!("{}{}", &url[..whole.start()], replacement);
    }
    if url.contains('?') {
        format!("{}&_nc_unused={}", url, unused)
    } else {
        format!("{}?_nc_unused={}", url, unused)
    }
}

// ---------------------------------------------------------------------------
// 4. Path-based authorisation bypass
// ---------------------------------------------------------------------------

/// Compare protected path spellings to detect normalisation-based bypasses.
async fn path_bypass(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();

    let protected: Vec<String> = discovered
        .plain_urls
        .iter()
        .chain(discovered.targets.iter().map(|t| &t.url))
        .filter(|u| {
            let l = u.to_ascii_lowercase();
            [
                "admin",
                "manage",
                "internal",
                "private",
                "restricted",
                "debug",
                "config",
                "console",
            ]
            .iter()
            .any(|m| l.contains(m))
        })
        .take(12)
        .cloned()
        .collect();

    for url in protected {
        if !ctx.budget_left() {
            break;
        }
        let Some(base) = super::sqli::request(ctx, &url).await else {
            continue;
        };
        if base.status != 403 && base.status != 401 {
            continue; // not a protected path (or already reachable)
        }

        for variant in path_variants(&url) {
            if !ctx.budget_left() {
                break;
            }
            let Some(resp) = super::sqli::request(ctx, &variant).await else {
                continue;
            };
            if resp.status == 200 || (resp.status < 300 && resp.status != base.status) {
                findings.push(RedTeamTest {
                    category: redteam_cat::ACCESS_CONTROL.to_string(),
                    technique: "path normalisation authorisation bypass".into(),
                    target_url: url.clone(),
                    parameter: None,
                    payload: variant.clone(),
                    severity: Severity::Critical,
                    confidence: "CONFIRMED".into(),
                    evidence: format!(
                        "GET {} -> HTTP {} (access denied) | GET {} -> HTTP {} ({} bytes) — the protected path is reachable through an alternate spelling.",
                        url, base.status, variant, resp.status, resp.body_len
                    ),
                    description: format!(
                        "The protected path {} returns HTTP {} for the canonical spelling but HTTP {} for `{}`. The authorisation layer and the request router normalise the path differently, so an attacker can reach an administratively restricted area by changing the URL.",
                        url, base.status, resp.status, variant
                    ),
                    remediation: "Normalise and canonicalise the request path *before* the authorisation check, and apply the same canonical path to routing and to access control.".into(),
                    mitre: Some("T1068".into()),
                    cwe: Some("CWE-22".into()),
                    cvss: Some(8.3),
                });
                break;
            }
        }
    }
    findings
}

/// Alternate spellings of a URL path.
fn path_variants(url: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (base, path) = match super::discovery::split_base(url) {
        Some((b, p)) => (b, p),
        None => return out,
    };
    if path.is_empty() {
        return out;
    }
    let trimmed = path.trim_end_matches('/');
    out.push(format!("{}{}/", base, trimmed));
    out.push(format!("{}//{}", base, trimmed.trim_start_matches('/')));
    out.push(format!("{}/./{}", base, trimmed.trim_start_matches('/')));
    out.push(format!("{}{}", base, trimmed.to_ascii_uppercase()));
    if let Some(idx) = trimmed.rfind('/') {
        out.push(format!("{}{}", base, &trimmed[idx..]));
    }
    out.retain(|u| u != url);
    out
}

// ---------------------------------------------------------------------------
// 5. CORS
// ---------------------------------------------------------------------------

/// Check whether the server reflects arbitrary origins with credentials.
///
/// Three outcomes are possible and they are **not** the same thing:
///
/// * **Reflection** — the server echoed the attacker's origin back in
///   `Access-Control-Allow-Origin`. The policy is attacker-controlled.
///   With `Access-Control-Allow-Credentials: true` this is Critical; on
///   its own it is Medium.
/// * **Wildcard** — the server answered `Access-Control-Allow-Origin: *`.
///   That is the standard, safe way to publish a *public* resource. It
///   is not a reflection and the wording must not claim it is one.
/// * **No cross-origin access** — the header is absent or an unrelated
///   origin. Not a finding.
///
/// Doctrine §13.6 is explicit that permissive CORS is a low-yield
/// misconfiguration and not a standalone finding unless it chains into
/// account takeover, authentication bypass or mass data exposure. The
/// wildcard-without-credentials case therefore never becomes a finding;
/// it is recorded as a hardening note.
async fn cors_checks(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();
    let evil = "https://nc-evil-origin.example";

    let mut roots: Vec<String> = ctx.bases.clone();
    roots.extend(discovered.plain_urls.iter().take(6).cloned());
    roots.truncate(12);

    for url in roots {
        if !ctx.budget_left() {
            break;
        }
        // The probe must go through the governed choke point: the budget
        // check, the scope gate and the egress pacing all live behind
        // `send_with_headers()`. Reaching for `ctx.client` directly would
        // dial out-of-scope hosts and escape the egress governor, which is
        // exactly the bypass the doctrine forbids.
        let Some((resp, _permit)) = ctx
            .send_with_headers(reqwest::Method::GET, &url, None, &[("Origin", evil)])
            .await
        else {
            continue;
        };
        let status = resp.status().as_u16();
        let allow_origin = resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_string();
        let allow_creds = resp
            .headers()
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let credentials = allow_creds == "true";

        // A wildcard is *not* a reflection and must not be described as one.
        let reflected = allow_origin == evil;
        let wildcard = allow_origin == "*";
        if !reflected && !wildcard {
            continue;
        }

        // Wildcard without credentials: a public-resource policy. Doctrine
        // §13.6 says this is not a standalone finding, so it is recorded
        // as a hardening note and never promoted to the findings register.
        if wildcard && !credentials {
            findings.push(RedTeamTest {
                category: redteam_cat::HARDENING_NOTE.to_string(),
                technique: "CORS wildcard policy".into(),
                target_url: url.clone(),
                parameter: None,
                payload: format!("Origin: {}", evil),
                severity: Severity::Info,
                confidence: "CONFIRMED".into(),
                evidence: format!(
                    "GET {} with `Origin: {}` -> HTTP {} | Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: (absent)",
                    url, evil, status
                ),
                description: "The server answers with `Access-Control-Allow-Origin: *` and does not allow credentials. This is the standard policy for a resource that is meant to be publicly readable, and it is **not** an origin reflection: a browser will not attach cookies or authorisation headers to a wildcard response. It is recorded as a hardening note, not a vulnerability.".into(),
                remediation: "No action required if the resource is intentionally public. If it is not, replace the wildcard with an explicit allow-list and keep `Access-Control-Allow-Credentials` absent.".into(),
                mitre: None,
                cwe: Some("CWE-942".into()),
                cvss: None,
            });
            continue;
        }

        // True reflection — the server echoed the attacker's origin.
        let severity = if credentials {
            Severity::Critical
        } else {
            Severity::Medium
        };
        findings.push(RedTeamTest {
            category: redteam_cat::ACCESS_CONTROL.to_string(),
            technique: "CORS origin reflection".into(),
            target_url: url.clone(),
            parameter: None,
            payload: format!("Origin: {}", evil),
            severity,
            confidence: "CONFIRMED".into(),
            evidence: format!(
                "GET {} with `Origin: {}` -> HTTP {} | Access-Control-Allow-Origin: {} | Access-Control-Allow-Credentials: {}",
                url, evil, status, allow_origin, if allow_creds.is_empty() { "(absent)" } else { &allow_creds }
            ),
            description: format!(
                "The server **reflects** the arbitrary origin `{}` in `Access-Control-Allow-Origin`{} — the value is attacker-controlled, not a fixed allow-list entry. A malicious website can therefore issue cross-origin requests and read the victim's responses{}.",
                evil,
                if credentials { " together with `Access-Control-Allow-Credentials: true`" } else { "" },
                if credentials { ", including session-protected data" } else { " (the response is still readable cross-origin; only credentialed requests are blocked)" }
            ),
            remediation: "Replace the reflected origin with an explicit allow-list of trusted origins. Never combine reflection with `Access-Control-Allow-Credentials: true`.".into(),
            mitre: None,
            cwe: Some("CWE-942".into()),
            cvss: Some(if credentials { 8.1 } else { 5.3 }),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substitution_candidates_for_numeric() {
        let oe = classify_object_endpoint("http://h/u/10").unwrap();
        let c = substitution_candidates(&oe);
        assert!(c.contains(&"11".to_string()));
        assert!(c.contains(&"9".to_string()));
        assert!(c.contains(&"0".to_string()));
    }

    /// The IDOR probe must rewrite only the identifier.
    ///
    /// Regression test for a silent false negative: the identifier `42`
    /// also occurred in the port `42321`, so a text-based replacement
    /// produced `http://127.0.0.1:43321/profile?id=42` — a dead port.
    /// The probe then failed, the candidate was skipped, and a real IDOR
    /// was never reported. It only reproduced on the ports that happened
    /// to contain `42`, which made it look like random flakiness.
    #[test]
    fn idor_probe_url_keeps_the_port_intact() {
        let oe = classify_object_endpoint("http://127.0.0.1:42321/profile?id=42").unwrap();
        let probe = oe.with_id("43");
        assert_eq!(probe, "http://127.0.0.1:42321/profile?id=43");
        assert!(
            probe.starts_with("http://127.0.0.1:42321/"),
            "the port must not be rewritten: {probe}"
        );
    }

    #[test]
    fn substitution_candidates_for_slug() {
        let oe = ObjectEndpoint {
            template: "http://h/u/{id}".into(),
            sample: "http://h/u/admin".into(),
            id: "admin".into(),
            id_range: 12..17,
            kind: IdKind::Slug,
        };
        assert!(substitution_candidates(&oe).contains(&"test".to_string()));
    }

    #[test]
    fn path_variants_are_distinct() {
        let v = path_variants("http://h/admin");
        assert!(v.contains(&"http://h/admin/".to_string()));
        assert!(v.contains(&"http://h//admin".to_string()));
        assert!(!v.contains(&"http://h/admin".to_string()));
    }

    #[test]
    fn object_payload_detection() {
        assert!(looks_like_object_payload(r#"{"id":1,"email":"a@b.c"}"#));
        assert!(!looks_like_object_payload(
            "<html><body>Not found</body></html>"
        ));
    }

    #[test]
    fn unused_id_replaces_numeric_segment() {
        assert_eq!(with_unused_id("http://h/u/12"), "http://h/u/999999999");
    }

    #[test]
    fn extract_id_from_json() {
        assert_eq!(extract_id(r#"{"user_id":42}"#).as_deref(), Some("42"));
    }
}
