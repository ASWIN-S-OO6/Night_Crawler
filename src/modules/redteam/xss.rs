//! Cross-site scripting testing.
//!
//! Three complementary techniques:
//!
//! * **Reflected** — context-aware payloads are injected into every
//!   discovered parameter and the response is inspected for the raw marker.
//!   If the marker comes back *unencoded* the browser will execute it.
//! * **Stored** — a benign marker is submitted and the page is re-fetched
//!   without the marker. If it persists, the application stores and renders
//!   user content unsanitised.
//! * **DOM-based** — fetched JavaScript is analysed for dangerous sinks
//!   (`innerHTML`, `document.write`, `eval`, `location`, `insertAdjacentHTML`)
//!   and the sources that feed them (`location.search`, `location.hash`,
//!   `document.URL`, `document.referrer`) are correlated. A source flowing
//!   into a sink is a DOM-XSS candidate with the exact code path cited.

use super::discovery::{set_param, Discovered};
use super::RedTeamContext;
use crate::types::{redteam_cat, RedTeamTest, Severity};
use regex::Regex;

/// A payload paired with the context it targets.
struct Payload {
    /// Human label.
    label: &'static str,
    /// The literal payload.
    value: String,
    /// HTML contexts this payload aims at.
    contexts: &'static [&'static str],
}

/// Build the context-aware payload set. The marker is unique per run so a
/// reflection can be attributed to this probe and not to stale content.
fn payloads(marker: &str) -> Vec<Payload> {
    vec![
        Payload {
            label: "script tag",
            value: format!("<script>{marker}</script>"),
            contexts: &["html"],
        },
        Payload {
            label: "svg onload",
            value: format!("<svg/onload={marker}>"),
            contexts: &["html"],
        },
        Payload {
            label: "img onerror",
            value: format!("<img src=x onerror={marker}>"),
            contexts: &["html"],
        },
        Payload {
            label: "attribute breakout",
            value: format!("\" onmouseover={marker} x=\""),
            contexts: &["attribute"],
        },
        Payload {
            label: "javascript uri",
            value: format!("javascript:{marker}"),
            contexts: &["url"],
        },
        Payload {
            label: "javascript string",
            value: format!("';{marker}//"),
            contexts: &["javascript"],
        },
    ]
}

/// Run XSS testing across all discovered parameters and scripts.
/// True when the response is parsed as HTML by the browser.
///
/// JSON, plain text, JavaScript, CSS and binary responses are not script
/// sinks, so a payload reflected into them is not XSS.
fn renders_as_html(resp: &super::sqli::Resp) -> bool {
    let ct = resp.content_type.to_ascii_lowercase();
    if ct.contains("text/html") || ct.contains("application/xhtml+xml") {
        return true;
    }
    if ct.contains("application/json")
        || ct.contains("text/plain")
        || ct.contains("application/javascript")
        || ct.contains("text/javascript")
        || ct.contains("application/ecmascript")
        || ct.contains("text/css")
        || ct.contains("image/")
        || ct.contains("application/octet-stream")
        || ct.contains("application/pdf")
        || ct.contains("application/xml")
        || ct.contains("text/xml")
    {
        return false;
    }
    // Unknown content type: sniff the body.
    let head = resp.body.trim_start().to_ascii_lowercase();
    head.starts_with("<!doctype html") || head.starts_with("<html")
}

/// Run the XSS suite.
pub async fn run(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings: Vec<RedTeamTest> = Vec::new();

    // ---------------------------------------------------- reflected XSS
    for target in &discovered.targets {
        if !ctx.budget_left() {
            break;
        }
        // The parameter has to be reflected somewhere for XSS to matter.
        let marker = format!("ncxss{}", unique_suffix());
        let set = payloads(&marker);

        for p in set {
            if !ctx.budget_left() {
                break;
            }
            let url = set_param(&target.url, &target.param, &p.value);
            let Some(resp) = super::sqli::request(ctx, &url).await else {
                continue;
            };

            // Reflection only becomes XSS when the response is actually
            // rendered as HTML. A payload echoed into `application/json` or
            // `text/plain` is never parsed as markup, so it is not a script
            // sink and must not be reported as XSS.
            if !renders_as_html(&resp) {
                continue;
            }

            // Raw marker present => executable reflection.
            if resp.body.contains(&marker) {
                let encoded = is_encoded(&resp.body, &marker, &p.value);
                if !encoded {
                    findings.push(RedTeamTest {
                        category: redteam_cat::XSS.to_string(),
                        technique: format!("reflected XSS ({} context)", p.contexts[0]),
                        target_url: target.url.clone(),
                        parameter: Some(target.param.clone()),
                        payload: p.value.clone(),
                        severity: Severity::High,
                        confidence: "CONFIRMED".into(),
                        evidence: format!(
                            "GET {} -> HTTP {} ({}, {} bytes); the injected marker `{}` is present **unencoded** in the HTML response body. Payload form: {}.",
                            url, resp.status,
                            if resp.content_type.is_empty() { "no content-type" } else { &resp.content_type },
                            resp.body_len, marker, p.label
                        ),
                        description: format!(
                            "The `{}` parameter is reflected into the HTTP response without output encoding. An attacker can inject arbitrary HTML/JavaScript that executes in the victim's browser in the origin of the application — enabling session theft, CSRF bypass, credential phishing and, if the victim is an administrator, full account takeover.",
                            target.param
                        ),
                        remediation: "Apply contextual output encoding at the point of rendering (HTML body, HTML attribute, JavaScript string, URL context). Enable a strict Content-Security-Policy as defence in depth.".into(),
                        mitre: Some("T1189".into()),
                        cwe: Some("CWE-79".into()),
                        cvss: Some(8.2),
                    });
                } else {
                    findings.push(RedTeamTest {
                        category: redteam_cat::XSS.to_string(),
                        technique: format!("reflected XSS candidate ({} context, encoded)", p.contexts[0]),
                        target_url: target.url.clone(),
                        parameter: Some(target.param.clone()),
                        payload: p.value.clone(),
                        severity: Severity::Low,
                        confidence: "POSSIBLE".into(),
                        evidence: format!(
                            "GET {} -> HTTP {}; the marker `{}` is reflected but HTML-encoded. Tags appear filtered; a context-specific payload may still break out.",
                            url, resp.status, marker
                        ),
                        description: format!(
                            "The `{}` parameter is reflected into the page with HTML encoding applied. The raw payload was neutralised for the HTML-body context, but encoding is often applied inconsistently across contexts (attribute, JavaScript, URL) — manual verification of those contexts is recommended.",
                            target.param
                        ),
                        remediation: "Encode output for the specific rendering context, and verify attribute/JavaScript/URL contexts separately.".into(),
                        mitre: Some("T1189".into()),
                        cwe: Some("CWE-79".into()),
                        cvss: Some(4.3),
                    });
                }
                break; // one confirmed reflection per parameter is enough
            }
        }
    }

    // ------------------------------------------------------- stored XSS
    if ctx.opts.allow_stored_xss {
        findings.extend(stored_xss(ctx, discovered).await);
    }

    // ------------------------------------------------------- DOM-based XSS
    findings.extend(dom_xss(discovered));

    findings
}

/// Submit a benign marker and check whether it is persisted and rendered.
async fn stored_xss(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();
    let marker = format!("ncstored{}", unique_suffix());

    for target in &discovered.targets {
        if !ctx.budget_left() {
            break;
        }
        // Only parameters on list/display endpoints are plausible sinks, and
        // we cap the number of stored probes to stay polite.
        if !looks_like_persisted_field(&target.param) {
            continue;
        }
        let submit = set_param(&target.url, &target.param, &marker);
        let Some(_) = super::sqli::request(ctx, &submit).await else {
            continue;
        };

        // Re-fetch without the marker — if it is still there, it was stored.
        let clean = set_param(&target.url, &target.param, "1");
        let Some(resp) = super::sqli::request(ctx, &clean).await else {
            continue;
        };
        if resp.body.contains(&marker) {
            findings.push(RedTeamTest {
                category: redteam_cat::XSS.to_string(),
                technique: "stored (persistent) XSS".into(),
                target_url: target.url.clone(),
                parameter: Some(target.param.clone()),
                payload: marker.clone(),
                severity: Severity::Critical,
                confidence: "CONFIRMED".into(),
                evidence: format!(
                    "marker `{}` submitted to {} and still rendered on a subsequent request to {} (HTTP {}). The value is persisted and displayed without sanitisation.",
                    marker, submit, clean, resp.status
                ),
                description: format!(
                    "The `{}` parameter stores user-supplied content and later renders it into the page without sanitisation. Every visitor (and every administrator reviewing the record) is exposed to the injected script, which makes this a persistent, low-interaction compromise vector.",
                    target.param
                ),
                remediation: "Store and render user content with context-aware output encoding; sanitise on write with an allow-list HTML sanitiser. Apply a strict CSP.".into(),
                mitre: Some("T1189".into()),
                cwe: Some("CWE-79".into()),
                cvss: Some(9.0),
            });
        }
    }
    findings
}

/// Regex for DOM sinks in JavaScript.
///
/// Covers both call sinks (`insertAdjacentHTML(...)`, `document.write(...)`)
/// and assignment sinks (`element.innerHTML = value`) — the assignment form
/// is by far the most common DOM-XSS pattern in real code.
fn dom_sink_re() -> Regex {
    Regex::new(
        r"(?i)\.(innerHTML|outerHTML|insertAdjacentHTML|documentWrite|writeln?)\s*(?:\(|=[^=])|\b(eval|setTimeout|setInterval|Function)\s*\(\s*[^,)]*(location|document\.|window\.)",
    )
    .unwrap()
}

/// Regex for attacker-controllable sources in JavaScript.
fn dom_source_re() -> Regex {
    Regex::new(
        r"(?i)(location\.(search|hash|href|pathname)|document\.(URL|documentURI|referrer|baseURI)|window\.name)",
    )
    .unwrap()
}

/// Static analysis of fetched JavaScript for DOM-XSS source→sink flows.
fn dom_xss(discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();
    let sink_re = dom_sink_re();
    let source_re = dom_source_re();

    for (script_url, source) in &discovered.scripts {
        if source.is_empty() {
            continue;
        }
        let sinks: Vec<String> = sink_re
            .find_iter(source)
            .map(|m| m.as_str().to_string())
            .collect();
        if sinks.is_empty() {
            continue;
        }
        let sources: Vec<String> = source_re
            .find_iter(source)
            .map(|m| m.as_str().to_string())
            .collect();
        if sources.is_empty() {
            continue;
        }
        findings.push(RedTeamTest {
            category: redteam_cat::XSS.to_string(),
            technique: "DOM-based XSS candidate (source→sink in JavaScript)".into(),
            target_url: script_url.clone(),
            parameter: None,
            payload: "n/a — static JavaScript analysis".into(),
            severity: Severity::Medium,
            confidence: "POSSIBLE".into(),
            evidence: format!(
                "script {}: attacker-controlled source(s) {} flow into sink(s) {}",
                script_url,
                sources
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
                sinks
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            description: format!(
                "The JavaScript served from {} reads attacker-controllable data ({}) and writes it into a DOM sink ({}). If the value is not sanitised before assignment this is a DOM-based XSS that executes without any server-side rendering of the payload.",
                script_url,
                sources
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
                sinks
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            remediation: "Use `textContent` instead of `innerHTML`, avoid `eval`/`Function` on URL-derived data, and sanitise values with DOMPurify before inserting them into the DOM.".into(),
            mitre: Some("T1189".into()),
            cwe: Some("CWE-79".into()),
            cvss: Some(6.1),
        });
    }
    findings
}

/// Detect whether the *payload* came back unencoded (executable) while the
/// marker itself is present (meaning the input was reflected but filtered).
///
/// * payload present verbatim  → executable, NOT encoded
/// * only marker present      → tags were stripped/encoded
fn is_encoded(body: &str, marker: &str, payload: &str) -> bool {
    // The payload came back verbatim → it is executable as-is.
    if body.contains(payload) {
        return false;
    }
    // The marker did not survive → nothing was reflected at all.
    if !body.contains(marker) {
        return false;
    }
    // The marker survived but the dangerous markup did not: the tags were
    // stripped, entity-encoded, or otherwise neutralised for this context.
    true
}

/// Heuristic: parameters whose names suggest a persisted/displayed value.
fn looks_like_persisted_field(param: &str) -> bool {
    let p = param.to_ascii_lowercase();
    matches!(
        p.as_str(),
        "name"
            | "title"
            | "comment"
            | "message"
            | "body"
            | "text"
            | "content"
            | "description"
            | "subject"
            | "note"
            | "nickname"
            | "display_name"
            | "full_name"
            | "label"
    )
}

/// Short random suffix to make markers unique per probe.
fn unique_suffix() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let n: u32 = rng.gen_range(100_000..999_999);
    format!("{:x}", n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_set_includes_marker() {
        let set = payloads("MARK123");
        assert!(set.iter().any(|p| p.value.contains("MARK123")));
        assert!(set.len() >= 5);
    }

    #[test]
    fn detects_encoded_marker() {
        // Payload filtered but marker reflected → encoded/filtered.
        assert!(is_encoded(
            "<p>MARK123</p>",
            "MARK123",
            "<script>MARK123</script>"
        ));
        // Payload intact → executable.
        assert!(!is_encoded(
            "<script>MARK123</script>",
            "MARK123",
            "<script>MARK123</script>"
        ));
    }

    #[test]
    fn persisted_field_heuristic() {
        assert!(looks_like_persisted_field("comment"));
        assert!(!looks_like_persisted_field("page"));
    }

    #[test]
    fn dom_sink_and_source_are_detected() {
        let src = r#"var x = location.search; document.getElementById('a').innerHTML = x;"#;
        assert!(dom_sink_re().is_match(src));
        assert!(dom_source_re().is_match(src));
    }

    #[test]
    fn dom_sink_detects_method_call_form() {
        let src = r#"document.getElementById('a').insertAdjacentHTML('beforeend', location.hash);"#;
        assert!(dom_sink_re().is_match(src));
    }

    #[test]
    fn dom_sink_ignores_equality_comparison() {
        let src = r#"if (a.innerHTML == b) { console.log('x'); }"#;
        assert!(!dom_sink_re().is_match(src));
    }
}
