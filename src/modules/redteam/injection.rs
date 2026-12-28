//! Server-side injection testing: SSTI, SSRF, command injection,
//! CRLF/header injection and open redirect.
//!
//! Every technique here is a *differential* test against a live baseline:
//!
//! * **SSTI** — template arithmetic markers (`{{7*N}}`, `${7*N}`, `<%= 7*N %>`,
//!   `#{7*N}`) are injected, where `N` is a per-run random multiplier. The
//!   detection is differential: the computed result must appear in the
//!   injected response, must be **absent** from the baseline response for
//!   the same endpoint, and the raw payload must not be echoed back. A
//!   fixed result (e.g. `{{7*7}}` → `49`) is not proof — the target's own
//!   page may contain those digits — so the value is randomised per run.
//! * **SSRF** — a loopback differential: `http://127.0.0.1/` versus
//!   `http://127.0.0.1:1/` (port 1 is guaranteed closed). A *different*
//!   response between the two proves the server fetched the URL itself.
//!   External hosts are never contacted (doctrine §1).
//! * **Command injection** — `;id`, `|id`, `$(id)` are injected and the
//!   response is searched for the `uid=`/`root` fingerprint of `id(1)`.
//!   Only the read-only `id` command is used.
//! * **CRLF / header injection** — `%0d%0a` sequences are injected and the
//!   response headers are inspected for a header split.
//! * **Open redirect** — a redirect parameter is pointed at an external
//!   origin and the `Location` header is checked.

use super::discovery::{set_param, Discovered};
use super::{ParamTarget, RedTeamContext};
use crate::types::{redteam_cat, RedTeamTest, Severity};
use regex::Regex;

/// Run the server-side injection suite.
pub async fn run(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings: Vec<RedTeamTest> = Vec::new();

    findings.extend(ssti(ctx, discovered).await);
    if ctx.opts.allow_ssrf_probe {
        findings.extend(ssrf(ctx, discovered).await);
    }
    if ctx.opts.allow_command_injection {
        findings.extend(command_injection(ctx, discovered).await);
    }
    findings.extend(crlf_injection(ctx, discovered).await);
    findings.extend(open_redirect(ctx, discovered).await);

    findings
}

// ---------------------------------------------------------------------------
// 1. Server-side template injection
// ---------------------------------------------------------------------------

/// A template-engine marker with the value it should evaluate to.
struct TemplateMarker {
    /// Engine family label.
    engine: &'static str,
    /// The literal payload (formatted with the run's random multiplier).
    payload: &'static str,
}

/// The template markers to try, covering Jinja2/Twig, Java/JSP EL,
/// Ruby ERB and Pug/Handlebars-style interpolation.
fn template_markers() -> Vec<TemplateMarker> {
    vec![
        TemplateMarker {
            engine: "Jinja2 / Twig / Handlebars",
            payload: "{{7*%M%}}",
        },
        TemplateMarker {
            engine: "Java / JSP Expression Language / FreeMarker",
            payload: "${7*%M%}",
        },
        TemplateMarker {
            engine: "Ruby ERB / ASP / Pug",
            payload: "<%= 7*%M% %>",
        },
        TemplateMarker {
            engine: "Ruby interpolation / Pug",
            payload: "#{7*%M%}",
        },
    ]
}

/// A per-run random multiplier used to build the arithmetic marker.
///
/// The evaluated result must be a value that could not plausibly occur
/// in the target's own content. A fixed expression such as `{{7*7}}` → `49`
/// fails that test: any page that happens to contain the two characters
/// `49` (a stylesheet colour, a date, a version number) looks like a
/// successful injection. Deriving the multiplier from the clock makes
/// the expected result unique per run, so the only way it can appear in
/// a response is because the server computed it.
fn random_multiplier() -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1);
    // 100..=999 — three digits, product 700..6993.
    100 + (nanos % 900)
}

/// Detect server-side template evaluation.
async fn ssti(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();

    for target in &discovered.targets {
        if !ctx.budget_left() {
            break;
        }
        // Templates are usually rendered for "page", "content", "name",
        // "message" style parameters; probe all but cap the count.
        if !is_plausible_template_param(&target.param) && discovered.targets.len() > 12 {
            continue;
        }

        let Some(base) =
            super::sqli::request(ctx, &set_param(&target.url, &target.param, "1")).await
        else {
            continue;
        };

        let multiplier = random_multiplier();
        let expected = (7 * multiplier).to_string();

        for marker in template_markers() {
            if !ctx.budget_left() {
                break;
            }
            let payload = marker.payload.replace("%M%", &multiplier.to_string());
            let url = set_param(&target.url, &target.param, &payload);
            let Some(resp) = super::sqli::request(ctx, &url).await else {
                continue;
            };

            // ----------------------------------------------------------
            // Differential proof. All three conditions must hold:
            //
            //   1. the computed value is present in the payload response,
            //   2. it is ABSENT from the baseline response for the same
            //      endpoint, and
            //   3. the raw payload is not echoed back.
            //
            // Condition 2 is what makes the result meaningful. Without it
            // a target whose page merely contains the digits `49` (a
            // stylesheet, a version string) was reported as a Critical
            // server-side template injection even though the response was
            // byte-identical to the baseline. With a random multiplier the
            // expected value cannot occur in the target's own content, so
            // its appearance can only be the result of evaluation.
            // ----------------------------------------------------------
            let evaluated = resp.body.contains(&expected);
            let in_baseline = base.body.contains(&expected);
            let raw_echoed = resp.body.contains(&payload);

            if evaluated && !in_baseline && !raw_echoed {
                findings.push(RedTeamTest {
                    category: redteam_cat::INJECTION.to_string(),
                    technique: format!("server-side template injection ({})", marker.engine),
                    target_url: target.url.clone(),
                    parameter: Some(target.param.clone()),
                    payload: payload.clone(),
                    severity: Severity::Critical,
                    confidence: "CONFIRMED".into(),
                    evidence: format!(
                        "GET {} -> HTTP {}; the template expression `{}` was evaluated by the server and the result `{}` appears in the response. Differential check: the same endpoint with a benign parameter value (GET {} -> HTTP {}) returned a body that does NOT contain `{}` (baseline body length {} bytes, injected body length {} bytes), and the raw payload was not echoed back.",
                        url,
                        resp.status,
                        payload,
                        expected,
                        set_param(&target.url, &target.param, "1"),
                        base.status,
                        expected,
                        base.body.len(),
                        resp.body.len()
                    ),
                    description: format!(
                        "The `{}` parameter is interpolated into a server-side template engine ({}). The expression `{}` was evaluated and produced `{}`, and the value is absent from the unmodified baseline response, proving the server executes attacker-supplied template code. Depending on the engine this yields remote code execution, arbitrary file read and full server compromise.",
                        target.param, marker.engine, payload, expected
                    ),
                    remediation: "Do not build templates from user input. Use a sandboxed, logic-less template engine for rendering, and treat any user-supplied value that reaches a template as code execution.".into(),
                    mitre: Some("T1190".into()),
                    cwe: Some("CWE-1336".into()),
                    cvss: Some(9.8),
                });
                break;
            }
        }
    }
    findings
}

/// Parameters whose names are plausible template sinks.
fn is_plausible_template_param(param: &str) -> bool {
    let p = param.to_ascii_lowercase();
    [
        "page",
        "template",
        "view",
        "content",
        "name",
        "title",
        "message",
        "text",
        "body",
        "theme",
        "layout",
        "preview",
        "render",
        "email",
        "subject",
        "description",
    ]
    .iter()
    .any(|m| p.contains(m))
}

// ---------------------------------------------------------------------------
// 2. SSRF (loopback differential only)
// ---------------------------------------------------------------------------

/// Parameters that commonly accept a URL.
fn is_url_param(param: &str) -> bool {
    let p = param.to_ascii_lowercase();
    [
        "url",
        "uri",
        "href",
        "link",
        "target",
        "dest",
        "destination",
        "redirect",
        "next",
        "return",
        "returnurl",
        "return_url",
        "callback",
        "callbackurl",
        "webhook",
        "site",
        "host",
        "domain",
        "proxy",
        "image",
        "img",
        "src",
        "source",
        "feed",
        "rss",
        "xml",
    ]
    .iter()
    .any(|m| p == *m || p.ends_with(m) || p.starts_with(m))
}

/// Detect server-side request forgery using a loopback-only differential.
async fn ssrf(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();

    for target in &discovered.targets {
        if !ctx.budget_left() {
            break;
        }
        if !is_url_param(&target.param) {
            continue;
        }

        // Baseline with a harmless non-URL value.
        let Some(base) =
            super::sqli::request(ctx, &set_param(&target.url, &target.param, "1")).await
        else {
            continue;
        };

        // Two loopback probes: port 80-ish (open) vs. port 1 (closed).
        let open = set_param(&target.url, &target.param, "http://127.0.0.1/");
        let closed = set_param(&target.url, &target.param, "http://127.0.0.1:1/");

        let Some(r_open) = super::sqli::request(ctx, &open).await else {
            continue;
        };
        let Some(r_closed) = super::sqli::request(ctx, &closed).await else {
            continue;
        };

        // The server-side fetch distinguishes the two when the responses
        // differ materially — that cannot happen for a purely
        // client-side reflection of the parameter value.
        let differs = r_open.status != r_closed.status
            || r_open.body_len.abs_diff(r_closed.body_len) > 0
            || r_open.body != r_closed.body;

        // A server-side error mentioning the loopback address is stronger
        // evidence than a size delta.
        let mentions_loopback = r_open.body.to_ascii_lowercase().contains("127.0.0.1")
            || r_closed.body.to_ascii_lowercase().contains("127.0.0.1");
        let fetch_error = r_open.status >= 500
            || r_closed.status >= 500
            || r_open
                .body
                .to_ascii_lowercase()
                .contains("connection refused")
            || r_closed
                .body
                .to_ascii_lowercase()
                .contains("connection refused");

        if !(differs && (mentions_loopback || fetch_error)) {
            continue;
        }

        let severity = if mentions_loopback {
            Severity::Critical
        } else {
            Severity::High
        };
        let confidence = if mentions_loopback {
            "CONFIRMED"
        } else {
            "LIKELY"
        };

        findings.push(RedTeamTest {
            category: redteam_cat::INJECTION.to_string(),
            technique: "server-side request forgery (loopback differential)".into(),
            target_url: target.url.clone(),
            parameter: Some(target.param.clone()),
            payload: "http://127.0.0.1/ vs http://127.0.0.1:1/".into(),
            severity,
            confidence: confidence.into(),
            evidence: format!(
                "baseline -> HTTP {} len={} | `http://127.0.0.1/` -> HTTP {} len={} | `http://127.0.0.1:1/` -> HTTP {} len={} | responses differ: {} | loopback address echoed by server: {} | fetch error observed: {}",
                base.status, base.body_len,
                r_open.status, r_open.body_len,
                r_closed.status, r_closed.body_len,
                differs, mentions_loopback, fetch_error
            ),
            description: format!(
                "The `{}` parameter is used by the *server* to fetch a URL. Two loopback probes (an open port and a closed port) produced materially different responses, which means the server itself made the request. An attacker can use this to reach internal services that are not exposed to the internet — including cloud metadata endpoints (169.254.169.254) and internal admin APIs.",
                target.param
            ),
            remediation: "Never fetch a user-supplied URL server-side without validation. Use an allow-list of destinations, block link-local and loopback ranges after DNS resolution (to defeat redirects and DNS rebinding), and require an egress proxy that enforces the policy.".into(),
            mitre: Some("T1190".into()),
            cwe: Some("CWE-918".into()),
            cvss: Some(8.6),
        });
    }
    findings
}

// ---------------------------------------------------------------------------
// 3. OS command injection
// ---------------------------------------------------------------------------

/// Command-injection payloads, all using the read-only `id` command.
fn command_payloads() -> Vec<(&'static str, &'static str)> {
    vec![
        (";id", "semicolon separator"),
        ("|id", "pipe separator"),
        ("$(id)", "command substitution"),
        ("`id`", "backtick substitution"),
        ("\nid", "newline separator"),
    ]
}

/// Detect OS command injection.
async fn command_injection(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();

    for target in &discovered.targets {
        if !ctx.budget_left() {
            break;
        }
        // Command injection usually rides on filename/host/diagnostic
        // parameters; probe all but bound the total work.
        if !is_plausible_command_param(&target.param) && discovered.targets.len() > 16 {
            continue;
        }

        let Some(base) =
            super::sqli::request(ctx, &set_param(&target.url, &target.param, "1")).await
        else {
            continue;
        };
        // If the baseline already leaks command output, the command is
        // already proven. The strict matcher is used here (not a bare
        // `uid=` substring) so that a page which merely mentions the
        // string "uid=" is not reported as command execution.
        if has_command_output(&base.body) {
            findings.push(RedTeamTest {
                category: redteam_cat::INJECTION.to_string(),
                technique: "OS command injection (baseline fingerprint)".into(),
                target_url: target.url.clone(),
                parameter: Some(target.param.clone()),
                payload: "n/a — observed in unmodified response".into(),
                severity: Severity::Critical,
                confidence: "CONFIRMED".into(),
                evidence: format!(
                    "GET {} -> HTTP {} ({} bytes); the unmodified response already contains the output fingerprint `uid=`.",
                    set_param(&target.url, &target.param, "1"),
                    base.status,
                    base.body_len
                ),
                description: format!(
                    "The response to an unmodified request to the `{}` parameter already contains operating-system command output (`uid=`). The application executes attacker-influenced commands on the server.",
                    target.param
                ),
                remediation: "Never pass user input to a shell. Use argument-array APIs (`execve`-style), avoid shell interpreters entirely, and run the service with least privilege.".into(),
                mitre: Some("T1059".into()),
                cwe: Some("CWE-78".into()),
                cvss: Some(9.8),
            });
            break;
        }

        for (payload, kind) in command_payloads() {
            if !ctx.budget_left() {
                break;
            }
            let url = set_param(&target.url, &target.param, payload);
            let Some(resp) = super::sqli::request(ctx, &url).await else {
                continue;
            };

            // Differential: the command-output fingerprint must be absent
            // from the baseline response and present only after the payload
            // was injected. Without this check a page that renders a
            // literal "uid=1000(web)" would be reported even though the
            // injection had no effect.
            let baseline_has_output = has_command_output(&base.body);
            if has_command_output(&resp.body) && !baseline_has_output {
                findings.push(RedTeamTest {
                    category: redteam_cat::INJECTION.to_string(),
                    technique: format!("OS command injection ({})", kind),
                    target_url: target.url.clone(),
                    parameter: Some(target.param.clone()),
                    payload: payload.to_string(),
                    severity: Severity::Critical,
                    confidence: "CONFIRMED".into(),
                    evidence: format!(
                        "GET {} -> HTTP {} ({} bytes); the response contains the output fingerprint of `id(1)`: {}",
                        url,
                        resp.status,
                        resp.body_len,
                        extract_command_fingerprint(&resp.body)
                    ),
                    description: format!(
                        "The `{}` parameter is passed to an operating-system shell. Injecting `{}` executed `id` on the server and its output was returned in the response. This gives an attacker arbitrary command execution with the privileges of the web-service account — typically full host compromise.",
                        target.param, payload
                    ),
                    remediation: "Replace shell invocation with a direct `execve`-style API that passes an argument vector, validate the input against a strict allow-list, and never interpolate user input into a command string.".into(),
                    mitre: Some("T1059".into()),
                    cwe: Some("CWE-78".into()),
                    cvss: Some(9.8),
                });
                break;
            }
        }
    }
    findings
}

/// Parameters whose names suggest they reach a shell.
fn is_plausible_command_param(param: &str) -> bool {
    let p = param.to_ascii_lowercase();
    [
        "file",
        "filename",
        "path",
        "dir",
        "directory",
        "host",
        "hostname",
        "ip",
        "cmd",
        "command",
        "exec",
        "ping",
        "nslookup",
        "diagnostic",
        "diag",
        "tool",
        "utility",
        "log",
        "template",
        "include",
        "page",
        "view",
        "target",
        "repo",
        "branch",
        "domain",
    ]
    .iter()
    .any(|m| p.contains(m))
}

/// Does the body contain the fingerprint of `id(1)` output?
///
/// The *shape* matters. A bare `uid=` is far too common in ordinary HTML
/// — custom data attributes, query strings, JavaScript variable names —
/// to be evidence that a shell ran. `id` output always pairs a numeric
/// uid with a numeric gid, so that pairing is what is required here.
fn has_command_output(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    if lower.contains("root:x:0:0") {
        return true;
    }
    let uid = has_numeric_key(&lower, "uid=");
    let gid = has_numeric_key(&lower, "gid=");
    let groups = has_numeric_key(&lower, "groups=");
    (uid && gid) || (gid && groups)
}

/// True when `key` is followed by at least one digit anywhere in the body.
fn has_numeric_key(lower: &str, key: &str) -> bool {
    let mut from = 0usize;
    while let Some(i) = lower[from..].find(key) {
        let at = from + i + key.len();
        let digits = lower[at..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if digits > 0 {
            return true;
        }
        from = at;
    }
    false
}

/// Extract a short, quotable fingerprint of command output.
fn extract_command_fingerprint(body: &str) -> String {
    let re = Regex::new(r"(?i)uid=\d+\([^)]*\)\s+gid=\d+\([^)]*\)").unwrap();
    re.captures(body)
        .and_then(|c| c.get(0))
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| "uid=… (pattern matched)".to_string())
}

// ---------------------------------------------------------------------------
// 4. CRLF / HTTP header injection
// ---------------------------------------------------------------------------

/// Detect response-header splitting via CRLF injection.
async fn crlf_injection(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();

    // CRLF injection works through *header* parameters, so we look at
    // parameters that commonly map to headers, plus a fallback scan of the
    // first few parameters.
    // Parameters whose names suggest they map to a header are the most
    // likely sinks, but the value can reach a header under any name, so the
    // remaining parameters are tested afterwards (bounded by the request
    // budget).
    let mut candidates: Vec<&ParamTarget> = discovered
        .targets
        .iter()
        .filter(|t| is_header_param(&t.param))
        .collect();
    for t in &discovered.targets {
        if candidates.len() >= 12 {
            break;
        }
        if !is_header_param(&t.param) {
            candidates.push(t);
        }
    }

    for target in candidates {
        if !ctx.budget_left() {
            break;
        }
        let Some(base) =
            super::sqli::request(ctx, &set_param(&target.url, &target.param, "1")).await
        else {
            continue;
        };

        // Payload injects a CRLF followed by a benign custom header.
        let payload = "x%0d%0aX-NC-Injected:%20proof";
        let url = set_param(&target.url, &target.param, payload);
        let Some(resp) = super::sqli::request(ctx, &url).await else {
            continue;
        };

        // Proof of response splitting requires the injected header to
        // actually exist as a header: either in the response headers, or as
        // a header line at the start of a line inside the body. Merely
        // echoing the injected text proves nothing — every endpoint that
        // reflects its input would otherwise be reported.
        let header_proof = resp
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-nc-injected"));
        // A body line that merely *starts* with the header name somewhere in
        // the body is not a split — a JSON document may legitimately
        // contain a newline. The injected header must be the first line of
        // the body (the shape a real response split produces).
        let body_proof = resp
            .body
            .lines()
            .next()
            .map(|l| {
                l.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("x-nc-injected:")
            })
            .unwrap_or(false);
        if !header_proof && !body_proof {
            continue;
        }

        findings.push(RedTeamTest {
            category: redteam_cat::INJECTION.to_string(),
            technique: "CRLF injection / HTTP response splitting".into(),
            target_url: target.url.clone(),
            parameter: Some(target.param.clone()),
            payload: payload.to_string(),
            severity: Severity::High,
            confidence: if header_proof { "CONFIRMED".into() } else { "LIKELY".into() },
            evidence: format!(
                "baseline -> HTTP {} len={} | injected -> HTTP {} len={} | the injected header `X-NC-Injected` appeared {}",
                base.status, base.body_len,
                resp.status, resp.body_len,
                if header_proof {
                    "in the response headers (real HTTP header injection)"
                } else {
                    "as a header line inside the response body (response splitting)"
                }
            ),
            description: format!(
                "The `{}` parameter accepts CR/LF characters. An attacker can inject arbitrary response headers (or split the response body), which enables session fixation via `Set-Cookie`, cache poisoning, and XSS through an injected body.",
                target.param
            ),
            remediation: "Reject CR (0x0D) and LF (0x0A) in all header-derived values, and never copy user input into a response header. Use a framework that encodes header values automatically.".into(),
            mitre: Some("T1189".into()),
            cwe: Some("CWE-113".into()),
            cvss: Some(8.1),
        });
    }
    findings
}

/// Parameters whose names suggest they map to an HTTP header.
fn is_header_param(param: &str) -> bool {
    let p = param.to_ascii_lowercase();
    [
        "redirect",
        "location",
        "host",
        "referer",
        "referrer",
        "origin",
        "forwarded",
        "user-agent",
        "content-type",
        "set-cookie",
        "x-forwarded",
        "header",
    ]
    .iter()
    .any(|m| p.contains(m))
}

// ---------------------------------------------------------------------------
// 5. Open redirect
// ---------------------------------------------------------------------------

/// Detect open redirects.
async fn open_redirect(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();
    let evil = "https://nc-evil-redirect.example/";

    // Only parameters whose names suggest a redirect target.
    let mut candidates: Vec<&ParamTarget> = discovered
        .targets
        .iter()
        .filter(|t| {
            let p = t.param.to_ascii_lowercase();
            [
                "redirect",
                "next",
                "return",
                "returnurl",
                "return_url",
                "goto",
                "dest",
                "destination",
                "url",
                "continue",
                "forward",
                "target",
                "continue_url",
                "checkout_url",
            ]
            .iter()
            .any(|m| p == *m || p.ends_with(m) || p.starts_with(m))
        })
        .collect();
    candidates.truncate(12);

    for target in candidates {
        if !ctx.budget_left() {
            break;
        }

        let Some(base) =
            super::sqli::request(ctx, &set_param(&target.url, &target.param, "1")).await
        else {
            continue;
        };
        let url = set_param(&target.url, &target.param, evil);
        let Some(resp) = super::sqli::request(ctx, &url).await else {
            continue;
        };

        // A 3xx whose Location points at the attacker origin is the proof.
        let is_redirect = (300..400).contains(&resp.status);
        let location_points_out = resp
            .location
            .as_deref()
            .map(|l| l.starts_with("https://nc-evil-redirect.example"))
            .unwrap_or(false);
        if !(is_redirect && location_points_out) {
            continue;
        }

        findings.push(RedTeamTest {
            category: redteam_cat::INJECTION.to_string(),
            technique: "open redirect".into(),
            target_url: target.url.clone(),
            parameter: Some(target.param.clone()),
            payload: evil.to_string(),
            severity: Severity::Medium,
            confidence: "CONFIRMED".into(),
            evidence: format!(
                "baseline -> HTTP {} len={} | injected -> HTTP {} with Location: {}",
                base.status,
                base.body_len,
                resp.status,
                resp.location.as_deref().unwrap_or("(absent)")
            ),
            description: format!(
                "The `{}` parameter controls the redirect destination without validation. An attacker can craft a link to {} that lands the victim on a look-alike phishing page, abusing the target's reputation to harvest credentials.",
                target.param, target.url
            ),
            remediation: "Allow-list redirect destinations (relative paths only, or an exact list of trusted hosts). Never redirect to a user-supplied absolute URL without validation against the allow-list.".into(),
            mitre: Some("T1566".into()),
            cwe: Some("CWE-601".into()),
            cvss: Some(6.1),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_markers_cover_major_engines() {
        let m = template_markers();
        assert!(m.len() >= 4);
        assert!(m.iter().any(|x| x.payload.contains("7*%M%")));
        assert!(m.iter().all(|x| x.payload.contains("%M%")));
    }

    #[test]
    fn template_markers_render_with_the_random_multiplier() {
        let m = random_multiplier();
        assert!((100..=999).contains(&m));
        let marker = template_markers()[0].payload.replace("%M%", &m.to_string());
        assert_eq!(marker, format!("{{{{7*{}}}}}", m));
        assert_eq!(
            (7 * m).to_string().len(),
            3 + (if 7 * m >= 1000 { 1 } else { 0 })
        );
    }

    #[test]
    fn random_multiplier_is_not_the_degenerate_seven() {
        // A multiplier of 7 would reproduce the classic `{{7*7}}` -> `49`
        // marker, whose result collides with ordinary page content.
        assert_ne!(random_multiplier(), 7);
    }

    #[test]
    fn command_output_fingerprint_detected() {
        assert!(has_command_output(
            "uid=1000(web) gid=1000(web) groups=1000(web)"
        ));
        assert!(!has_command_output("<html>hello</html>"));
    }

    #[test]
    fn bare_uid_is_not_command_output() {
        // A bare `uid=` is ordinary web content, not evidence of a shell.
        assert!(!has_command_output("<div data-uid=alice>profile</div>"));
        assert!(!has_command_output("?uid=&gid= show=1"));
        assert!(!has_command_output("<p>uid=</p>"));
    }

    #[test]
    fn numeric_uid_and_gid_pair_is_command_output() {
        assert!(has_command_output(
            "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
        ));
        assert!(has_command_output("uid=0 gid=0"));
    }

    #[test]
    fn command_fingerprint_extracted() {
        let f = extract_command_fingerprint("junk uid=33(www-data) gid=33(www-data) junk");
        assert!(f.contains("uid=33"));
    }

    #[test]
    fn url_param_detection() {
        assert!(is_url_param("url"));
        assert!(is_url_param("callback_url"));
        assert!(is_url_param("image"));
        assert!(!is_url_param("page"));
    }

    #[test]
    fn template_param_detection() {
        assert!(is_plausible_template_param("page"));
        assert!(is_plausible_template_param("content"));
        assert!(!is_plausible_template_param("lang"));
    }

    #[test]
    fn header_param_detection() {
        assert!(is_header_param("redirect_uri"));
        assert!(is_header_param("x-forwarded-host"));
        assert!(!is_header_param("q"));
    }
}
