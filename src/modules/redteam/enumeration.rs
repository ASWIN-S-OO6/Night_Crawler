//! Enumeration operations.
//!
//! Real enumeration against the discovered web surface:
//!
//! * **Parameter enumeration** — every query/form/JS/OpenAPI parameter is
//!   inventoried with its origin, so the operator knows exactly what the
//!   application accepts.
//! * **Hidden-parameter fuzzing** — a small, high-signal list of hidden
//!   parameters (`debug`, `admin`, `test`, `role`, `source`, …) is probed
//!   and any parameter that changes the response is reported as an
//!   undocumented interface.
//! * **User / email enumeration** — against login-like endpoints only, two
//!   differential probes (a plausible username vs. a random one) are made.
//!   The request count is hard-capped so this is never a spray.
//! * **Sensitive-file exposure** — a curated list of high-value files
//!   (`.git/HEAD`, `.env`, `backup.zip`, `web.config`, …) is checked.

use super::discovery::{set_param, Discovered};
use super::RedTeamContext;
use crate::types::{redteam_cat, RedTeamTest, Severity};

/// Hidden parameters worth probing (high signal, low count).
const HIDDEN_PARAMS: &[(&str, &str)] = &[
    ("debug", "debug"),
    ("debug", "true"),
    ("admin", "true"),
    ("test", "1"),
    ("role", "admin"),
    ("source", "1"),
    ("redirect", "/"),
    ("callback", "x"),
    ("format", "json"),
    ("verbose", "1"),
];

/// Sensitive files that should never be publicly reachable.
const SENSITIVE_FILES: &[&str] = &[
    ".git/HEAD",
    ".git/config",
    ".env",
    ".env.local",
    ".env.production",
    "web.config",
    "config.php.bak",
    "config/database.yml",
    "backup.zip",
    "backup.sql",
    "dump.sql",
    "wp-config.php.bak",
    "id_rsa",
    "server-status",
    "phpinfo.php",
    "actuator/env",
    "actuator/health",
    ".DS_Store",
];

/// Run the enumeration suite.
pub async fn run(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings: Vec<RedTeamTest> = Vec::new();

    findings.extend(parameter_inventory(discovered));
    findings.extend(hidden_parameter_fuzzing(ctx, discovered).await);
    findings.extend(sensitive_file_probe(ctx, discovered).await);
    findings.extend(user_enumeration(ctx, discovered).await);

    findings
}

// ---------------------------------------------------------------------------
// 1. Parameter inventory
// ---------------------------------------------------------------------------

/// Report the parameter surface as an informational finding.
fn parameter_inventory(discovered: &Discovered) -> Vec<RedTeamTest> {
    if discovered.targets.is_empty() {
        return Vec::new();
    }
    let mut by_source: std::collections::HashMap<&str, Vec<String>> =
        std::collections::HashMap::new();
    for t in &discovered.targets {
        by_source
            .entry(t.source.as_str())
            .or_default()
            .push(t.param.clone());
    }
    let summary = by_source
        .iter()
        .map(|(src, params)| {
            let mut p = params.clone();
            p.sort();
            p.dedup();
            format!("{}: {}", src, p.join(", "))
        })
        .collect::<Vec<_>>()
        .join(" | ");

    vec![RedTeamTest {
        category: redteam_cat::ENUMERATION.to_string(),
        technique: "parameter enumeration".into(),
        target_url: discovered
            .targets
            .first()
            .map(|t| t.url.clone())
            .unwrap_or_else(|| "(none)".into()),
        parameter: None,
        payload: "n/a — passive harvest".into(),
        severity: Severity::Info,
        confidence: "CONFIRMED".into(),
        evidence: format!(
            "{} parameters discovered across {} endpoints — {}",
            discovered.targets.len(),
            discovered.targets.iter().map(|t| t.url.clone()).collect::<std::collections::HashSet<_>>().len(),
            summary
        ),
        description: "The application's accepted parameters were enumerated from links, forms, JavaScript sources and API specifications. Every one of them is an attacker-controlled input and must be included in the injection/access-control test surface.".into(),
        remediation: "Treat every discovered parameter as untrusted input: validate its type, encode its output and authorise the object it selects.".into(),
        mitre: None,
        cwe: None,
        cvss: None,
    }]
}

// ---------------------------------------------------------------------------
// 2. Hidden parameter fuzzing
// ---------------------------------------------------------------------------

/// Probe a short list of undocumented parameters.
async fn hidden_parameter_fuzzing(
    ctx: &RedTeamContext,
    discovered: &Discovered,
) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();
    let Some(first) = discovered.targets.first() else {
        return findings;
    };

    // Baseline for the endpoint without the extra parameter.
    let Some(base) = super::sqli::request(ctx, &first.url).await else {
        return findings;
    };

    let mut hits: Vec<String> = Vec::new();
    for (name, value) in HIDDEN_PARAMS {
        if !ctx.budget_left() {
            break;
        }
        // Only probe parameters that are not already known on this endpoint.
        if discovered
            .targets
            .iter()
            .any(|t| t.url == first.url && t.param == *name)
        {
            continue;
        }
        let probe = set_param(&first.url, name, value);
        let Some(resp) = super::sqli::request(ctx, &probe).await else {
            continue;
        };
        if resp.status != base.status || resp.body_len.abs_diff(base.body_len) > 0 {
            hits.push(format!(
                "{}={} (HTTP {} len={} vs baseline HTTP {} len={})",
                name, value, resp.status, resp.body_len, base.status, base.body_len
            ));
        }
    }

    if !hits.is_empty() {
        findings.push(RedTeamTest {
            category: redteam_cat::ENUMERATION.to_string(),
            technique: "hidden / undocumented parameter".into(),
            target_url: first.url.clone(),
            parameter: None,
            payload: hits.join("; ").into(),
            severity: Severity::Medium,
            confidence: "LIKELY".into(),
            evidence: format!(
                "baseline GET {} -> HTTP {} len={}; responses changed for: {}",
                first.url, base.status, base.body_len, hits.join("; ")
            ),
            description: format!(
                "The endpoint reacts to parameters that are not advertised anywhere in the application: {}. Undocumented parameters are commonly left out of the input-validation and authorisation logic, and they frequently expose debug output, hidden admin functionality or privilege switches.",
                hits.join(", ")
            ),
            remediation: "Reject unknown parameters explicitly (allow-list per endpoint) and apply the same validation and authorisation to every accepted parameter.".into(),
            mitre: None,
            cwe: Some("CWE-200".into()),
            cvss: Some(5.3),
        });
    }
    findings
}

// ---------------------------------------------------------------------------
// 3. Sensitive file exposure
// ---------------------------------------------------------------------------

/// Check for publicly reachable sensitive files.
///
/// The probe is a **differential**, not a status-code check. A web server
/// that answers every path with HTTP 200 and a branded catch-all page —
/// which is what most CDNs and single-page-application hosts do — would
/// otherwise make every one of the eighteen sensitive paths look like an
/// exposed file. The live run that motivated this showed `.git/HEAD`,
/// `.git/config`, `.env` and ten other paths all returning HTTP 200 with
/// a byte-identical 1731-byte body: the site's own home page.
///
/// So each root is fetched once as a baseline, and a path only counts as
/// exposed when its response **differs** from that baseline. The
/// baseline is quoted in the evidence so the operator can verify the
/// comparison themselves.
async fn sensitive_file_probe(ctx: &RedTeamContext, _discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();
    let mut roots: Vec<String> = ctx.bases.clone();
    roots.extend(ctx.urls.iter().take(4).cloned());
    roots.truncate(6);

    for root in roots {
        if !ctx.budget_left() {
            break;
        }

        // The baseline is the unmodified root. Everything the probe sees
        // is compared against it.
        let Some(base) = super::sqli::request(ctx, &root).await else {
            continue;
        };

        let mut exposed: Vec<(String, u16, usize)> = Vec::new();
        let mut catch_all: Vec<String> = Vec::new();
        for file in SENSITIVE_FILES {
            if !ctx.budget_left() {
                break;
            }
            let url = format!("{}/{}", root.trim_end_matches('/'), file);
            let Some(resp) = super::sqli::request(ctx, &url).await else {
                continue;
            };
            if resp.status != 200 || resp.body_len == 0 {
                continue;
            }
            // The server answered 200 with the *same page* it serves for
            // everything else — a catch-all, not a file.
            if same_document(&resp.body, &base.body) {
                catch_all.push(file.to_string());
                continue;
            }
            // A body that still reads as a "not found" page is a soft 404
            // even when the server answered 200.
            if is_soft_404(&resp.body) {
                catch_all.push(file.to_string());
                continue;
            }
            exposed.push((url.clone(), resp.status, resp.body_len));
        }
        if exposed.is_empty() {
            continue;
        }
        let list = exposed
            .iter()
            .map(|(u, s, l)| format!("{} (HTTP {}, {} bytes)", u, s, l))
            .collect::<Vec<_>>()
            .join(", ");
        let baseline_note = format!(
            "baseline GET {} -> HTTP {} ({} bytes); exposed paths return a different body",
            root, base.status, base.body_len
        );
        let suppressed_note = if catch_all.is_empty() {
            String::new()
        } else {
            format!(
                " — {} path(s) answered HTTP 200 with a body identical to the baseline and were treated as a catch-all page, not an exposed file",
                catch_all.len()
            )
        };
        findings.push(RedTeamTest {
            category: redteam_cat::ENUMERATION.to_string(),
            technique: "sensitive file / source-control exposure".into(),
            target_url: exposed[0].0.clone(),
            parameter: None,
            payload: "n/a — file probe".into(),
            severity: Severity::Critical,
            confidence: "CONFIRMED".into(),
            evidence: format!("publicly reachable: {}. {}{}", list, baseline_note, suppressed_note),
            description: "Files that should never be served publicly are directly downloadable and their contents differ from the site's baseline response. Source-control metadata exposes the complete repository history, configuration backups expose database credentials, and repository/backup archives frequently contain production secrets. This is a direct path to code execution and data theft.".into(),
            remediation: "Remove these files from the web root, deny access at the web-server level (`/.git`, `/.env`, `*.bak`, `*.sql`, `*.zip`), rotate any credential that was exposed, and add `.gitignore`/deployment exclusions.".into(),
            mitre: Some("T1213".into()),
            cwe: Some("CWE-538".into()),
            cvss: Some(9.1),
        });
    }
    findings
}

/// True when two response bodies are the same page.
///
/// Exact equality is the primary test. The length-plus-prefix comparison
/// catches the common case where the server injects a per-request token
/// (a CSRF nonce, a request id, a cache-buster) into an otherwise
/// identical template: the body length may drift by a few bytes while
/// the page is plainly the same.
fn same_document(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (la, lb) = (a.len(), b.len());
    if la.abs_diff(lb) > 8 {
        return false;
    }
    let head = la.min(lb).min(512);
    a.get(..head) == b.get(..head)
}

/// Heuristic for a framework's "not found" page.
fn is_soft_404(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("404")
        && (lower.contains("not found") || lower.contains("page not found"))
        && body.len() < 2000
}

// ---------------------------------------------------------------------------
// 4. User / email enumeration
// ---------------------------------------------------------------------------

/// An authentication endpoint together with the request shape it expects.
#[derive(Debug, Clone)]
struct AuthCandidate {
    /// The endpoint (form action or login-like URL).
    url: String,
    /// `GET` or `POST` — taken from the discovered form when known.
    method: String,
    /// The field that carries the account name (`username`, `email`, ...).
    account_field: String,
    /// Every other field the form declares (including the password field).
    other_fields: Vec<String>,
}

/// The account name used as the "this account cannot exist" probe.
///
/// It is deliberately absurd and prefixed so it can never collide with a
/// real account. Exposed publicly so validation harnesses can reproduce the
/// exact differential the module expects.
pub const NO_SUCH_USER_MARKER: &str = "nc-no-such-user-8f3a1c";

/// Field names that conventionally carry the account identifier.
const ACCOUNT_FIELDS: &[&str] = &[
    "username",
    "user",
    "userid",
    "user_id",
    "login",
    "email",
    "e-mail",
    "emailaddress",
    "email_address",
    "account",
    "identifier",
    "uid",
    "member",
];

/// Build the list of authentication endpoints worth probing.
fn auth_candidates(discovered: &Discovered) -> Vec<AuthCandidate> {
    let mut out: Vec<AuthCandidate> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    // 1. Real forms are the strongest signal — and they tell us the method.
    for form in &discovered.forms {
        if !form.password_field {
            continue;
        }
        let Some(account) = account_field(&form.fields) else {
            continue;
        };
        let others: Vec<String> = form
            .fields
            .iter()
            .filter(|f| *f != &account)
            .cloned()
            .collect();
        seen.insert(form.action.clone());
        out.push(AuthCandidate {
            url: form.action.clone(),
            method: form.method.to_ascii_uppercase(),
            account_field: account,
            other_fields: others,
        });
    }

    // 2. Login-like URLs found by heuristic — probed as GET.
    for u in &discovered.login_endpoints {
        if seen.contains(u) {
            continue;
        }
        let l = u.to_ascii_lowercase();
        if ["login", "signin", "sign-in", "auth", "logon", "account"]
            .iter()
            .any(|m| l.contains(m))
        {
            seen.insert(u.clone());
            out.push(AuthCandidate {
                url: u.clone(),
                method: "GET".into(),
                account_field: "username".into(),
                other_fields: Vec::new(),
            });
        }
    }

    out.sort_by(|a, b| a.url.cmp(&b.url));
    out.truncate(4);
    out
}

/// Pick the account field out of a form's field list.
fn account_field(fields: &[String]) -> Option<String> {
    // Exact match against the strongest markers first.
    for marker in ACCOUNT_FIELDS {
        if let Some(f) = fields.iter().find(|f| f.eq_ignore_ascii_case(marker)) {
            return Some(f.clone());
        }
    }
    // Then a containment match, longest marker first.
    let mut markers: Vec<&str> = ACCOUNT_FIELDS.to_vec();
    markers.sort_by_key(|m| std::cmp::Reverse(m.len()));
    for marker in markers {
        if let Some(f) = fields
            .iter()
            .find(|f| f.to_ascii_lowercase().contains(marker))
        {
            return Some(f.clone());
        }
    }
    None
}

/// Derive a plausible account name from evidence already gathered on the
/// target, so the "existing account" probe is grounded in real data rather
/// than a hard-coded guess. Falls back to a generic administrator name.
fn plausible_account(discovered: &Discovered) -> String {
    // Email addresses seen in JavaScript sources or URL parameter values.
    let email_re = regex::Regex::new(r"(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}").unwrap();
    for (_url, body) in &discovered.scripts {
        if let Some(m) = email_re.find(body) {
            let local = m.as_str().split('@').next().unwrap_or("").to_string();
            if local.len() >= 3 {
                return local;
            }
        }
    }
    for t in &discovered.targets {
        if let Some((_, q)) = t.url.split_once('?') {
            for pair in q.split('&') {
                if let Some((_, v)) = pair.split_once('=') {
                    if let Some(m) = email_re.find(v) {
                        let local = m.as_str().split('@').next().unwrap_or("").to_string();
                        if local.len() >= 3 {
                            return local;
                        }
                    }
                }
            }
        }
    }
    "administrator".to_string()
}

/// Send one authentication probe with the shape the endpoint expects.
async fn send_auth_probe(
    ctx: &RedTeamContext,
    cand: &AuthCandidate,
    account: &str,
) -> Option<super::sqli::Resp> {
    // A fixed, obviously-fake value for every other field (including the
    // password) — never a real credential, never a guess.
    let filler = "nc-probe-placeholder";
    if cand.method == "POST" {
        let mut fields: Vec<(String, String)> =
            vec![(cand.account_field.clone(), account.to_string())];
        for f in &cand.other_fields {
            fields.push((f.clone(), filler.to_string()));
        }
        super::sqli::post_form(ctx, &cand.url, &fields).await
    } else {
        let mut url = set_param(&cand.url, &cand.account_field, account);
        for f in &cand.other_fields {
            url = set_param(&url, f, filler);
        }
        super::sqli::request(ctx, &url).await
    }
}

/// Differential user enumeration against login-like endpoints.
async fn user_enumeration(ctx: &RedTeamContext, discovered: &Discovered) -> Vec<RedTeamTest> {
    let mut findings = Vec::new();
    let candidates = auth_candidates(discovered);
    if candidates.is_empty() {
        return findings;
    }

    // Two probes only: a plausible existing account vs. an impossible one.
    let plausible = plausible_account(discovered);
    let probes = [
        (plausible.clone(), "plausible account"),
        (NO_SUCH_USER_MARKER.to_string(), "random account"),
    ];

    for cand in candidates {
        if !ctx.budget_left() {
            break;
        }
        let mut results: Vec<(u16, usize, String)> = Vec::new();
        for (user, _kind) in &probes {
            if !ctx.budget_left() {
                break;
            }
            let Some(resp) = send_auth_probe(ctx, &cand, user).await else {
                continue;
            };
            let marker = user_enumeration_marker(&resp.body, user);
            results.push((resp.status, resp.body_len, marker));
        }
        if results.len() < 2 {
            continue;
        }
        let (s1, l1, m1) = results[0].clone();
        let (s2, l2, m2) = results[1].clone();

        let differs = s1 != s2
            || l1.abs_diff(l2) > 0
            || m1 != m2
            || (m1.contains("invalid") && !m2.contains("invalid"))
            || (m1.contains("not found") && !m2.contains("not found"));

        if !differs {
            continue;
        }

        findings.push(RedTeamTest {
            category: redteam_cat::ENUMERATION.to_string(),
            technique: "user enumeration via authentication differential".into(),
            target_url: cand.url.clone(),
            parameter: Some(cand.account_field.clone()),
            payload: format!("{}  vs  {}", plausible, NO_SUCH_USER_MARKER),
            severity: Severity::Medium,
            confidence: "LIKELY".into(),
            evidence: format!(
                "{} {} (field '{}') plausible account -> HTTP {} len={} marker={:?}; random account -> HTTP {} len={} marker={:?}",
                cand.method, cand.url, cand.account_field, s1, l1, m1, s2, l2, m2
            ),
            description: format!(
                "The authentication endpoint at {} responds differently for a plausible account and a random one. This allows an attacker to build a valid username list before any password attack, and it also reveals whether an account exists (an input for credential-stuffing and phishing).",
                cand.url
            ),
            remediation: "Return a constant response for both existing and non-existing accounts (same status, same body, comparable timing). Keep the generic message 'Invalid username or password'.".into(),
            mitre: Some("T1087".into()),
            cwe: Some("CWE-204".into()),
            cvss: Some(5.3),
        });
    }
    findings
}

/// Extract a short semantic marker from an authentication response.
fn user_enumeration_marker(body: &str, user: &str) -> String {
    let lower = body.to_ascii_lowercase();
    let markers = [
        "invalid password",
        "invalid username",
        "incorrect password",
        "wrong password",
        "no such user",
        "user not found",
        "unknown user",
        "account not found",
        "does not exist",
        "invalid credentials",
        "authentication failed",
        "login failed",
        "try again",
        "too many attempts",
    ];
    for m in markers {
        if lower.contains(m) {
            return m.to_string();
        }
    }
    if body.contains(user) {
        return "echoes the submitted username".into();
    }
    "no distinguishing marker".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_404_detection() {
        assert!(is_soft_404("<html><h1>404 Not Found</h1></html>"));
        assert!(!is_soft_404(
            "{\"DATABASE_URL\":\"postgres://user:pass@db/app\"}"
        ));
    }

    #[test]
    fn marker_extraction() {
        assert_eq!(
            user_enumeration_marker("Invalid username or password", "bob"),
            "invalid username"
        );
        assert_eq!(
            user_enumeration_marker("hello bob", "bob"),
            "echoes the submitted username"
        );
        assert_eq!(
            user_enumeration_marker("welcome home", "bob"),
            "no distinguishing marker"
        );
    }

    #[test]
    fn hidden_param_list_is_bounded() {
        assert!(HIDDEN_PARAMS.len() <= 12);
    }
}
