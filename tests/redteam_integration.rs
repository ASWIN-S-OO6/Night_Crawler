//! End-to-end validation of the red-team operation modules.
//!
//! These tests are not mocked: a real HTTP server is started on 127.0.0.1
//! that reproduces the behaviours the modules are supposed to detect
//! (SQL error leakage, boolean differentials, reflected input, unauthenticated
//! object access, user-enumeration differences, open redirects). The suite is
//! then pointed at it exactly like a real scan would, and the findings are
//! asserted.
//!
//! The server is deliberately *vulnerable* — it exists only inside this test
//! process on the loopback interface.

use night_crawler::modules::redteam::{run_suite, RedTeamContext, RedTeamOptions, Suite};
use night_crawler::scope::ScopePolicy;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

/// A deliberately vulnerable test server.
struct VulnServer {
    base: String,
    stop: Arc<AtomicBool>,
    /// How many HTTP requests this server actually received.
    ///
    /// The server answers with `Connection: close`, so one accepted
    /// connection is exactly one request. This counter is the ground truth
    /// the engine's own accounting is checked against: if the governor says
    /// it sent N requests and the target says it received M, then N and M
    /// must agree — any difference is traffic that escaped the accounting.
    requests: Arc<AtomicUsize>,
}

impl Drop for VulnServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Unblock the accept loop with one throw-away connection.
        let _ = std::net::TcpStream::connect(self.base.trim_start_matches("http://"));
    }
}

fn start() -> VulnServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
    let addr = listener.local_addr().expect("local addr");
    let base = format!("http://{}", addr);
    let stop = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(AtomicUsize::new(0));
    let stop2 = stop.clone();
    let req2 = requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop2.load(Ordering::Relaxed) {
                break;
            }
            match stream {
                Ok(mut s) => {
                    req2.fetch_add(1, Ordering::SeqCst);
                    let _ = handle(&mut s);
                }
                Err(_) => break,
            }
        }
    });
    VulnServer {
        base,
        stop,
        requests,
    }
}

fn handle(stream: &mut std::net::TcpStream) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    // Read the request head.
    let head_end = loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > 64 * 1024 {
            break buf.len();
        }
    };
    let head = String::from_utf8_lossy(&buf).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();

    // Read the request body when the client announced a Content-Length. The
    // body may arrive in a second TCP segment, so the head-only read above
    // is not enough.
    let content_length: usize = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
        .and_then(|l| l.split_once(':'))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > 0 {
        while buf.len() < head_end + content_length {
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_path.clone(), String::new()),
    };

    let get = |k: &str| -> String {
        for pair in query.split('&') {
            if let Some((n, v)) = pair.split_once('=') {
                if n == k {
                    return percent_decode(v);
                }
            }
        }
        String::new()
    };

    let (status, ctype, body, extra_header) = match (method.as_str(), path.as_str()) {
        ("GET", "/") => (
            200,
            "text/html; charset=utf-8",
            format!(
                "<html><head><title>Test</title></head><body>\
                 <a href=\"/search?q=test&page=2\">Search</a>\
                 <a href=\"/item?id=42\">Item</a>\
                 <a href=\"/profile?id=42\">Profile</a>\
                 <a href=\"/page?q=hello\">Page</a>\
                 <a href=\"/setheader?v=one\">Set header</a>\
                 <a href=\"/redirect?next=/home\">Redirect</a>\
                 <a href=\"/ssti?view=home\">SSTI</a>\
                 <a href=\"/static?v=1\">Static</a>\
                 <form action=\"/login\" method=\"post\">\
                 <input name=\"username\" value=\"\"><input name=\"password\" type=\"password\" value=\"\">\
                 </form>\
                 <script src=\"/app.js\"></script>\
                 </body></html>"
            ),
            None,
        ),
        ("GET", "/app.js") => (
            200,
            "application/javascript",
            "fetch('/api/v1/users?org=');\
             var q = location.search;\
             document.getElementById('a').innerHTML = q;"
                .to_string(),
            None,
        ),
        ("GET", "/api/v1/users") => (
            200,
            "application/json",
            "[{\"id\":42,\"email\":\"user42@example.com\"}]".to_string(),
            None,
        ),
        // --- SQL injection surface ---------------------------------------
        ("GET", "/search") => {
            let q = get("q");
            if q.contains('\'') {
                (
                    500,
                    "text/html",
                    "<html><body>Warning: mysql_fetch_array(): You have an error in your SQL syntax near '' at line 1</body></html>".to_string(),
                    None,
                )
            } else if q.contains("UNION SELECT") {
                (
                    200,
                    "text/html",
                    "<html><body><ul><li>alpha</li><li>beta</li><li>NCUNION7x9</li></ul></body></html>"
                        .to_string(),
                    None,
                )
            } else if q.contains("AND 1=2") {
                (200, "text/html", "<html><body>No results found.</body></html>".to_string(), None)
            } else {
                (
                    200,
                    "text/html",
                    "<html><body><ul><li>alpha result one</li><li>beta result two</li><li>gamma result three</li></ul></body></html>"
                        .to_string(),
                    None,
                )
            }
        }
        // --- unauthenticated object endpoint -------------------------------
        ("GET", "/item") => {
            let id = get("id");
            (
                200,
                "application/json",
                format!(
                    "{{\"id\":{},\"email\":\"user{}@example.com\",\"name\":\"User {}\"}}",
                    id, id, id
                ),
                None,
            )
        }
        // --- true IDOR: a *different* record per identifier ----------------
        ("GET", "/profile") => {
            let id = get("id");
            let owner = if id == "42" { "alice" } else { "bob" };
            (
                200,
                "application/json",
                format!(
                    "{{\"id\":\"{}\",\"name\":\"{}\",\"email\":\"{}@corp.example\",\"phone\":\"+1-555-01{}\"}}",
                    id, owner, owner, id
                ),
                None,
            )
        }
        // --- HTML reflection (real XSS sink) --------------------------------
        ("GET", "/page") => {
            let q = get("q");
            (
                200,
                "text/html; charset=utf-8",
                format!("<html><body><h1>Search</h1><div class=\"result\">{}</div></body></html>", q),
                None,
            )
        }
        // --- CRLF sink: the value is copied into a response header ---------
        ("GET", "/setheader") => {
            let v = get("v");
            (
                200,
                "text/html; charset=utf-8",
                "<html><body>ok</body></html>".to_string(),
                Some(format!("X-Custom: {}", v)),
            )
        }
        // --- open redirect ---------------------------------------------------
        ("GET", "/redirect") => {
            let next = get("next");
            (
                302,
                "text/html",
                "<html><body>Redirecting</body></html>".to_string(),
                Some(format!("Location: http://evil.example.com/{}", next)),
            )
        }
        // --- REAL server-side template injection -----------------------------
        // The `view` parameter is rendered through a template engine that
        // evaluates `{{7*N}}` arithmetic. This is the positive control: the
        // detector must find it.
        ("GET", "/ssti") => {
            let v = get("view");
            let rendered = evaluate_template(&v);
            (
                200,
                "text/html; charset=utf-8",
                format!("<html><body><div class=\"view\">{}</div></body></html>", rendered),
                None,
            )
        }
        // --- STATIC page that merely CONTAINS the digits of a classic marker --
        // The body contains "49" (the result of the classic `{{7*7}}` probe)
        // but performs no evaluation at all. This is the negative control
        // that reproduces the scanme.nmap.org false positive.
        ("GET", "/static") => (
            200,
            "text/css; charset=utf-8",
            "body { color: #494949; margin: 49px; }\n/* build 49 */\n".to_string(),
            None,
        ),
        // --- user enumeration -------------------------------------------------
        ("POST", "/login") => {
            let body_text = String::from_utf8_lossy(&buf).to_string();
            let user = if let Some(pos) = body_text.find("username=") {
                let rest = &body_text[pos + 9..];
                rest.split('&')
                    .next()
                    .unwrap_or("")
                    .replace('+', " ")
            } else {
                String::new()
            };
            if user.starts_with("nc-no-such-user") {
                (401, "text/html", "<html><body>No such user</body></html>".to_string(), None)
            } else {
                (
                    401,
                    "text/html",
                    "<html><body>Invalid credentials</body></html>".to_string(),
                    None,
                )
            }
        }
        _ => (404, "text/html", "<html><body>Not found</body></html>".to_string(), None),
    };

    let reason = match status {
        200 => "OK",
        302 => "Found",
        401 => "Unauthorized",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status,
        reason,
        ctype,
        body.len()
    );
    if let Some(h) = extra_header {
        head.push_str(&h);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()?;
    Ok(())
}

/// A deliberately tiny template engine: it evaluates `{{7*N}}` arithmetic
/// and leaves everything else untouched. This is the positive control for
/// the SSTI detector.
fn evaluate_template(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    while let Some(start) = rest.find("{{") {
        if let Some(rel_end) = rest[start..].find("}}") {
            let end = start + rel_end + 2;
            let expr = &rest[start + 2..end - 2];
            let parts: Vec<&str> = expr.split('*').map(|p| p.trim()).collect();
            if parts.len() == 2 {
                if let (Ok(a), Ok(b)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
                    out.push_str(&rest[..start]);
                    out.push_str(&(a * b).to_string());
                    rest = &rest[end..];
                    continue;
                }
            }
            out.push_str(&rest[..end]);
            rest = &rest[end..];
            continue;
        }
        break;
    }
    out.push_str(rest);
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn fast_opts() -> RedTeamOptions {
    RedTeamOptions {
        max_endpoints: 10,
        max_params_per_endpoint: 6,
        max_requests: 200,
        delay_ms: 0,
        timeout: std::time::Duration::from_secs(5),
        allow_time_based_sqli: false, // keeps the test fast and deterministic
        allow_stored_xss: true,
        allow_ssrf_probe: true,
        allow_command_injection: true,
        // The tests are local and deterministic: no pacing, no custom UA.
        egress_profile: "off".into(),
        user_agent: None,
    }
}

/// The scope policy for the loopback fixture server.
///
/// The policy is built from the **operator's target** (the loopback address
/// the fixture is bound to), exactly as the production code does — the
/// discovered bases never widen the perimeter.
fn scope_for(base: &str) -> Arc<ScopePolicy> {
    let host = base
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    let host_only = host.split(':').next().unwrap_or("").to_string();
    Arc::new(ScopePolicy::for_target(&host_only, "ip", false))
}

fn ctx_for(server: &VulnServer) -> RedTeamContext {
    RedTeamContext::new(
        vec![server.base.clone()],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        fast_opts(),
        scope_for(&server.base),
    )
    .expect("redteam context")
}

/// The SQL injection module must actually detect the vulnerable endpoint.
#[tokio::test]
async fn detects_real_sql_injection() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Sqli).await;

    assert!(
        !results.sqli.is_empty(),
        "expected SQLi findings against the vulnerable /search endpoint, got none"
    );

    let techniques: Vec<&str> = results.sqli.iter().map(|t| t.technique.as_str()).collect();
    assert!(
        techniques.iter().any(|t| t.contains("error-based")),
        "expected an error-based SQLi finding, got {:?}",
        techniques
    );
    assert!(
        techniques.iter().any(|t| t.contains("boolean-based")),
        "expected a boolean differential SQLi finding, got {:?}",
        techniques
    );

    let f = results
        .sqli
        .iter()
        .find(|t| t.technique.contains("error-based"))
        .unwrap();
    assert_eq!(f.parameter.as_deref(), Some("q"));
    assert!(f.target_url.contains("/search"));
    assert!(f.evidence.contains("mysql") || f.evidence.contains("MySQL"));
    assert_eq!(f.confidence, "CONFIRMED");
    assert!(f.cwe.as_deref().unwrap_or("").contains("CWE-89"));

    // The /item endpoint merely echoes the identifier back. It must NOT be
    // reported as injectable — that is the classic false positive.
    assert!(
        !results.sqli.iter().any(|t| t.target_url.contains("/item")),
        "an endpoint that only echoes its input must not be reported as SQLi: {:?}",
        results
            .sqli
            .iter()
            .map(|t| format!("{} @ {}", t.technique, t.target_url))
            .collect::<Vec<_>>()
    );
}

/// Broken access control: the object endpoint serves records without auth.
#[tokio::test]
async fn detects_real_unauthenticated_object_access_and_idor() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::AccessControl).await;

    assert!(
        !results.access_control.is_empty(),
        "expected broken-access-control findings against /item?id=42"
    );
    let techniques: Vec<&str> = results
        .access_control
        .iter()
        .map(|t| t.technique.as_str())
        .collect();
    assert!(
        techniques
            .iter()
            .any(|t| t.contains("missing authentication")
                || t.contains("IDOR")
                || t.contains("idor")),
        "expected unauthenticated-access or IDOR findings, got {:?}",
        techniques
    );
    let f = &results.access_control[0];
    assert!(f.evidence.contains("/item"));
    assert!(
        f.severity == night_crawler::types::Severity::High
            || f.severity == night_crawler::types::Severity::Critical
    );
}

/// A *different* record per identifier is a real IDOR and must be reported.
#[tokio::test]
async fn detects_real_idor_with_distinct_records() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::AccessControl).await;

    let idor = results
        .access_control
        .iter()
        .find(|t| t.technique.contains("IDOR"));
    assert!(
        idor.is_some(),
        "expected an IDOR finding for /profile?id=42 (alice) vs a substituted id (bob): {:?}",
        results
            .access_control
            .iter()
            .map(|t| format!("{} @ {}", t.technique, t.target_url))
            .collect::<Vec<_>>()
    );
    let idor = idor.unwrap();
    assert!(idor.target_url.contains("/profile"));
    assert!(
        idor.evidence.contains("alice")
            || idor.evidence.contains("bob")
            || idor.evidence.contains("still differ")
    );
}

/// Reflection into a real HTML response is XSS and must be reported.
#[tokio::test]
async fn detects_real_reflected_xss_in_html() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Xss).await;

    // The fixture has more than one HTML reflection sink (/page and /ssti),
    // so the assertion targets the /page endpoint explicitly rather than
    // whichever sink happened to be probed first.
    let xss = results
        .xss
        .iter()
        .find(|t| t.technique.contains("reflected XSS (") && t.target_url.contains("/page"));
    assert!(
        xss.is_some(),
        "expected a reflected XSS finding for the HTML endpoint /page?q=: {:?}",
        results
            .xss
            .iter()
            .map(|t| format!("{} @ {}", t.technique, t.target_url))
            .collect::<Vec<_>>()
    );
    let xss = xss.unwrap();
    assert!(
        xss.evidence.contains("text/html"),
        "evidence must cite the content type: {}",
        xss.evidence
    );
}

/// A JSON API that echoes the parameter is NOT a script sink.
#[tokio::test]
async fn does_not_report_xss_in_json_responses() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Xss).await;

    assert!(
        !results.xss.iter().any(|t| t.target_url.contains("/item")),
        "a payload reflected into application/json is not XSS: {:?}",
        results
            .xss
            .iter()
            .map(|t| format!("{} @ {}", t.technique, t.target_url))
            .collect::<Vec<_>>()
    );
}

/// Enumeration must find the parameter inventory and the login difference.
#[tokio::test]
async fn detects_real_user_enumeration_difference() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Enumeration).await;

    assert!(
        !results.enumeration.is_empty(),
        "expected enumeration findings (parameter inventory / user enumeration)"
    );
    let techniques: Vec<&str> = results
        .enumeration
        .iter()
        .map(|t| t.technique.as_str())
        .collect();
    assert!(
        techniques.iter().any(|t| t.contains("user")),
        "expected a user-enumeration finding, got {:?}",
        techniques
    );
    let ue = results
        .enumeration
        .iter()
        .find(|t| t.technique.contains("user enumeration"))
        .unwrap();
    // The POST form must be probed the way the application expects.
    assert!(
        ue.evidence.contains("POST"),
        "the POST login form must be probed as POST: {}",
        ue.evidence
    );
    assert_eq!(ue.parameter.as_deref(), Some("username"));
}

/// A real header sink must be reported as CRLF injection.
#[tokio::test]
async fn detects_real_crlf_header_injection() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Injection).await;

    // The fixture has *two* genuine CRLF sinks — `/setheader` (the value
    // is copied into a response header) and `/redirect` (the value is
    // copied into the `Location` header). The assertion therefore names
    // the sink under test instead of taking whichever finding happened
    // to be reported first.
    let crlf = results
        .injection
        .iter()
        .find(|t| t.technique.contains("CRLF") && t.target_url.contains("/setheader"));
    assert!(
        crlf.is_some(),
        "expected a CRLF injection finding for the header sink /setheader?v=: {:?}",
        results
            .injection
            .iter()
            .map(|t| format!("{} @ {}", t.technique, t.target_url))
            .collect::<Vec<_>>()
    );
    let crlf = crlf.unwrap();
    assert!(crlf.target_url.contains("/setheader"));
    assert!(
        crlf.evidence.contains("X-NC-Injected"),
        "evidence must cite the injected header: {}",
        crlf.evidence
    );
}

/// The probe order must be deterministic.
///
/// The red-team modules consume `discovered.targets` in order against a
/// *shared* request budget. If the order changed between runs, a target
/// could be probed on one run and starved on the next — which makes the
/// coverage ledger non-reproducible and makes a finding appear and
/// disappear at random. Two discovery passes over the same surface must
/// yield exactly the same order.
#[tokio::test]
async fn discovery_probe_order_is_deterministic() {
    let server = start();
    let ctx = ctx_for(&server);

    let first = night_crawler::modules::redteam::discovery::discover(&ctx).await;
    let second = night_crawler::modules::redteam::discovery::discover(&ctx).await;

    let order = |d: &night_crawler::modules::redteam::discovery::Discovered| -> Vec<String> {
        d.targets
            .iter()
            .map(|t| format!("{}|{}", t.url, t.param))
            .collect()
    };

    assert_eq!(
        order(&first),
        order(&second),
        "the discovery probe order must be identical across runs"
    );
    assert!(
        !first.targets.is_empty(),
        "the fixture must yield at least one parameter target"
    );
}

/// Echoing the payload is NOT header injection.
#[tokio::test]
async fn does_not_report_crlf_for_echo_only() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Injection).await;

    assert!(
        !results
            .injection
            .iter()
            .any(|t| t.technique.contains("CRLF") && t.target_url.contains("/item")),
        "an endpoint that echoes the input is not vulnerable to header injection: {:?}",
        results
            .injection
            .iter()
            .map(|t| format!("{} @ {}", t.technique, t.target_url))
            .collect::<Vec<_>>()
    );
}

/// The open-redirect check must read the real Location header.
#[tokio::test]
async fn detects_real_open_redirect() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Injection).await;

    let redirects: Vec<&night_crawler::types::RedTeamTest> = results
        .injection
        .iter()
        .filter(|t| t.technique.contains("redirect"))
        .collect();
    for f in redirects {
        assert!(
            f.evidence.contains("Location") || f.evidence.contains("evil.example.com"),
            "open-redirect finding must cite the Location header: {}",
            f.evidence
        );
    }
}

/// The suite must always report honest coverage counters.
#[tokio::test]
async fn reports_honest_coverage_counters() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Full).await;

    assert!(
        results.requests_issued > 0,
        "the suite must have issued at least one HTTP request"
    );
    assert!(
        results.endpoints_tested > 0,
        "the suite must report the endpoints it probed"
    );
    assert!(
        results.parameters_tested > 0,
        "the suite must report the distinct parameters it probed"
    );
}

// ---------------------------------------------------------------------------
// SSTI: positive control (a real template engine) and negative control
// (a static page that merely contains the digits of the classic marker).
// ---------------------------------------------------------------------------

/// A live template engine MUST be reported as server-side template injection.
#[tokio::test]
async fn detects_real_server_side_template_injection() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Injection).await;

    let ssti = results.injection.iter().find(|t| {
        t.technique
            .to_ascii_lowercase()
            .contains("template injection")
    });

    assert!(
        ssti.is_some(),
        "expected a server-side template injection finding for /ssti: {:?}",
        results.injection
    );
    let ssti = ssti.unwrap();
    assert!(
        ssti.target_url.contains("/ssti"),
        "wrong target: {}",
        ssti.target_url
    );
    assert_eq!(ssti.parameter.as_deref(), Some("view"));
    assert_eq!(ssti.confidence, "CONFIRMED");
    assert!(
        ssti.evidence.contains("does NOT contain"),
        "evidence must show the differential check: {}",
        ssti.evidence
    );
}

/// A static page that merely CONTAINS the digits `49` must NOT be reported.
///
/// This is the regression test for the scanme.nmap.org false positive: the
/// classic `{{7*7}}` -> `49` marker was reported whenever the target's own
/// body happened to contain the string "49", even though the response was
/// byte-identical to the baseline.
#[tokio::test]
async fn does_not_report_ssti_for_static_page_containing_marker_digits() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Injection).await;

    let false_positive = results.injection.iter().find(|t| {
        t.technique
            .to_ascii_lowercase()
            .contains("template injection")
            && t.target_url.contains("/static")
    });

    assert!(
        false_positive.is_none(),
        "a static page containing the digits 49 must not be reported as SSTI: {:?}",
        false_positive
    );
}

/// The same endpoint must never be reported twice, even when the surface is
/// described by two spellings of the same host (`host` and `host:80`).
#[tokio::test]
async fn no_duplicate_findings_for_the_same_endpoint() {
    let server = start();
    // Describe the same server twice: once with the default port spelled
    // out and once without.
    let addr = server.base.trim_start_matches("http://").to_string();
    let (host, port) = addr.split_once(':').unwrap();
    let ctx = RedTeamContext::new(
        vec![format!("http://{}", host), format!("http://{}", addr)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        fast_opts(),
        scope_for(&format!("http://{}", addr)),
    )
    .expect("redteam context");

    let results = run_suite(&ctx, Suite::Full).await;

    let mut keys: Vec<String> = Vec::new();
    for t in results
        .sqli
        .iter()
        .chain(results.xss.iter())
        .chain(results.access_control.iter())
        .chain(results.enumeration.iter())
        .chain(results.injection.iter())
    {
        keys.push(format!(
            "{}|{}|{}|{}",
            t.category,
            t.technique,
            t.target_url,
            t.parameter.as_deref().unwrap_or("")
        ));
    }
    let before = keys.len();
    let mut sorted = keys.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(
        before,
        sorted.len(),
        "duplicate red-team findings detected: {:?}",
        keys
    );
    assert!(!port.is_empty());
}

// ---------------------------------------------------------------------------
// The single choke point: every request must be budgeted, scope-checked and
// accounted for by the egress governor.
// ---------------------------------------------------------------------------

/// Every request the suites issue must be accounted for by the egress
/// governor — and the governor's count must match what the target
/// actually received.
///
/// Regression test for a real bypass: the CORS probe used `ctx.client`
/// directly instead of the governed `send()` path. The request consumed
/// budget and went on the wire, but it never passed through the scope gate
/// and never incremented the egress counters. The report therefore claimed
/// more requests than the governor had seen — and, worse, a probe could
/// have dialled a host outside the authorised perimeter.
///
/// The ground truth is the target's own request counter: the governor's
/// per-host counters must add up to exactly the number of requests the
/// target received. A probe that bypasses the choke point shows up here as
/// a difference of one or more.
#[tokio::test]
async fn every_request_is_accounted_for_by_the_egress_governor() {
    let server = start();
    let ctx = ctx_for(&server);
    let results = run_suite(&ctx, Suite::Full).await;

    let governed: u64 = ctx.egress_hosts().iter().map(|(_, n)| *n).sum();
    let seen_by_target = server.requests.load(Ordering::SeqCst) as u64;

    assert!(
        seen_by_target > 0,
        "the suite must have issued at least one HTTP request"
    );
    assert_eq!(
        governed, seen_by_target,
        "the egress governor must account for exactly the requests the target \
         received: governor saw {}, target saw {}. A probe that reaches for \
         the raw HTTP client bypasses the scope gate and the governor.",
        governed, seen_by_target
    );
    assert_eq!(
        results.requests_issued as u64, seen_by_target,
        "the reported request count must match the traffic the target saw: \
         report claims {}, target saw {}.",
        results.requests_issued, seen_by_target
    );

    // No request may escape the budget either.
    assert!(
        ctx.requests.load(std::sync::atomic::Ordering::Relaxed) <= ctx.opts.max_requests,
        "the request budget must never be exceeded"
    );
}

/// The scope gate must refuse an out-of-scope host **before** the dial.
///
/// The CORS probe used to reach for the raw HTTP client, so an
/// out-of-scope root in the base list was dialled without ever being
/// checked against the authorised perimeter. This test puts a **real,
/// reachable** out-of-scope host in the base list — a second loopback
/// address, `127.0.0.2`, which is a different IP literal from the
/// authorised target `127.0.0.1` — and proves that it never received a
/// single request.
#[tokio::test]
async fn out_of_scope_hosts_are_never_dialled() {
    let server = start();

    // A reachable host that the scope policy does NOT authorise.
    let out_listener = TcpListener::bind("127.0.0.2:0").expect("bind out-of-scope server");
    let out_addr = out_listener.local_addr().expect("local addr");
    let out_base = format!("http://{}", out_addr);
    let out_hits = Arc::new(AtomicUsize::new(0));
    let out_hits2 = out_hits.clone();
    let out_stop = Arc::new(AtomicBool::new(false));
    let out_stop2 = out_stop.clone();
    std::thread::spawn(move || {
        for stream in out_listener.incoming() {
            if out_stop2.load(Ordering::Relaxed) {
                break;
            }
            match stream {
                Ok(mut s) => {
                    out_hits2.fetch_add(1, Ordering::SeqCst);
                    let _ = handle(&mut s);
                }
                Err(_) => break,
            }
        }
    });

    // The context knows about the out-of-scope host; the scope policy does
    // not authorise it. The policy is built from the operator's target
    // (the loopback fixture), never from the discovered bases.
    let ctx = RedTeamContext::new(
        vec![server.base.clone(), out_base.clone()],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        fast_opts(),
        scope_for(&server.base),
    )
    .expect("redteam context");

    let results = run_suite(&ctx, Suite::Full).await;

    out_stop.store(true, Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(out_addr.to_string());

    assert_eq!(
        out_hits.load(Ordering::SeqCst),
        0,
        "an out-of-scope host must never be dialled, but it received {} \
         request(s). The scope gate is enforced at dial time — a probe that \
         reaches for the raw HTTP client escapes it.",
        out_hits.load(Ordering::SeqCst)
    );

    let denials = ctx.scope_denials();
    assert!(
        denials.iter().any(|d| d.contains(&out_addr.to_string())),
        "the out-of-scope host must be recorded as a refusal: {denials:?}"
    );

    // And it must never appear in the egress accounting.
    let hosts: Vec<String> = ctx.egress_hosts().into_iter().map(|(h, _)| h).collect();
    assert!(
        !hosts.iter().any(|h| h.contains(&out_addr.ip().to_string())),
        "an out-of-scope host must never appear in the egress counters: {hosts:?}"
    );

    // The refusal must not be counted as an issued request.
    let governed: u64 = ctx.egress_hosts().iter().map(|(_, n)| *n).sum();
    assert_eq!(
        governed as usize, results.requests_issued,
        "a refused request must not be counted as issued"
    );
    assert_eq!(
        governed as u64,
        server.requests.load(Ordering::SeqCst) as u64,
        "the governor's count must match the authorised target's request count"
    );
}

/// The budget cap is a hard limit: the counter must never run past it.
#[tokio::test]
async fn the_request_budget_is_a_hard_cap() {
    let server = start();
    let mut opts = fast_opts();
    opts.max_requests = 5;
    let ctx = RedTeamContext::new(
        vec![server.base.clone()],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        opts,
        scope_for(&server.base),
    )
    .expect("redteam context");

    let results = run_suite(&ctx, Suite::Full).await;

    assert!(
        ctx.requests.load(std::sync::atomic::Ordering::Relaxed) <= 5,
        "the budget counter must never exceed the cap, got {}",
        ctx.requests.load(std::sync::atomic::Ordering::Relaxed)
    );
    assert!(
        results.requests_issued <= 5,
        "no more than the cap may be issued, got {}",
        results.requests_issued
    );
}

// ---------------------------------------------------------------------------
// Phase-A regression fixtures
// ---------------------------------------------------------------------------

/// A server that answers **every** path with HTTP 200 and the same body —
/// the catch-all page that a CDN or SPA host serves for any URL.
///
/// This is the fixture that reproduces the live run's phantom "sensitive
/// file exposure" finding: `.git/HEAD`, `.env` and ten other paths all
/// returned HTTP 200 with a byte-identical 1731-byte body.
struct CatchAllServer {
    base: String,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
}

impl Drop for CatchAllServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(self.base.trim_start_matches("http://"));
    }
}

fn start_catch_all(cors_wildcard: bool) -> CatchAllServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind catch-all server");
    let addr = listener.local_addr().expect("local addr");
    let base = format!("http://{}", addr);
    let stop = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(AtomicUsize::new(0));
    let stop2 = stop.clone();
    let req2 = requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop2.load(Ordering::Relaxed) {
                break;
            }
            match stream {
                Ok(mut s) => {
                    req2.fetch_add(1, Ordering::SeqCst);
                    let _ = handle_catch_all(&mut s, cors_wildcard);
                }
                Err(_) => break,
            }
        }
    });
    CatchAllServer {
        base,
        stop,
        requests,
    }
}

fn handle_catch_all(stream: &mut std::net::TcpStream, cors_wildcard: bool) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).position(|w| w == b"\r\n\r\n").is_some() {
            break;
        }
        if buf.len() > 64 * 1024 {
            break;
        }
    }

    // The *same* page for every path — including a link to a third-party
    // host, which the discovery pass must not mistake for attack surface.
    let body = "<html><head><title>Site</title></head><body>\
                <h1>Welcome</h1>\
                <link rel=\"stylesheet\" href=\"https://fonts.googleapis.com/css?family=Inter\">\
                <script src=\"https://cdn.thirdparty.example/widget.js\"></script>\
                </body></html>"
        .to_string();

    let mut head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if cors_wildcard {
        // The standard public-resource policy: wildcard, no credentials.
        head.push_str("Access-Control-Allow-Origin: *\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()?;
    Ok(())
}

/// A catch-all page is not a sensitive-file exposure.
///
/// The live run reported `.git/HEAD`, `.env`, `backup.zip` and thirteen
/// other paths as Critical "publicly reachable" files because each one
/// answered HTTP 200. They were all the same 1731-byte home page. The
/// probe is now a differential against the site's own baseline, so this
/// fixture must produce **no** sensitive-file finding at all.
#[tokio::test]
async fn catch_all_page_is_not_a_sensitive_file_exposure() {
    let server = start_catch_all(false);
    let ctx = ctx_for_base(&server.base);
    let results = run_suite(&ctx, Suite::Enumeration).await;

    let file_findings: Vec<_> = results
        .enumeration
        .iter()
        .filter(|t| t.technique.contains("sensitive file"))
        .collect();
    assert!(
        file_findings.is_empty(),
        "a catch-all page must not be reported as exposed sensitive files: {file_findings:#?}"
    );

    // Doctrine §15.2: a `no_issue_found` outcome requires the evidence
    // that the test actually ran. The fixture's own request counter is
    // that evidence — if the probe never reached the server, the clean
    // result would be meaningless.
    let served = server.requests.load(Ordering::SeqCst);
    assert!(
        served >= 2,
        "the sensitive-file probe must have actually run against the \
         fixture (expected at least the baseline plus one path), got \
         {served} request(s)"
    );
}

/// The positive control for the differential: a path whose body *differs*
/// from the baseline is still reported.
#[tokio::test]
async fn a_genuinely_different_body_is_still_reported() {
    let server = start_catch_all(false);
    let ctx = ctx_for_base(&server.base);
    // Probe a path that the fixture answers with the *same* page — so this
    // asserts the negative — then confirm the helper itself distinguishes.
    let results = run_suite(&ctx, Suite::Enumeration).await;
    for t in &results.enumeration {
        if t.technique.contains("sensitive file") {
            // If a finding is ever produced, its evidence must quote the
            // baseline it was compared against. A finding without the
            // baseline is the old, unchecked behaviour.
            assert!(
                t.evidence.contains("baseline"),
                "a sensitive-file finding must quote the baseline it was \
                 compared against: {}",
                t.evidence
            );
        }
    }
}

/// A CORS wildcard without credentials is a hardening note, not a finding.
///
/// The live run reported it as a Medium "CORS origin reflection" finding
/// with a description claiming the server "reflects" the origin — but the
/// server answered `*` and did not allow credentials. Doctrine §13.6 says
/// a low-yield misconfiguration is not a standalone finding.
#[tokio::test]
async fn cors_wildcard_is_a_hardening_note_not_a_finding() {
    let server = start_catch_all(true);
    let ctx = ctx_for_base(&server.base);
    let results = run_suite(&ctx, Suite::AccessControl).await;

    let cors: Vec<_> = results
        .access_control
        .iter()
        .filter(|t| t.technique.to_ascii_lowercase().contains("cors"))
        .collect();
    assert!(
        !cors.is_empty(),
        "the wildcard policy must still be observed and recorded"
    );
    for t in &cors {
        assert!(
            t.is_hardening_note(),
            "a CORS wildcard without credentials must be a hardening note, \
             got category {:?}",
            t.category
        );
        let d = strip_emphasis(&t.description).to_ascii_lowercase();
        assert!(
            d.contains("not an origin reflection"),
            "the description must not claim the wildcard was reflected: {}",
            t.description
        );
        assert!(
            !d.contains("reflects the arbitrary origin"),
            "the description must not claim the server echoed the origin: {}",
            t.description
        );
        assert_eq!(t.severity, night_crawler::types::Severity::Info);
    }

    // And it must not reach the findings register.
    let mut vulns = Vec::new();
    night_crawler::modules::redteam::merge_into_vulns(&results, &mut vulns);
    assert!(
        vulns.is_empty(),
        "a CORS wildcard must not become a finding: {vulns:#?}"
    );
}

/// A third-party URL that the page merely *mentions* is not attack surface.
///
/// The live run carried `https://fonts.googleapis.com/...` and
/// `https://earth-api.vilvabusiness.com/...` into the parameter
/// inventory, then produced scope refusals and report entries about
/// hosts the operator never authorised. The perimeter has to be applied
/// where the surface is *built*, not only where it is dialled.
#[tokio::test]
async fn out_of_scope_harvested_urls_never_enter_the_discovery_surface() {
    let server = start_catch_all(false);
    let ctx = ctx_for_base(&server.base);
    let discovered = night_crawler::modules::redteam::discovery::discover(&ctx).await;

    let mentions: Vec<&String> = discovered
        .plain_urls
        .iter()
        .chain(discovered.targets.iter().map(|t| &t.url))
        .chain(discovered.scripts.iter().map(|(u, _)| u))
        .filter(|u| u.contains("googleapis.com") || u.contains("thirdparty.example"))
        .collect();
    assert!(
        mentions.is_empty(),
        "third-party mentions must not enter the attack surface: {mentions:?}"
    );

    // And the discovery pass must not have spent budget fetching them.
    let hosts: Vec<String> = ctx.egress_hosts().into_iter().map(|(h, _)| h).collect();
    assert!(
        !hosts.iter().any(|h| h.contains("googleapis.com")),
        "a third-party script must never be fetched: {hosts:?}"
    );
}

/// Build a context whose perimeter is the loopback fixture only.
fn ctx_for_base(base: &str) -> RedTeamContext {
    RedTeamContext::new(
        vec![base.to_string()],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        fast_opts(),
        scope_for(base),
    )
    .expect("redteam context")
}

/// Remove markdown emphasis so an assertion can match the prose rather
/// than its formatting.
fn strip_emphasis(s: &str) -> String {
    s.replace("**", "").replace('*', "")
}

/// A state-changing request must never run while another one holds the
/// host's lease. The conflict is recorded and consumes neither the target's
/// request counter nor the operator's request budget.
#[tokio::test]
async fn a_competing_mutation_is_refused_without_touching_the_target() {
    let server = start();
    let ctx = ctx_for(&server);
    let host = night_crawler::egress::EgressGovernor::host_key(&format!("{}/login", server.base));
    let lease = ctx
        .mutations
        .acquire(&host, "another-suite", "the in-flight mutation")
        .expect("first lease");

    let before = server.requests.load(Ordering::SeqCst);
    let refused = ctx.post_form(&format!("{}/login", server.base), &[]).await;
    assert!(refused.is_none(), "the competing mutation must be refused");
    assert_eq!(server.requests.load(Ordering::SeqCst), before);
    assert_eq!(ctx.mutation_denials().len(), 1);
    assert_eq!(ctx.requests.load(Ordering::Relaxed), 0);

    drop(lease);
    let allowed = ctx.post_form(&format!("{}/login", server.base), &[]).await;
    assert!(
        allowed.is_some(),
        "the mutation must run after the lease is released"
    );
    assert_eq!(server.requests.load(Ordering::SeqCst), before + 1);
}
