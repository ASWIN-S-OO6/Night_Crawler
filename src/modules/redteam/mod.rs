//! Red-team operation modules.
//!
//! These are *active, evidence-driven validation* modules — the difference
//! between "a scanner said X" and "I proved X". Every module follows the
//! doctrine §5 evidence standard:
//!
//! * every finding cites the exact URL/parameter that was probed,
//! * every finding records the raw differential evidence that produced it,
//! * confidence is `CONFIRMED` / `LIKELY` / `POSSIBLE` / `UNCONFIRMED`,
//! * nothing is reported unless the behaviour actually differed from baseline.
//!
//! Safety rails (doctrine §1/§7):
//! * no destructive SQL (`DROP`/`UPDATE`/`DELETE`),
//! * no credential stuffing or spraying — user enumeration is bounded to a
//!   couple of differential probes against login endpoints,
//! * no external pivoting for SSRF detection (loopback differential only),
//! * strict request budget + inter-request delay so the target is never
//!   flooded.
//!
//! ARTEX-derived architecture (ported in this module):
//! * [`crate::scope::ScopePolicy`] — the **dial-time** scope gate. Every
//!   request to a target is checked against the authorised perimeter before
//!   a socket is opened, and every redirect hop is re-checked, so one
//!   `Location:` header cannot walk the scanner off-target.
//! * [`crate::egress::EgressGovernor`] — the noise governor. Per-host token
//!   bucket, jitter, per-host and global concurrency caps, and `429`/`503`
//!   backoff. It replaces the old flat global inter-request delay, which
//!   could not slow one noisy host without slowing everything.
//! * [`crate::coverage::CoverageLedger`] — the coverage ledger. Records which
//!   surface was examined against which risk class, so an *absent* finding
//!   is never read as a clean target.

pub mod access_control;
pub mod discovery;
pub mod enumeration;
pub mod exploit;
pub mod injection;
pub mod sqli;
pub mod xss;

use crate::coverage::{risk_class, CoverageEntry, CoverageLedger, CoverageOutcome};
use crate::egress::{EgressGovernor, EgressPermit, EgressProfile};
use crate::modules::api_discovery::ApiEndpoint;
use crate::scope::ScopePolicy;
use crate::types::{HttpInfo, RedTeamResults, RedTeamTest, Severity};
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Tunables for a red-team operation run.
#[derive(Debug, Clone)]
pub struct RedTeamOptions {
    /// Maximum number of distinct endpoints to probe.
    pub max_endpoints: usize,
    /// Maximum number of distinct parameters to probe per endpoint.
    pub max_params_per_endpoint: usize,
    /// Maximum number of HTTP requests the whole suite may issue.
    pub max_requests: usize,
    /// Delay between requests (politeness / anti-flood rail).
    pub delay_ms: u64,
    /// Per-request timeout.
    pub timeout: Duration,
    /// Enable time-based blind SQLi probes (slower, only used when a
    /// boolean/error signal has already been observed).
    pub allow_time_based_sqli: bool,
    /// Enable stored-XSS round-trip probes (writes a benign marker).
    pub allow_stored_xss: bool,
    /// Enable SSRF loopback-differential probes.
    pub allow_ssrf_probe: bool,
    /// Enable command-injection probes.
    pub allow_command_injection: bool,
    /// Egress noise profile (`off`, `quiet`, `balanced`, `aggressive`).
    ///
    /// The profile owns the request rate, burst, concurrency caps and
    /// backoff. When it is not `off`, the governor's pacing replaces the
    /// flat `delay_ms` sleep, because a per-host token bucket can slow a
    /// single noisy host without penalising the rest of the engagement.
    pub egress_profile: String,
    /// User agent applied to requests that carry none.
    pub user_agent: Option<String>,
}

impl Default for RedTeamOptions {
    fn default() -> Self {
        Self {
            max_endpoints: 40,
            max_params_per_endpoint: 6,
            max_requests: 450,
            delay_ms: 120,
            timeout: Duration::from_secs(10),
            allow_time_based_sqli: true,
            allow_stored_xss: true,
            allow_ssrf_probe: true,
            allow_command_injection: true,
            egress_profile: "balanced".to_string(),
            user_agent: Some(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36 NightCrawler/RedTeam"
                    .to_string(),
            ),
        }
    }
}

impl RedTeamOptions {
    /// Preset for a focused SQL injection assessment.
    pub fn sqli_only() -> Self {
        Self {
            max_endpoints: 25,
            max_params_per_endpoint: 8,
            max_requests: 260,
            ..Default::default()
        }
    }

    /// Preset for a focused cross-site scripting assessment.
    pub fn xss_only() -> Self {
        Self {
            max_endpoints: 30,
            max_params_per_endpoint: 8,
            max_requests: 300,
            ..Default::default()
        }
    }

    /// Preset for a focused broken-access-control / IDOR assessment.
    pub fn access_control_only() -> Self {
        Self {
            max_endpoints: 30,
            max_params_per_endpoint: 5,
            max_requests: 240,
            ..Default::default()
        }
    }

    /// Preset for a focused enumeration assessment.
    pub fn enumeration_only() -> Self {
        Self {
            max_endpoints: 25,
            max_params_per_endpoint: 6,
            max_requests: 200,
            ..Default::default()
        }
    }
}

/// Per-(surface, risk class) probe accounting.
///
/// The ledger is only written at the *end* of a suite: counting every
/// request individually would drown the ledger in noise, and recording an
/// outcome per request would make "this surface was examined for SQLi" an
/// assertion rather than a fact.
#[derive(Debug, Default, Clone)]
pub struct ProbeStats {
    /// Requests actually issued against the surface for this risk class.
    pub requests: usize,
    /// Findings produced on the surface for this risk class.
    pub findings: usize,
    /// Evidence strings captured with the findings.
    pub evidence: Vec<String>,
}

/// Shared state for a red-team operation run.
pub struct RedTeamContext {
    pub client: reqwest::Client,
    /// Root URLs (scheme://host[:port]) discovered during recon.
    pub bases: Vec<String>,
    /// Concrete URLs to probe (web roots + discovered paths + API endpoints).
    pub urls: Vec<String>,
    /// API endpoints discovered by the API module.
    pub api_endpoints: Vec<ApiEndpoint>,
    /// HTTP metadata for each discovered web root.
    pub http_infos: Vec<HttpInfo>,
    pub opts: RedTeamOptions,
    /// Request counter shared across modules so the budget is global.
    ///
    /// This counts requests **admitted** by the budget: every request that
    /// passed the cap check, whether or not it was later refused by the
    /// scope gate. It never exceeds `opts.max_requests`.
    pub requests: std::sync::atomic::AtomicUsize,
    /// Requests actually put on the wire.
    ///
    /// This is the honest "requests issued" number: admitted requests that
    /// passed the scope gate and were dispatched. The difference between
    /// `requests` and `dialed` is exactly the number of requests the scope
    /// gate refused (or that failed to obtain an egress permit).
    pub dialed: std::sync::atomic::AtomicUsize,
    /// The dial-time scope gate (ARTEX `intercept/target_gate.go`).
    pub scope: Arc<ScopePolicy>,
    /// The egress noise governor (ARTEX `egress/`).
    pub egress: Arc<EgressGovernor>,
    /// Per-(surface, risk class) probe accounting.
    pub probes: Mutex<HashMap<(String, String), ProbeStats>>,
    /// Exclusive per-host mutation leases. Read-only probes can run in
    /// parallel; two state-changing operations on one host cannot.
    pub mutations: Arc<crate::mutation::MutationLeaseBook>,
    /// Competing mutations refused by the lease book.
    pub mutation_denials: Mutex<Vec<String>>,
    /// The risk class the currently-running suite covers.
    pub current_risk: Mutex<String>,
}

impl RedTeamContext {
    /// Build a context from the recon evidence collected so far.
    ///
    /// `scope` is the **operator's** authorised perimeter. It is passed in
    /// rather than derived from the discovered bases, because a host found
    /// during recon must never be able to widen the scope by itself.
    pub fn new(
        bases: Vec<String>,
        urls: Vec<String>,
        api_endpoints: Vec<ApiEndpoint>,
        http_infos: Vec<HttpInfo>,
        opts: RedTeamOptions,
        scope: Arc<ScopePolicy>,
    ) -> Result<Self> {
        let profile = EgressProfile::by_name(&opts.egress_profile)
            .unwrap_or_else(EgressProfile::balanced)
            .with_user_agent(opts.user_agent.clone());

        let client = reqwest::Client::builder()
            .user_agent(
                opts.user_agent
                    .clone()
                    .unwrap_or_else(|| "NightCrawler/RedTeam".to_string()),
            )
            .danger_accept_invalid_certs(true)
            // Redirects are re-checked against the scope gate: an in-scope
            // host must not be able to bounce the scanner to a third party.
            .redirect(scope.redirect_policy())
            .timeout(opts.timeout)
            .build()?;

        let mut seen = HashSet::new();
        let mut bases = bases;
        bases.retain(|b| seen.insert(b.clone()));
        let mut urls = urls;
        urls.retain(|u| seen.insert(u.clone()));

        Ok(Self {
            client,
            bases,
            urls,
            api_endpoints,
            http_infos,
            opts,
            requests: std::sync::atomic::AtomicUsize::new(0),
            dialed: std::sync::atomic::AtomicUsize::new(0),
            scope,
            egress: Arc::new(EgressGovernor::new(profile)),
            probes: Mutex::new(HashMap::new()),
            mutations: crate::mutation::MutationLeaseBook::new(Duration::from_secs(120)),
            mutation_denials: Mutex::new(Vec::new()),
            current_risk: Mutex::new(String::new()),
        })
    }

    /// True while the global request budget still allows another probe.
    pub fn budget_left(&self) -> bool {
        self.requests.load(std::sync::atomic::Ordering::Relaxed) < self.opts.max_requests
    }

    /// Count one issued request against the global budget.
    ///
    /// Returns `false` when the operator's cap has been reached, in which
    /// case the counter is **not** incremented.
    ///
    /// The previous implementation used `fetch_add` and compared
    /// afterwards, which kept incrementing the counter past the cap. No
    /// extra request was actually sent, but the counter — and therefore
    /// the "requests issued" figure in the report — grew without bound and
    /// contradicted the operator's stated cap. The compare-exchange loop
    /// below makes the counter an exact count of admitted requests that
    /// can never exceed `max_requests`.
    pub fn count_request(&self) -> bool {
        use std::sync::atomic::Ordering;
        let mut cur = self.requests.load(Ordering::Relaxed);
        loop {
            if cur >= self.opts.max_requests {
                return false;
            }
            match self.requests.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Politeness delay between probes.
    ///
    /// Skipped when the egress governor is active: the governor's per-host
    /// token bucket already paces the traffic, and paying both would halve
    /// the effective request rate.
    pub async fn pace(&self) {
        if self.egress.profile().rps > 0.0 {
            return;
        }
        if self.opts.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.opts.delay_ms)).await;
        }
    }

    /// True when at least one web root is known.
    pub fn has_web(&self) -> bool {
        !self.bases.is_empty() || !self.urls.is_empty()
    }

    /// The single choke point every target request passes through.
    ///
    /// The order is deliberate:
    ///
    /// 1. **Budget** — never exceed the operator's request cap.
    /// 2. **Scope** — never dial a host outside the authorised perimeter.
    ///    A refusal is recorded as scope-enforcement evidence.
    /// 3. **Egress** — pace the host, take an in-flight slot, then send.
    ///
    /// The returned permit keeps the concurrency slot occupied until the
    /// caller has consumed the response body, so the per-host cap bounds
    /// *downloads*, not just header reads.
    pub async fn send(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<(String, String)>,
    ) -> Option<(reqwest::Response, EgressPermit)> {
        self.send_with_headers(method, url, body, &[]).await
    }

    /// The same governed choke point, with extra request headers.
    ///
    /// Some probes must present a specific request shape to the target —
    /// the CORS check needs an `Origin:` header, the method-consistency
    /// check needs `OPTIONS`. Those headers change *what* is asked, never
    /// *whether* it is asked: the budget check, the scope check and the
    /// egress pacing still apply, in that order, exactly as for a plain
    /// request.
    ///
    /// This exists so that a probe that needs a special header cannot
    /// escape the perimeter by reaching for `ctx.client` directly. A
    /// module that used the raw client would silently skip the scope gate
    /// and the egress governor — the two controls that make the engagement
    /// bounded and safe.
    pub async fn send_with_headers(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<(String, String)>,
        headers: &[(&str, &str)],
    ) -> Option<(reqwest::Response, EgressPermit)> {
        let key = EgressGovernor::host_key(url);
        // Mutation arbitration happens **before** budget accounting: a
        // competing state-changing request was never admitted and must not
        // consume the operator's request budget. The lease is dropped on
        // every early return below, so an out-of-scope or failed request
        // cannot hold the host forever.
        let mutation_lease = if crate::mutation::classify_http(&method, body.is_some())
            == crate::mutation::RequestClass::Mutating
        {
            let owner = {
                let risk = self.current_risk();
                if risk.is_empty() {
                    "redteam".to_string()
                } else {
                    risk
                }
            };
            match self
                .mutations
                .acquire(&key, &owner, "state-changing request")
            {
                Ok(lease) => Some(lease),
                Err(conflict) => {
                    let message = conflict.to_string();
                    match self.mutation_denials.lock() {
                        Ok(mut denials) => denials.push(message),
                        Err(poison) => poison.into_inner().push(message),
                    }
                    return None;
                }
            }
        } else {
            None
        };

        if !self.count_request() {
            return None;
        }
        if let Err(_v) = self.scope.check_url(url) {
            // The denial is recorded inside the scope policy; surfacing it
            // here keeps the engine from silently treating the refusal as a
            // network error.
            return None;
        }

        self.egress.wait(&key).await;
        let mut permit = self.egress.acquire(&key).await?;
        if let Some(lease) = mutation_lease {
            permit.attach_mutation(lease);
        }

        let mut req = self.client.request(method, url);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        if let Some((content_type, payload)) = body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(payload);
        }
        // The request is now past the budget, the scope gate and the egress
        // permit — it is about to go on the wire. Count it as issued here,
        // at the last possible moment before the dial, so the reported
        // number can never include a request that was refused upstream.
        self.dialed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match req.send().await {
            Ok(resp) => Some((resp, permit)),
            Err(_) => None,
        }
    }

    /// A governed GET.
    pub async fn get(&self, url: &str) -> Option<(reqwest::Response, EgressPermit)> {
        self.send(reqwest::Method::GET, url, None).await
    }

    /// A governed form POST.
    pub async fn post_form(
        &self,
        url: &str,
        fields: &[(String, String)],
    ) -> Option<(reqwest::Response, EgressPermit)> {
        let body = fields
            .iter()
            .map(|(k, v)| format!("{}={}", form_urlencode(k), form_urlencode(v)))
            .collect::<Vec<_>>()
            .join("&");
        self.send(
            reqwest::Method::POST,
            url,
            Some(("application/x-www-form-urlencoded".to_string(), body)),
        )
        .await
    }

    /// Note that a request was issued against a surface.
    pub fn note_request(&self, url: &str) {
        let risk = self.current_risk();
        if risk.is_empty() {
            return;
        }
        let surface = surface_key(url);
        let mut probes = match self.probes.lock() {
            Ok(p) => p,
            Err(p) => p.into_inner(),
        };
        probes.entry((surface, risk)).or_default().requests += 1;
    }

    /// Note that a finding was produced on a surface.
    pub fn note_finding(&self, url: &str, evidence: &str) {
        let risk = self.current_risk();
        if risk.is_empty() {
            return;
        }
        let surface = surface_key(url);
        let mut probes = match self.probes.lock() {
            Ok(p) => p,
            Err(p) => p.into_inner(),
        };
        let entry = probes.entry((surface, risk)).or_default();
        entry.findings += 1;
        if !evidence.trim().is_empty() && entry.evidence.len() < 4 {
            entry.evidence.push(evidence.trim().to_string());
        }
    }

    /// Set the risk class the next suite covers.
    pub fn set_current_risk(&self, risk: &str) {
        let mut r = match self.current_risk.lock() {
            Ok(r) => r,
            Err(p) => p.into_inner(),
        };
        *r = risk.to_string();
    }

    /// The risk class the current suite covers.
    pub fn current_risk(&self) -> String {
        match self.current_risk.lock() {
            Ok(r) => r.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// Scope-enforcement evidence collected during this run.
    pub fn scope_denials(&self) -> Vec<String> {
        self.scope.denials()
    }

    /// Per-host request counters, for the report.
    pub fn egress_hosts(&self) -> Vec<(String, u64)> {
        self.egress
            .snapshot()
            .into_iter()
            .map(|h| (h.host, h.sent))
            .collect()
    }

    /// Competing mutations refused by the per-host lease book.
    pub fn mutation_denials(&self) -> Vec<String> {
        match self.mutation_denials.lock() {
            Ok(denials) => denials.clone(),
            Err(poison) => poison.into_inner().clone(),
        }
    }

    /// The egress profile in force.
    pub fn egress_profile(&self) -> String {
        self.egress.profile_name().to_string()
    }
}

/// The normalised identity of a probed surface.
///
/// The query string is dropped: `/users?id=1` and `/users?id=2` are the same
/// *surface* examined against the same risk class. Without this
/// normalisation the coverage ledger would report dozens of "different"
/// surfaces for one endpoint.
pub fn surface_key(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("");
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            let path = if u.path().is_empty() { "/" } else { u.path() };
            format!("{}://{}{}{}", u.scheme(), host, port, path)
        }
        Err(_) => url.split('?').next().unwrap_or(url).to_string(),
    }
}

/// Percent-encode a form field name or value.
fn form_urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// A parameterised URL discovered by the discovery module.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ParamTarget {
    /// Full URL including the query string.
    pub url: String,
    /// Parameter name.
    pub param: String,
    /// How the parameter was found (`link`, `form`, `javascript`, `openapi`).
    pub source: String,
}

/// Which red-team modules to execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// Everything: SQLi, XSS, access control, enumeration, injection.
    Full,
    Sqli,
    Xss,
    AccessControl,
    Enumeration,
    Injection,
    /// Exploitation: actually break into targets and extract data.
    Exploit,
}

impl Suite {
    /// Parse a module selector (CLI/TUI string) into a suite.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "full" | "redteam" | "red_team" | "all" => Some(Suite::Full),
            "sqli" | "sql_injection" | "sql" => Some(Suite::Sqli),
            "xss" | "cross_site_scripting" => Some(Suite::Xss),
            "bac" | "access_control" | "idor" | "bola" => Some(Suite::AccessControl),
            "enum" | "enumeration" => Some(Suite::Enumeration),
            "injection" | "ssti" | "ssrf" => Some(Suite::Injection),
            "exploit" | "exploitation" | "pwn" => Some(Suite::Exploit),
            _ => None,
        }
    }

    /// Canonical name.
    pub fn name(&self) -> &'static str {
        match self {
            Suite::Full => "full",
            Suite::Sqli => "sqli",
            Suite::Xss => "xss",
            Suite::AccessControl => "access_control",
            Suite::Enumeration => "enumeration",
            Suite::Injection => "injection",
            Suite::Exploit => "exploit",
        }
    }

    /// Every *concrete* suite — never includes `Full`.
    ///
    /// The agent reasons about coverage one suite at a time, so the
    /// umbrella `Full` selector is expanded into its five parts as soon as
    /// the operator's selection is normalised.
    pub fn all() -> Vec<Suite> {
        vec![
            Suite::Sqli,
            Suite::Xss,
            Suite::AccessControl,
            Suite::Enumeration,
            Suite::Injection,
            Suite::Exploit,
        ]
    }

    /// The OODA action name that executes this suite.
    pub fn action_name(&self) -> &'static str {
        match self {
            Suite::Full => "redteam_full",
            Suite::Sqli => "sqli_testing",
            Suite::Xss => "xss_testing",
            Suite::AccessControl => "access_control_testing",
            Suite::Enumeration => "enumeration",
            Suite::Injection => "injection_testing",
            Suite::Exploit => "exploit_target",
        }
    }
}

/// Run a set of red-team suites against the discovered web surface.
///
/// Discovery (crawling, parameter extraction, form harvesting) is shared
/// across every suite, so running several suites costs one crawl rather
/// than one crawl per suite. This is what makes the operator's `--module`
/// selection affordable: selecting three suites runs one discovery pass
/// and then the three selected probes.
pub async fn run_suites(ctx: &RedTeamContext, suites: &[Suite]) -> RedTeamResults {
    let started = Instant::now();
    let mut out = RedTeamResults::default();

    if !ctx.has_web() || suites.is_empty() {
        out.duration_secs = started.elapsed().as_secs();
        return out;
    }

    // Discovery is shared: every module needs the same parameter map.
    let discovered = discovery::discover(ctx).await;

    // Count what was actually probed: every URL the suite touched (target
    // URLs, object endpoints, plain pages and form actions) and every
    // distinct endpoint/parameter slot. Deriving these from the
    // parameterised targets alone reported 0 on targets that have no query
    // parameters even though the suite had issued many requests.
    let mut probed_urls: HashSet<String> = HashSet::new();
    for t in &discovered.targets {
        probed_urls.insert(t.url.clone());
    }
    for oe in &discovered.object_endpoints {
        probed_urls.insert(oe.sample.clone());
        probed_urls.insert(oe.template.clone());
    }
    for u in &discovered.plain_urls {
        probed_urls.insert(u.clone());
    }
    for f in &discovered.forms {
        probed_urls.insert(f.action.clone());
    }
    for ep in &ctx.api_endpoints {
        probed_urls.insert(ep.url.clone());
    }
    out.endpoints_tested = probed_urls.len();
    out.parameters_tested = discovered
        .targets
        .iter()
        .map(|t| (t.url.clone(), t.param.clone()))
        .collect::<HashSet<_>>()
        .len();

    for suite in suites {
        match suite {
            Suite::Full => {
                out.sqli = run_one(ctx, Suite::Sqli, &discovered).await;
                out.xss = run_one(ctx, Suite::Xss, &discovered).await;
                out.access_control = run_one(ctx, Suite::AccessControl, &discovered).await;
                out.enumeration = run_one(ctx, Suite::Enumeration, &discovered).await;
                out.injection = run_one(ctx, Suite::Injection, &discovered).await;
                // Exploitation runs against confirmed findings from the detection suites.
                // It extracts real data from vulnerable targets.
                let confirmed_findings: Vec<RedTeamTest> = out
                    .all()
                    .into_iter()
                    .filter(|t| !t.is_hardening_note())
                    .cloned()
                    .collect();
                out.exploit = run_exploit(ctx, &confirmed_findings).await;
            }
            Suite::Sqli => out.sqli = run_one(ctx, Suite::Sqli, &discovered).await,
            Suite::Xss => out.xss = run_one(ctx, Suite::Xss, &discovered).await,
            Suite::AccessControl => {
                out.access_control = run_one(ctx, Suite::AccessControl, &discovered).await
            }
            Suite::Enumeration => {
                out.enumeration = run_one(ctx, Suite::Enumeration, &discovered).await
            }
            Suite::Injection => out.injection = run_one(ctx, Suite::Injection, &discovered).await,
            Suite::Exploit => {
                // Exploitation needs findings to exploit; run detection first, then exploit.
                let detections = run_all_detections(ctx, &discovered).await;
                out.exploit = run_exploit(ctx, &detections).await;
            }
        }
    }

    // ---- coverage ledger ---------------------------------------------------
    //
    // The ledger is written *after* the suites ran, from the probe
    // accounting each suite accumulated. An absent finding is never read as
    // a clean target: every surface that was probed carries an explicit
    // outcome, and every risk class that was not exercised against a
    // surface carries an explicit gap.
    out.coverage = build_coverage(ctx, &discovered, suites);
    out.scope_denials = ctx.scope_denials();
    out.egress_profile = ctx.egress_profile();
    out.egress_hosts = ctx.egress_hosts();
    out.mutation_denials = ctx.mutation_denials();

    // The reported figure is the number of requests that actually went on
    // the wire — not the number of requests that merely consumed budget.
    // A request refused by the scope gate was never issued, so counting it
    // would tell the operator the engagement touched a host it did not.
    out.requests_issued = ctx.dialed.load(std::sync::atomic::Ordering::Relaxed);
    out.duration_secs = started.elapsed().as_secs();
    out
}

/// Run one suite with the context's risk-class attribution switched on.
async fn run_one(
    ctx: &RedTeamContext,
    suite: Suite,
    discovered: &discovery::Discovered,
) -> Vec<RedTeamTest> {
    ctx.set_current_risk(risk_class_for(suite));
    let tests = match suite {
        Suite::Sqli => sqli::run(ctx, discovered).await,
        Suite::Xss => xss::run(ctx, discovered).await,
        Suite::AccessControl => access_control::run(ctx, discovered).await,
        Suite::Enumeration => enumeration::run(ctx, discovered).await,
        Suite::Injection => injection::run(ctx, discovered).await,
        Suite::Full => Vec::new(),
        Suite::Exploit => Vec::new(),
    };
    // Attribute the findings to the surfaces they were produced on.
    for t in &tests {
        ctx.note_finding(&t.target_url, &t.evidence);
    }
    tests
}

/// The coverage-ledger risk class a suite covers.
pub fn risk_class_for(suite: Suite) -> &'static str {
    match suite {
        Suite::Sqli => risk_class::SQLI,
        Suite::Xss => risk_class::XSS,
        Suite::AccessControl => risk_class::ACCESS_CONTROL,
        Suite::Enumeration => risk_class::ENUMERATION,
        Suite::Injection => risk_class::INJECTION,
        Suite::Full => "full",
        Suite::Exploit => "exploit",
    }
}

/// Every surface the suites could have examined.
fn candidate_surfaces(ctx: &RedTeamContext, discovered: &discovery::Discovered) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |u: &str| {
        let s = surface_key(u);
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    };
    for b in &ctx.bases {
        push(b);
    }
    for u in &ctx.urls {
        push(u);
    }
    for t in &discovered.targets {
        push(&t.url);
    }
    for u in &discovered.plain_urls {
        push(u);
    }
    for f in &discovered.forms {
        push(&f.action);
    }
    for oe in &discovered.object_endpoints {
        push(&oe.sample);
    }
    for ep in &ctx.api_endpoints {
        push(&ep.url);
    }
    out
}

/// Why a risk class does not apply to a surface.
///
/// `None` means "applicable — the absence of a probe is a gap". `Some(reason)`
/// means "not applicable — recorded with its reason so it is not a gap".
fn applicability(risk: &str, surface: &str, discovered: &discovery::Discovered) -> Option<String> {
    match risk {
        risk_class::SQLI | risk_class::XSS | risk_class::INJECTION => {
            // Injection-style classes need an input the request carries.
            let has_param = discovered
                .targets
                .iter()
                .any(|t| surface_key(&t.url) == surface);
            if has_param {
                None
            } else {
                Some(format!(
                    "surface '{surface}' exposes no query parameter to carry an injected value"
                ))
            }
        }
        risk_class::ACCESS_CONTROL => {
            // Broken access control needs an object identifier that can be
            // swapped for another tenant's.
            let has_object = discovered
                .object_endpoints
                .iter()
                .any(|oe| surface_key(&oe.sample) == surface);
            if has_object {
                None
            } else {
                Some(format!(
                    "surface '{surface}' exposes no object identifier to substitute"
                ))
            }
        }
        risk_class::ENUMERATION => {
            // Enumeration needs an account-ish input or a login form.
            let has_account_input = discovered
                .targets
                .iter()
                .any(|t| surface_key(&t.url) == surface)
                && discovered.parameter_names.iter().any(|p| {
                    let l = p.to_ascii_lowercase();
                    l.contains("user")
                        || l.contains("login")
                        || l.contains("email")
                        || l.contains("account")
                        || l.contains("name")
                });
            let has_login_form = discovered
                .forms
                .iter()
                .any(|f| surface_key(&f.action) == surface && f.password_field);
            if has_account_input || has_login_form {
                None
            } else {
                Some(format!(
                    "surface '{surface}' exposes no account-like parameter or login form"
                ))
            }
        }
        _ => None,
    }
}

/// Build the coverage ledger from the probe accounting.
fn build_coverage(
    ctx: &RedTeamContext,
    discovered: &discovery::Discovered,
    suites: &[Suite],
) -> Vec<CoverageEntry> {
    let mut ledger = CoverageLedger::new();
    let selected: HashSet<&str> = suites.iter().map(|s| risk_class_for(*s)).collect();

    // 1. Every (surface, risk class) pair that was actually exercised.
    let probes = match ctx.probes.lock() {
        Ok(p) => p.clone(),
        Err(p) => p.into_inner().clone(),
    };
    for ((surface, risk), stats) in probes {
        if stats.requests == 0 {
            continue;
        }
        if stats.findings > 0 {
            let evidence = if stats.evidence.is_empty() {
                format!(
                    "{} request(s) issued; {} finding(s) reported",
                    stats.requests, stats.findings
                )
            } else {
                stats.evidence.join(" | ")
            };
            ledger.record_outcome(&surface, &risk, CoverageOutcome::Reported, &evidence, "");
        } else {
            ledger.record_outcome(
                &surface,
                &risk,
                CoverageOutcome::NoIssueFound,
                &format!(
                    "{} differential request(s) issued against this surface for the '{}' risk class; no behavioural difference from the baseline was observed",
                    stats.requests, risk
                ),
                "",
            );
        }
    }

    // 2. Every surface × required risk class that was *not* exercised.
    //    A pair that does not apply is recorded with its reason; a pair
    //    that applies but was not exercised is an honest gap.
    for surface in candidate_surfaces(ctx, discovered) {
        for rc in risk_class::all_web() {
            if !selected.contains(rc) {
                continue;
            }
            let already = ledger
                .entries
                .iter()
                .any(|e| e.surface == surface && e.risk_area == rc);
            if already {
                continue;
            }
            match applicability(rc, &surface, discovered) {
                Some(reason) => ledger.record_outcome(
                    &surface,
                    rc,
                    CoverageOutcome::NotApplicable,
                    "",
                    &reason,
                ),
                None => ledger.record_outcome(
                    &surface,
                    rc,
                    // `NotExercised`, not `NeedsFollowUp`: no test ran
                    // against this surface for this risk class. Calling an
                    // absent pass "inconclusive" would tell the operator
                    // that a probe fired and gave an ambiguous answer.
                    CoverageOutcome::NotExercised,
                    "",
                    &format!(
                        "the '{}' risk class was not exercised against this surface during this engagement",
                        rc
                    ),
                ),
            }
        }
    }

    ledger.entries
}

/// Run every detection suite against the discovered surface, returning
/// all confirmed findings (no hardening notes) for exploitation.
pub async fn run_all_detections(
    ctx: &RedTeamContext,
    discovered: &discovery::Discovered,
) -> Vec<RedTeamTest> {
    let mut findings: Vec<RedTeamTest> = Vec::new();
    findings.extend(sqli::run(ctx, discovered).await);
    findings.extend(xss::run(ctx, discovered).await);
    findings.extend(access_control::run(ctx, discovered).await);
    findings.extend(enumeration::run(ctx, discovered).await);
    findings.extend(injection::run(ctx, discovered).await);
    findings
}

/// Run exploitation against confirmed findings, extracting real data.
pub async fn run_exploit(
    ctx: &RedTeamContext,
    findings: &[RedTeamTest],
) -> Vec<RedTeamTest> {
    let Ok(results) = exploit::exploit_findings(ctx, findings).await else {
        return Vec::new();
    };

    let mut out: Vec<RedTeamTest> = Vec::new();
    for result in results {
        if !result.success {
            continue;
        }
        for ev in &result.evidence {
            out.push(RedTeamTest {
                category: "exploit".to_string(),
                technique: ev.technique.clone(),
                target_url: ev.target.clone(),
                parameter: None,
                payload: format!("exploit:{}", ev.technique),
                severity: ev.severity,
                confidence: ev.confidence.clone(),
                evidence: ev.extracted.clone(),
                description: format!(
                    "Exploited {} — {}",
                    ev.technique, ev.extracted
                ),
                remediation: "Patch the underlying vulnerability and review access controls.".into(),
                mitre: Some("T1190".into()),
                cwe: Some("CWE-89".into()),
                cvss: Some(match ev.severity {
                    Severity::Critical => 9.8,
                    Severity::High => 8.1,
                    Severity::Medium => 5.3,
                    Severity::Low => 3.1,
                    Severity::Info => 1.0,
                }),
            });
        }
    }
    out
}

/// Run a single red-team suite.
pub async fn run_suite(ctx: &RedTeamContext, suite: Suite) -> RedTeamResults {
    run_suites(ctx, &[suite]).await
}

/// Merge red-team results into the primary findings list so the report's
/// findings table, severity counts, risk score and heatmaps include them.
///
/// Hardening notes (doctrine §13.6) are **not** promoted: they are real
/// observations, but a permissive-CORS wildcard is not a vulnerability
/// and must not inflate the findings count or the risk score. They stay
/// in `results` and are rendered in their own section.
pub fn merge_into_vulns(results: &RedTeamResults, vulns: &mut Vec<crate::types::VulnFinding>) {
    for t in results.all() {
        if t.is_hardening_note() {
            continue;
        }
        let v = t.to_vuln();
        if !vulns
            .iter()
            .any(|existing| existing.title == v.title && existing.affected == v.affected)
        {
            vulns.push(v);
        }
    }
}
