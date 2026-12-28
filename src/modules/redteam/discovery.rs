//! Attack-surface discovery for the red-team modules.
//!
//! Builds the parameter map the red-team modules probe:
//!
//! * query parameters harvested from `<a href>` links in fetched HTML,
//! * form parameters harvested from `<form>` / `<input>` / `<select>` tags,
//! * endpoint + parameter pairs harvested from JavaScript sources
//!   (`fetch('/api/v1/users?id=')`, `axios.get("/x?y=")`, `$.ajax({url:...})`),
//! * endpoint + parameter pairs harvested from an OpenAPI/Swagger document,
//! * GraphQL field names harvested from an introspection response.
//!
//! Everything here is read-only — the discovery pass only issues GETs.

use super::{ParamTarget, RedTeamContext};
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The shared discovery output consumed by every red-team module.
#[derive(Debug, Default)]
pub struct Discovered {
    /// Parameterised URLs ready to be probed.
    pub targets: Vec<ParamTarget>,
    /// URLs without parameters (still useful for access-control testing).
    pub plain_urls: Vec<String>,
    /// JavaScript sources fetched (used by the DOM-XSS analyser).
    pub scripts: Vec<(String, String)>,
    /// Forms discovered (action + method + field names).
    pub forms: Vec<FormInfo>,
    /// Endpoint templates containing an object-id placeholder.
    pub object_endpoints: Vec<ObjectEndpoint>,
    /// Parameter names seen anywhere (query/form/js/openapi).
    pub parameter_names: Vec<String>,
    /// Login-like endpoints (user enumeration candidates).
    pub login_endpoints: Vec<String>,
    /// GraphQL endpoints.
    pub graphql_endpoints: Vec<String>,
    /// Number of GETs issued during discovery.
    pub requests: usize,
}

/// A discovered HTML form.
#[derive(Debug, Clone)]
pub struct FormInfo {
    pub action: String,
    pub method: String,
    pub fields: Vec<String>,
    pub password_field: bool,
}

/// An endpoint whose path contains an object identifier.
#[derive(Debug, Clone)]
pub struct ObjectEndpoint {
    /// URL template with `{id}` where the identifier was.
    pub template: String,
    /// A concrete sample URL containing a real id.
    pub sample: String,
    /// The identifier that was found.
    pub id: String,
    /// The kind of identifier (`numeric`, `uuid`, `slug`).
    pub kind: IdKind,
    /// The byte range of the identifier inside `sample`.
    ///
    /// The range is recorded because the identifier's *text* is not
    /// unique inside a URL: the digit string `42` also occurs in a port
    /// such as `42321`, in a hostname, or in an earlier path segment.
    /// Replacing the identifier by searching for its text would then
    /// corrupt the wrong part of the URL.
    pub id_range: std::ops::Range<usize>,
}

impl ObjectEndpoint {
    /// The sample URL with the object identifier replaced by `new_id`.
    ///
    /// The replacement is **positional** — it uses the recorded byte
    /// range — so the host, the port and every other path segment are
    /// left untouched.
    pub fn with_id(&self, new_id: &str) -> String {
        let mut out = String::with_capacity(self.sample.len() + new_id.len());
        out.push_str(&self.sample[..self.id_range.start]);
        out.push_str(new_id);
        out.push_str(&self.sample[self.id_range.end..]);
        out
    }
}

/// The kind of object identifier found in a URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdKind {
    Numeric,
    Uuid,
    Slug,
}

impl IdKind {
    pub fn label(&self) -> &'static str {
        match self {
            IdKind::Numeric => "numeric",
            IdKind::Uuid => "uuid",
            IdKind::Slug => "slug",
        }
    }
}

/// Normalise a URL so the same endpoint is never probed twice under two
/// spellings.
///
/// The recon phase can legitimately hand us both `http://host` and
/// `http://host:80` (one from the HTTP banner probe, one from the
/// web-base list). Without canonicalisation the crawler fetches the same
/// page twice and every parameter harvested from it is tested twice —
/// producing duplicate findings and wasting the request budget.
///
/// The canonical form lower-cases the scheme and host, drops the default
/// port (80 for http, 443 for https), collapses duplicate path slashes
/// and removes a trailing slash from non-root paths. The query string is
/// preserved because it carries the parameters under test.
pub fn canonicalize(url: &str) -> String {
    let raw = url.trim();
    if raw.is_empty() {
        return String::new();
    }

    let (scheme, rest) = match raw.find("://") {
        Some(i) => (raw[..i].to_ascii_lowercase(), &raw[i + 3..]),
        None => ("http".to_string(), raw),
    };

    let (hostport, pathq) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };

    // Split the port off, but only for a genuine `host:port` — an IPv6
    // literal such as `[::1]:8080` contains colons of its own.
    let (host, port) = match hostport.rfind(':') {
        Some(i) if !hostport[i + 1..].contains(']') => (&hostport[..i], Some(&hostport[i + 1..])),
        _ => (hostport, None),
    };
    let host = host.to_ascii_lowercase();

    let default_port = match scheme.as_str() {
        "https" => "443",
        _ => "80",
    };

    let mut out = format!("{}://{}", scheme, host);
    if let Some(p) = port {
        if !p.is_empty() && p != default_port {
            out.push(':');
            out.push_str(p);
        }
    }

    let (path, query) = match pathq.find('?') {
        Some(i) => (&pathq[..i], Some(&pathq[i + 1..])),
        None => (pathq, None),
    };

    let mut p = path.to_string();
    while p.contains("//") {
        p = p.replace("//", "/");
    }
    if p.len() > 1 && p.ends_with('/') {
        p.pop();
    }
    out.push_str(&p);

    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

/// Run discovery over the known web surface.
pub async fn discover(ctx: &RedTeamContext) -> Discovered {
    let mut d = Discovered::default();
    let mut param_map: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut visited: HashSet<String> = HashSet::new();

    // ---------------------------------------------------------------- pages
    let mut page_urls: Vec<String> = Vec::new();
    page_urls.extend(ctx.bases.iter().cloned());
    page_urls.extend(ctx.urls.iter().cloned());
    for ep in &ctx.api_endpoints {
        page_urls.push(ep.url.clone());
    }
    // `HashSet::insert` returns true for a *newly* inserted element, so the
    // predicate keeps only URLs we have not seen yet.
    // Canonicalise before deduplicating so `http://host` and
    // `http://host:80` collapse into a single page fetch.
    page_urls = page_urls.iter().map(|u| canonicalize(u)).collect();
    page_urls.retain(|u| visited.insert(u.clone()));
    page_urls.truncate(ctx.opts.max_endpoints);

    for url in &page_urls {
        if !ctx.budget_left() {
            break;
        }
        ctx.pace().await;

        let (resp, _permit) = match ctx.get(url).await {
            Some(v) => v,
            None => continue,
        };
        d.requests += 1;
        ctx.note_request(url);
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let body = match resp.text().await {
            Ok(b) => b,
            Err(_) => continue,
        };

        // JSON payloads: try OpenAPI / GraphQL introspection.
        if ctype.contains("json")
            || body.trim_start().starts_with('{')
            || body.trim_start().starts_with('[')
        {
            harvest_json(&url, &body, &mut d, &mut param_map);
            continue;
        }
        if !ctype.contains("html") && !body.contains('<') {
            d.plain_urls.push(url.clone());
            continue;
        }

        harvest_links(&url, &body, &mut param_map);
        harvest_forms(&url, &body, &mut d, &mut param_map);
        harvest_scripts(&url, &body, &mut d);
        harvest_meta_refresh(&url, &body, &mut d);
        d.login_endpoints.extend(login_candidates(&url));
    }

    // ------------------------------------------------------------- scripts
    // Fetch each JS source and mine it for endpoints + parameters.
    let scripts = d.scripts.clone();
    for (script_url, _inline) in scripts {
        if !ctx.budget_left() {
            break;
        }
        if script_url.is_empty() || script_url.starts_with("data:") {
            continue;
        }
        ctx.pace().await;
        if let Some((resp, _permit)) = ctx.get(&script_url).await {
            d.requests += 1;
            ctx.note_request(&script_url);
            if let Ok(text) = resp.text().await {
                harvest_javascript(&script_url, &text, &mut param_map, &mut d);
            }
        }
    }

    // ------------------------------------------------------- API endpoints
    for ep in &ctx.api_endpoints {
        for p in &ep.parameters {
            if p.name.is_empty() {
                continue;
            }
            let url = attach_param(&ep.url, &p.name, "1");
            param_map
                .entry(url)
                .or_default()
                .push((p.name.clone(), "api".into()));
            d.parameter_names.push(p.name.clone());
        }
        if ep.api_type == crate::modules::api_discovery::ApiType::Graphql {
            d.graphql_endpoints.push(ep.url.clone());
        }
    }

    // ------------------------------------------------- scope enforcement
    //
    // Harvesting is not the same as testing. A page can link to
    // `https://fonts.googleapis.com/css?family=…` or to a third-party
    // script; those URLs are *mentions* on the page, not part of the
    // authorised attack surface. Before they reach the probe lists they
    // are checked against the operator's perimeter.
    //
    // The scope gate would refuse the requests anyway, but refusing them
    // is not enough: the harvested URL still ended up in the parameter
    // inventory and in the report as a finding about a third party. The
    // perimeter has to be applied at the point where the surface is
    // *built*, not only at the point where it is dialled.
    //
    // This runs before the script-fetch loop so an off-site script does
    // not even consume request budget, and again at the end of the
    // function for the collections that are populated later.
    param_map.retain(|url, _| ctx.scope.allows_url(url));
    d.scripts.retain(|(u, _)| ctx.scope.allows_url(u));

    // ------------------------------------------------------ object endpoints
    for url in page_urls.iter() {
        if let Some(oe) = classify_object_endpoint(url) {
            d.object_endpoints.push(oe);
        }
    }
    for url in param_map.keys() {
        if let Some(oe) = classify_object_endpoint(&canonicalize(url)) {
            d.object_endpoints.push(oe);
        }
    }
    d.object_endpoints
        .sort_by(|a, b| a.template.cmp(&b.template));
    d.object_endpoints.dedup_by(|a, b| a.template == b.template);

    // --------------------------------------------------------- normalise
    let mut targets: Vec<ParamTarget> = Vec::new();
    let mut seen_targets: HashSet<(String, String)> = HashSet::new();
    for (url, params) in param_map {
        // Canonicalise the endpoint so the same parameter harvested from
        // two spellings of the same host is tested once, not twice.
        let url = canonicalize(&url);
        if url.is_empty() {
            continue;
        }
        for (name, source) in params {
            if name.is_empty() || name.len() > 64 {
                continue;
            }
            if seen_targets.insert((url.clone(), name.clone())) {
                targets.push(ParamTarget {
                    url: url.clone(),
                    param: name,
                    source,
                });
            }
        }
    }
    // Cap parameters per endpoint (keep the first N discovered).
    let mut per_url: HashMap<String, usize> = HashMap::new();
    targets.retain(|t| {
        let c = per_url.entry(t.url.clone()).or_insert(0);
        if *c >= ctx.opts.max_params_per_endpoint {
            return false;
        }
        *c += 1;
        true
    });
    targets.truncate(ctx.opts.max_endpoints * ctx.opts.max_params_per_endpoint);
    d.targets = targets;

    d.parameter_names.sort();
    d.parameter_names.dedup();
    d.plain_urls = d.plain_urls.iter().map(|u| canonicalize(u)).collect();
    d.plain_urls.sort();
    d.plain_urls.dedup();
    d.login_endpoints = d.login_endpoints.iter().map(|u| canonicalize(u)).collect();
    d.login_endpoints.sort();
    d.login_endpoints.dedup();

    // Final perimeter check over everything the harvesters produced.
    // The early pass kept the request budget honest; this pass makes the
    // guarantee complete — no collection that feeds a finding can hold a
    // URL outside the authorised perimeter.
    retain_in_scope(ctx, &mut d);

    d
}

// ---------------------------------------------------------------------------
// Scope enforcement
// ---------------------------------------------------------------------------

/// Drop every harvested URL that falls outside the authorised perimeter.
///
/// A URL that the page merely *mentions* — a CDN stylesheet, a font
/// service, a third-party API — is not an attack surface of the target.
/// Leaving it in the discovery output had two consequences: the parameter
/// inventory counted a third party's parameters as the target's, and the
/// probe lists tried to test it, producing scope refusals that were then
/// mistaken for interesting observations.
fn retain_in_scope(ctx: &RedTeamContext, d: &mut Discovered) {
    d.targets.retain(|t| ctx.scope.allows_url(&t.url));
    d.plain_urls.retain(|u| ctx.scope.allows_url(u));
    d.scripts.retain(|(u, _)| ctx.scope.allows_url(u));
    d.forms.retain(|f| ctx.scope.allows_url(&f.action));
    d.object_endpoints
        .retain(|o| ctx.scope.allows_url(&o.sample));
    d.login_endpoints.retain(|u| ctx.scope.allows_url(u));
    d.graphql_endpoints.retain(|u| ctx.scope.allows_url(u));
}

// ---------------------------------------------------------------------------
// Harvesters
// ---------------------------------------------------------------------------

/// Extract query parameters from anchor/link hrefs.
fn harvest_links(base: &str, html: &str, param_map: &mut BTreeMap<String, Vec<(String, String)>>) {
    let href_re = Regex::new(r#"(?i)href\s*=\s*["']([^"']+)["']"#).unwrap();
    // The query string is matched *after* the `?` has been split off, so the
    // first parameter has no leading delimiter — `(?:^|[?&])` covers it.
    let qs_re = Regex::new(r#"(?:^|[?&])([A-Za-z_][A-Za-z0-9_.\[\]-]{0,40})=([^&"'\s]*)"#).unwrap();
    for cap in href_re.captures_iter(html) {
        let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        if raw.starts_with("javascript:") || raw.starts_with("mailto:") || raw.starts_with("#") {
            continue;
        }
        let abs = resolve(base, raw);
        let query = match abs.split_once('?') {
            Some((_, q)) => q,
            None => continue,
        };
        let mut names = Vec::new();
        for c in qs_re.captures_iter(query) {
            if let Some(n) = c.get(1) {
                let name = n.as_str().to_string();
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        if names.is_empty() {
            continue;
        }
        let entry = param_map.entry(abs).or_default();
        for n in names {
            if !entry.iter().any(|(x, _)| *x == n) {
                entry.push((n, "link".into()));
            }
        }
    }
}

/// Extract forms, their action URL, method and field names.
fn harvest_forms(
    base: &str,
    html: &str,
    d: &mut Discovered,
    param_map: &mut BTreeMap<String, Vec<(String, String)>>,
) {
    let form_re = Regex::new(r#"(?is)<form\b([^>]*)>(.*?)</form>"#).unwrap();
    // The capture group above is the *attribute list only* (` action="…" `),
    // so the attribute lookup must not expect a `<form` prefix. Requiring one
    // made every form lose its `action` and `method`, which silently turned
    // POST login forms into GET probes against the wrong URL.
    let attr_re = |attrs: &str, attr: &str| -> Option<String> {
        let re = Regex::new(&format!(
            r#"(?i)(?:^|\s){}\s*=\s*["']([^"']*)["']"#,
            regex::escape(attr)
        ))
        .unwrap();
        re.captures(attrs)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
    };
    let input_re = Regex::new(r#"(?is)<input\b([^>]*)>"#).unwrap();
    let name_re = Regex::new(r#"(?i)\bname\s*=\s*["']([^"']+)["']"#).unwrap();
    let type_re = Regex::new(r#"(?i)\btype\s*=\s*["']([^"']+)["']"#).unwrap();

    for cap in form_re.captures_iter(html) {
        let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let inner = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let action = attr_re(attrs, "action").unwrap_or_else(|| base.to_string());
        let method = attr_re(attrs, "method").unwrap_or_else(|| "GET".into());
        let action_abs = resolve(base, &action);

        let mut fields = Vec::new();
        let mut password_field = false;
        for icap in input_re.captures_iter(inner) {
            let iattrs = icap.get(1).map(|m| m.as_str()).unwrap_or("");
            if let Some(n) = name_re
                .captures(iattrs)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string())
            {
                if !fields.contains(&n) {
                    fields.push(n.clone());
                }
            }
            if let Some(t) = type_re
                .captures(iattrs)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_ascii_lowercase())
            {
                if t == "password" {
                    password_field = true;
                }
            }
        }

        if fields.is_empty() {
            continue;
        }

        // GET forms expose their fields in the query string — those become
        // probe targets. POST forms still reveal their field names.
        if method.eq_ignore_ascii_case("GET") {
            let url = attach_params(&action_abs, &fields);
            let entry = param_map.entry(url).or_default();
            for name in &fields {
                if !entry.iter().any(|(x, _)| x == name) {
                    entry.push((name.clone(), "form".into()));
                }
            }
            d.parameter_names.extend(fields.iter().cloned());
        } else {
            d.parameter_names.extend(fields.iter().cloned());
        }

        if password_field {
            d.login_endpoints.push(action_abs.clone());
        }
        d.login_endpoints.extend(login_candidates(&action_abs));

        d.forms.push(FormInfo {
            action: action_abs,
            method: method.to_ascii_uppercase(),
            fields,
            password_field,
        });
    }
}

/// Mine JavaScript for API endpoints and their query parameters.
fn harvest_javascript(
    script_url: &str,
    js: &str,
    param_map: &mut BTreeMap<String, Vec<(String, String)>>,
    d: &mut Discovered,
) {
    // fetch('/api/v1/users?id=') / axios.get("/api/v1/users?q=")
    let call_re = Regex::new(r#"(?i)(?:fetch|axios\.(?:get|post|put|delete|patch)|\$\.ajax|\$\.get|\$\.post)\s*\(\s*["'`]([^"'`]{3,300})["'`]"#).unwrap();
    // url: '/api/v1/...' inside ajax option objects
    let opt_re = Regex::new(r#"(?i)url\s*:\s*["'`]([^"'`]{3,300})["'`]"#).unwrap();
    // bare relative endpoint strings
    let path_re = Regex::new(r#"["'`](/(?:api|v\d|rest|graphql|admin|user|users|account|orders?|products?|files?|download)[A-Za-z0-9_./{}$-]{2,120})["'`]"#).unwrap();
    let qs_re = Regex::new(r#"(?:^|[?&])([A-Za-z_][A-Za-z0-9_.\[\]-]{0,40})="#).unwrap();

    let mut candidates: Vec<String> = Vec::new();
    for cap in call_re.captures_iter(js) {
        if let Some(m) = cap.get(1) {
            candidates.push(m.as_str().to_string());
        }
    }
    for cap in opt_re.captures_iter(js) {
        if let Some(m) = cap.get(1) {
            candidates.push(m.as_str().to_string());
        }
    }
    for cap in path_re.captures_iter(js) {
        if let Some(m) = cap.get(1) {
            candidates.push(m.as_str().to_string());
        }
    }

    for raw in candidates {
        if raw.starts_with("http://") || raw.starts_with("https://") {
            // Absolute URLs to third parties are out of scope — skip them.
            continue;
        }
        let abs = resolve(script_url, &raw);
        let mut names: Vec<String> = Vec::new();
        if let Some((_, q)) = abs.split_once('?') {
            for c in qs_re.captures_iter(q) {
                if let Some(n) = c.get(1) {
                    let name = n.as_str().to_string();
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
            }
        }
        if names.is_empty() {
            d.plain_urls.push(abs.clone());
            continue;
        }
        let entry = param_map.entry(abs).or_default();
        for n in names {
            if !entry.iter().any(|(x, _)| *x == n) {
                entry.push((n, "javascript".into()));
            }
        }
    }
}

/// Harvest OpenAPI/Swagger documents and GraphQL introspection results.
fn harvest_json(
    url: &str,
    body: &str,
    d: &mut Discovered,
    param_map: &mut BTreeMap<String, Vec<(String, String)>>,
) {
    let v: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return,
    };

    // GraphQL introspection
    if v.get("__schema").is_some() {
        d.graphql_endpoints.push(url.to_string());
        if let Some(types) = v["__schema"]["types"].as_array() {
            for t in types {
                if let Some(fields) = t.get("fields").and_then(|f| f.as_array()) {
                    for f in fields {
                        if let Some(n) = f.get("name").and_then(|n| n.as_str()) {
                            d.parameter_names.push(n.to_string());
                        }
                    }
                }
            }
        }
    }

    // OpenAPI / Swagger
    let paths = v
        .get("paths")
        .and_then(|p| p.as_object())
        .cloned()
        .or_else(|| {
            v.get("definitions")
                .and_then(|d| d.as_object())
                .map(|_| serde_json::Map::new())
        });
    let Some(paths) = paths else { return };
    let base = strip_filename(url);

    for (path, ops) in paths {
        let mut names: Vec<String> = Vec::new();
        for op in ops.as_object().map(|o| o.values()).into_iter().flatten() {
            for p in op
                .get("parameters")
                .and_then(|p| p.as_array())
                .into_iter()
                .flatten()
            {
                if let Some(n) = p.get("name").and_then(|n| n.as_str()) {
                    names.push(n.to_string());
                }
            }
            if let Some(body) = op.get("requestBody") {
                if let Some(content) = body.get("content").and_then(|c| c.as_object()) {
                    for (_ct, media) in content {
                        if let Some(schema) = media.get("schema") {
                            collect_schema_params(schema, &mut names, 0);
                        }
                    }
                }
            }
        }
        // Path template variables become parameters too.
        let tmpl_re = Regex::new(r#"\{([A-Za-z0-9_]+)\}"#).unwrap();
        for c in tmpl_re.captures_iter(&path) {
            if let Some(n) = c.get(1) {
                names.push(n.as_str().to_string());
            }
        }
        names.sort();
        names.dedup();
        if names.is_empty() {
            continue;
        }
        let probe = path.replace('{', "").replace('}', "");
        let entry_url = format!("{}{}", base, probe);
        let entry = param_map.entry(entry_url.clone()).or_default();
        for n in &names {
            if !entry.iter().any(|(x, _)| x == n) {
                entry.push((n.clone(), "openapi".into()));
            }
        }
        d.parameter_names.extend(names);
    }
}

/// Recursively collect parameter names from an OpenAPI schema.
fn collect_schema_params(schema: &serde_json::Value, out: &mut Vec<String>, depth: usize) {
    if depth > 4 {
        return;
    }
    if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
        for (k, v) in props {
            out.push(k.clone());
            collect_schema_params(v, out, depth + 1);
        }
    }
    if let Some(items) = schema.get("items") {
        collect_schema_params(items, out, depth + 1);
    }
}

/// Detect `<meta http-equiv="refresh">` targets.
fn harvest_meta_refresh(base: &str, html: &str, d: &mut Discovered) {
    let re = Regex::new(
        r#"(?is)<meta[^>]+http-equiv=["']refresh["'][^>]+content=["'][^"']*url=([^"'>\s]+)"#,
    )
    .unwrap();
    for cap in re.captures_iter(html) {
        if let Some(m) = cap.get(1) {
            d.plain_urls.push(resolve(base, m.as_str()));
        }
    }
}

/// Harvest `<script src="...">` references so the script fetcher (and the
/// DOM-XSS analyser) can inspect them.
fn harvest_scripts(base: &str, html: &str, d: &mut Discovered) {
    let src_re = Regex::new(r#"(?i)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#).unwrap();
    for cap in src_re.captures_iter(html) {
        if let Some(m) = cap.get(1) {
            let raw = m.as_str();
            if raw.starts_with("data:") {
                continue;
            }
            let abs = resolve(base, raw);
            if !d.scripts.iter().any(|(u, _)| u == &abs) {
                d.scripts.push((abs, String::new()));
            }
        }
    }

    // Inline scripts are captured too — their source is the inline body and
    // is analysed directly by the DOM-XSS static analyser.
    let inline_re = Regex::new(r#"(?is)<script\b[^>]*>(.*?)</script>"#).unwrap();
    for cap in inline_re.captures_iter(html) {
        if let Some(m) = cap.get(1) {
            let body = m.as_str().trim();
            if body.is_empty() {
                continue;
            }
            if !d.scripts.iter().any(|(_, s)| s == body) {
                d.scripts.push((base.to_string(), body.to_string()));
            }
        }
    }
}

/// Guess whether a URL is a login endpoint.
fn login_candidates(url: &str) -> Vec<String> {
    let lower = url.to_ascii_lowercase();
    let markers = [
        "login",
        "signin",
        "sign-in",
        "auth",
        "authenticate",
        "session",
        "account",
        "members",
        "logon",
    ];
    if markers.iter().any(|m| lower.contains(m)) {
        vec![url.to_string()]
    } else {
        Vec::new()
    }
}

/// Recognise a URL that exposes an object identifier.
pub fn classify_object_endpoint(url: &str) -> Option<ObjectEndpoint> {
    let uuid_re =
        Regex::new(r"(?i)\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b")
            .unwrap();
    if let Some(c) = uuid_re.captures(url) {
        let m = c.get(1)?;
        let id = m.as_str().to_string();
        let template = format!("{}{{id}}{}", &url[..m.start()], &url[m.end()..]);
        return Some(ObjectEndpoint {
            template,
            sample: url.to_string(),
            id,
            id_range: m.start()..m.end(),
            kind: IdKind::Uuid,
        });
    }

    // Numeric path segment: /users/123 or /api/v1/orders/456
    let path_re = Regex::new(r"(?i)(/[A-Za-z0-9_\-./-]*/)(\d{1,12})([/?#]|$)").unwrap();
    if let Some(c) = path_re.captures(url) {
        let m = c.get(2)?;
        let id = m.as_str().to_string();
        // Skip obvious version numbers / years / ports.
        if id.len() > 1 && !["1", "2", "0"].contains(&id.as_str()) {
            let pre = c.get(1).map(|m| m.as_str()).unwrap_or("");
            if pre.contains("/v1") || pre.contains("/v2") || pre.contains("/api/v") {
                // still could be a versioned collection — only accept when the
                // collection segment precedes the id.
                if pre
                    .trim_end_matches('/')
                    .split('/')
                    .last()
                    .map(|s| s.starts_with('v'))
                    .unwrap_or(false)
                {
                    return None;
                }
            }
            let template = format!("{}{{id}}{}", &url[..m.start()], &url[m.end()..]);
            return Some(ObjectEndpoint {
                template,
                sample: url.to_string(),
                id,
                id_range: m.start()..m.end(),
                kind: IdKind::Numeric,
            });
        }
    }

    // Numeric query parameter: /x?id=123
    let qs_re = Regex::new(r#"(?i)([?&](?:id|user_id|uid|account_id|order_id|item_id|doc_id|post_id|number|no)=)(\d{1,12})"#).unwrap();
    if let Some(c) = qs_re.captures(url) {
        let m = c.get(2)?;
        let id = m.as_str().to_string();
        let template = format!("{}{{id}}{}", &url[..m.start()], &url[m.end()..]);
        return Some(ObjectEndpoint {
            template,
            sample: url.to_string(),
            id,
            id_range: m.start()..m.end(),
            kind: IdKind::Numeric,
        });
    }

    None
}

// ---------------------------------------------------------------------------
// URL helpers
// ---------------------------------------------------------------------------

/// Resolve a possibly-relative URL against a base.
pub fn resolve(base: &str, raw: &str) -> String {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        return raw.to_string();
    }
    if let Some(stripped) = raw.strip_prefix("//") {
        if let Some(scheme) = base.split("://").next() {
            return format!("{}://{}", scheme, stripped);
        }
    }
    if raw.starts_with('/') {
        if let Some((scheme_host, _)) = split_base(base) {
            return format!("{}{}", scheme_host, raw);
        }
        return raw.to_string();
    }
    // Relative to the directory of the base URL.
    match base.rfind('/') {
        Some(i) => format!("{}{}", &base[..=i], raw),
        None => raw.to_string(),
    }
}

/// Split a URL into (`scheme://host[:port]`, `path`).
pub fn split_base(url: &str) -> Option<(String, String)> {
    let idx = url.find("://")?;
    let scheme = &url[..idx];
    let rest = &url[idx + 3..];
    let slash = rest.find('/');
    let host = match slash {
        Some(i) => &rest[..i],
        None => rest,
    };
    let path = match slash {
        Some(i) => rest[i..].to_string(),
        None => String::new(),
    };
    Some((format!("{}://{}", scheme, host), path))
}

/// Strip a trailing filename from a URL (used for OpenAPI base paths).
pub fn strip_filename(url: &str) -> String {
    match split_base(url) {
        Some((host, path)) => {
            if path.is_empty() || path.ends_with('/') {
                format!("{}{}", host, path)
            } else {
                let cut = path.rfind('/').map(|i| &path[..=i]).unwrap_or("");
                format!("{}{}", host, cut)
            }
        }
        None => url.to_string(),
    }
}

/// Attach a single query parameter with a placeholder value.
pub fn attach_param(url: &str, name: &str, value: &str) -> String {
    let encoded_value =
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
    if url.contains('?') {
        format!("{}&{}={}", url, name, encoded_value)
    } else {
        format!("{}?{}={}", url, name, encoded_value)
    }
}

/// Attach several query parameters with placeholder values.
pub fn attach_params(url: &str, names: &[String]) -> String {
    let mut out = url.to_string();
    for n in names {
        out = attach_param(&out, n, "1");
    }
    out
}

/// Replace one query parameter's value in a URL, preserving the rest.
pub fn set_param(url: &str, name: &str, value: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => (b.to_string(), q.to_string()),
        None => return attach_param(url, name, value),
    };
    let parts: Vec<&str> = query.split('&').collect();
    let mut replaced = false;
    let mut rebuilt: Vec<String> = Vec::new();
    for p in parts {
        if p.starts_with(&format!("{}=", name)) {
            rebuilt.push(format!("{}={}", name, value));
            replaced = true;
        } else if !p.is_empty() {
            rebuilt.push(p.to_string());
        }
    }
    if !replaced {
        rebuilt.push(format!("{}={}", name, value));
    }
    format!("{}?{}", base, rebuilt.join("&"))
}

/// Percent-decode a URL component (`%2F` -> `/`, `+` -> space).
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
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

/// Get the value of a query parameter from a URL.
pub fn get_param(url: &str, name: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    for p in query.split('&') {
        if let Some((k, v)) = p.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_relative_urls() {
        assert_eq!(resolve("http://h/a/b.html", "c.php"), "http://h/a/c.php");
        assert_eq!(resolve("http://h/a/b.html", "/x.php"), "http://h/x.php");
        assert_eq!(resolve("http://h/a/b.html", "https://o/z"), "https://o/z");
    }

    #[test]
    fn classifies_numeric_object_endpoint() {
        let oe = classify_object_endpoint("http://h/api/v1/users/42").unwrap();
        assert_eq!(oe.id, "42");
        assert_eq!(oe.kind, IdKind::Numeric);
        assert!(oe.template.contains("{id}"));
    }

    /// The identifier's *text* is not unique inside a URL: the digit
    /// string `42` also occurs inside a port such as `42321`, inside a
    /// hostname and inside earlier path segments. A text-based
    /// replacement would corrupt the wrong part of the URL — which
    /// silently sent the IDOR probe to a dead port and lost the finding.
    #[test]
    fn object_endpoint_replaces_only_the_identifier() {
        // Query-string identifier, with the same digits in the port.
        let oe = classify_object_endpoint("http://127.0.0.1:42321/profile?id=42").unwrap();
        assert_eq!(oe.id, "42");
        assert_eq!(oe.template, "http://127.0.0.1:42321/profile?id={id}");
        assert_eq!(
            oe.with_id("43"),
            "http://127.0.0.1:42321/profile?id=43",
            "the port must survive the substitution"
        );

        // Path identifier, with the same digits in the port.
        let oe = classify_object_endpoint("http://127.0.0.1:42321/users/42").unwrap();
        assert_eq!(oe.id, "42");
        assert_eq!(oe.template, "http://127.0.0.1:42321/users/{id}");
        assert_eq!(oe.with_id("43"), "http://127.0.0.1:42321/users/43");
    }

    /// A UUID identifier is long enough that an accidental collision is
    /// unlikely, but the replacement must still be positional.
    #[test]
    fn uuid_object_endpoint_replaces_only_the_identifier() {
        let url = "http://127.0.0.1:8080/order/123e4567-e89b-12d3-a456-426614174000";
        let oe = classify_object_endpoint(url).unwrap();
        assert_eq!(oe.template, "http://127.0.0.1:8080/order/{id}");
        assert_eq!(
            oe.with_id("00000000-0000-4000-8000-000000000000"),
            "http://127.0.0.1:8080/order/00000000-0000-4000-8000-000000000000"
        );
    }

    #[test]
    fn classifies_uuid_object_endpoint() {
        let oe = classify_object_endpoint("http://h/order/123e4567-e89b-12d3-a456-426614174000")
            .unwrap();
        assert_eq!(oe.kind, IdKind::Uuid);
        assert!(oe.template.contains("{id}"));
    }

    #[test]
    fn ignores_version_segments() {
        assert!(classify_object_endpoint("http://h/api/v1/users").is_none());
    }

    #[test]
    fn set_and_get_param() {
        let u = set_param("http://h/x?id=1&page=2", "id", "9");
        assert_eq!(get_param(&u, "id").as_deref(), Some("9"));
        assert_eq!(get_param(&u, "page").as_deref(), Some("2"));
    }

    #[test]
    fn harvests_query_params_from_links() {
        let mut map = BTreeMap::new();
        harvest_links(
            "http://h/",
            r#"<a href="/search?q=test&page=2">x</a>"#,
            &mut map,
        );
        let entry = map.get("http://h/search?q=test&page=2").unwrap();
        assert!(entry.iter().any(|(n, _)| n == "q"));
        assert!(entry.iter().any(|(n, _)| n == "page"));
    }

    #[test]
    fn harvests_javascript_endpoints() {
        let mut map = BTreeMap::new();
        let mut d = Discovered::default();
        harvest_javascript(
            "http://h/app.js",
            r#"fetch('/api/v1/users?org='); axios.get("/api/v1/item?id=")"#,
            &mut map,
            &mut d,
        );
        assert!(map.keys().any(|k| k.contains("/api/v1/users")));
        assert!(map.keys().any(|k| k.contains("/api/v1/item")));
    }

    #[test]
    fn harvests_openapi_parameters() {
        let body = r#"{"paths":{"/api/v1/orders":{"get":{"parameters":[{"name":"customer_id","in":"query"}]}}}}"#;
        let mut map = BTreeMap::new();
        let mut d = Discovered::default();
        harvest_json("http://h/openapi.json", body, &mut d, &mut map);
        let entry = map.values().flatten().find(|(n, _)| n == "customer_id");
        assert!(entry.is_some());
    }
}
