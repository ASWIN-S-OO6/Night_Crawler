//! The report's **view** of the evidence.
//!
//! One authority decides what the report is allowed to call a
//! vulnerability, and one authority decides what the report is allowed to
//! show as operator guidance. Both live here so the renderer cannot make
//! its own decisions — a renderer that re-derives "is this a finding?"
//! is how hardening notes end up in the risk score and how keyword CVE
//! hits end up on the findings table.
//!
//! The three separations this module enforces:
//!
//! | Set | What it is | Where it may appear |
//! |-----|-----------|---------------------|
//! | [`defensible_findings`] | the validated findings register | findings table, risk score, ATT&CK map, remediation tracker, executive summary |
//! | [`hardening_notes`] | real observations that doctrine §13.6 says are not findings | their own section only |
//! | [`unverified_cves`] | keyword/mirror CVE hits with no observed product+version | their own section only |
//!
//! The exploitation guidance built here is **operator guidance**. It is
//! never a record of something the engagement executed, and every piece of
//! it carries that distinction explicitly.

use crate::types::{CveEntry, ReconResults, RedTeamTest, VulnFinding};
use serde::Serialize;

// =============================================================================
// Set separation
// =============================================================================

/// The findings the report is allowed to present as vulnerabilities.
///
/// The register is already gated upstream (Phase-A): hardening notes never
/// enter it and keyword CVE hits never enter it. This function is the
/// report-side belt-and-braces check, and it is also the single place the
/// renderer asks "how many findings are there?" — so the count in the
/// executive summary, the risk score and the findings table can never
/// disagree.
pub fn defensible_findings(results: &ReconResults) -> Vec<&VulnFinding> {
    results
        .vulns
        .iter()
        .filter(|v| !is_hardening_finding(v))
        .collect()
}

/// True when a register entry is really a hardening note.
///
/// The upstream promotion path already skips hardening notes. This check
/// exists because the *shape* of a hardening note can also be produced by
/// a local fingerprint rule ("CORS wildcard policy") that never went
/// through the red-team modules at all.
pub fn is_hardening_finding(v: &VulnFinding) -> bool {
    let hay = format!("{} {}", v.title, v.description).to_ascii_lowercase();
    hay.contains("hardening note")
        || (hay.contains("cors")
            && (hay.contains("wildcard") || hay.contains("public-resource"))
            && !hay.contains("reflection"))
}

/// Red-team observations recorded as **hardening notes**.
///
/// Doctrine §13.6: a low-yield misconfiguration (permissive CORS) is not
/// a standalone finding. The observation is real — the header was there and
/// the behaviour was measured — so it is kept and shown, but in its own
/// section, where it cannot inflate the risk score or the remediation
/// tracker.
pub fn hardening_notes(results: &ReconResults) -> Vec<&RedTeamTest> {
    results.redteam.all().into_iter().filter(|t| t.is_hardening_note()).collect()
}

/// Red-team observations that are **not** hardening notes.
pub fn substantive_observations(results: &ReconResults) -> Vec<&RedTeamTest> {
    results
        .redteam
        .all()
        .into_iter()
        .filter(|t| !t.is_hardening_note())
        .collect()
}

/// CVE references matched against an observed product **and** version.
///
/// These are the only CVE entries that may back a finding.
pub fn verified_cves(results: &ReconResults) -> Vec<&CveEntry> {
    results.cves.iter().filter(|c| c.is_version_verified()).collect()
}

/// CVE references that are only keyword or mirror hits.
///
/// The NVD fuzzy-keyword endpoint answers with unrelated products and the
/// mirror search answers with whatever it felt like. A hit from either has
/// no observed product and no observed version, so it is a *candidate
/// reference* and nothing more. It is shown in its own section with that
/// label, and it never reaches the findings table.
pub fn unverified_cves(results: &ReconResults) -> Vec<&CveEntry> {
    results.cves.iter().filter(|c| !c.is_version_verified()).collect()
}

// =============================================================================
// Provenance of a finding
// =============================================================================

/// The red-team probe a finding came from, when there was one.
///
/// The match is by the exact title shape `RedTeamTest::to_vuln` produces
/// (`"{category} — {technique}"`), with the evidence string as a fallback.
/// Title alone is not enough: two probes can legitimately share a
/// technique name, and attributing a finding to the wrong probe would put
/// the wrong payload in the reproduction box.
pub fn origin_probe<'a>(results: &'a ReconResults, v: &VulnFinding) -> Option<&'a RedTeamTest> {
    let all = results.redteam.all();
    if let Some(t) = all.iter().find(|t| {
        !t.is_hardening_note() && v.title == format!("{} — {}", t.category, t.technique)
    }) {
        return Some(t);
    }
    all.iter()
        .find(|t| !t.is_hardening_note() && !t.evidence.is_empty() && t.evidence == v.evidence)
        .copied()
}

/// How the finding was proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ProofBasis {
    /// A differential probe was run against the live target in this
    /// engagement and the behaviour differed from the baseline.
    ExecutedLive,
    /// The conclusion comes from a version match against the observed
    /// fingerprint. The weakness was **not** triggered.
    StaticAnalysisUnexecuted,
    /// No probe backs this finding.
    Unverified,
}

impl ProofBasis {
    pub fn label(&self) -> &'static str {
        match self {
            ProofBasis::ExecutedLive => "executed-live",
            ProofBasis::StaticAnalysisUnexecuted => "static-analysis-unexecuted",
            ProofBasis::Unverified => "unverified",
        }
    }

    pub fn explanation(&self) -> &'static str {
        match self {
            ProofBasis::ExecutedLive => {
                "A differential probe was executed against the live target during this \
                 engagement and the response differed from the unmodified baseline."
            }
            ProofBasis::StaticAnalysisUnexecuted => {
                "The conclusion comes from the observed product and version matching a \
                 published advisory range. The weakness was **not** triggered against the \
                 target, so treat this as a strong lead, not a demonstrated impact."
            }
            ProofBasis::Unverified => {
                "No executed probe backs this entry. It is reported because the engine \
                 recorded it, and it should be re-tested before it is acted on."
            }
        }
    }
}

/// The proof basis for a finding.
pub fn proof_basis(results: &ReconResults, v: &VulnFinding) -> ProofBasis {
    if origin_probe(results, v).is_some() && !v.evidence.trim().is_empty() {
        return ProofBasis::ExecutedLive;
    }
    if is_static_cve_conclusion(results, v) {
        return ProofBasis::StaticAnalysisUnexecuted;
    }
    ProofBasis::Unverified
}

/// True when the finding rests on a **version-verified advisory match**
/// rather than on an executed probe.
///
/// The authority is the CVE register, not the wording of the finding's
/// evidence string: a promoted CVE finding is backed by a
/// `CveEntry` whose `match_kind` is `version` and whose observed product
/// is non-empty (see [`CveEntry::is_version_verified`]). The evidence
/// prefix is kept as a fallback for registers written before the CVE
/// entries were persisted alongside the finding, but it is never the
/// primary signal — an evidence string is prose, and prose is editable.
fn is_static_cve_conclusion(results: &ReconResults, v: &VulnFinding) -> bool {
    let cve_id = match v.cve.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id,
        None => return false,
    };
    // The register is the authority.
    if results
        .cves
        .iter()
        .any(|c| c.id.eq_ignore_ascii_case(cve_id) && c.is_version_verified())
    {
        return true;
    }
    // Fallback for a finding promoted before its CVE entry was persisted.
    v.evidence.starts_with("NVD product/version match")
}

// =============================================================================
// Exploitation guidance
// =============================================================================

/// Operator-facing guidance for exploiting a finding.
///
/// Every field is *guidance*. The engagement never executed these steps
/// against the target, and the renderer states that next to them.
#[derive(Debug, Clone, Serialize)]
pub struct ExploitGuidance {
    /// One line: what an attacker would do with this.
    pub summary: String,
    /// What has to be true for the attack to work.
    pub preconditions: Vec<String>,
    /// The ordered steps.
    pub steps: Vec<String>,
    /// Copy-pastable commands. Never executed.
    pub commands: Vec<String>,
    /// The blast radius and the rail the operator must keep.
    pub safety: String,
}

/// The weakness family a finding belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Weakness {
    SqlInjection,
    Xss,
    ObjectAccess,
    Cors,
    TemplateInjection,
    HeaderInjection,
    InformationDisclosure,
    Cve,
    WeakService,
    Generic,
}

/// Classify a finding into a weakness family.
///
/// The classifier reads the whole record — title, description, evidence and
/// the originating probe's category — because the same words can appear in
/// a benign context ("the response did not reflect the payload") and in a
/// real one.
pub fn classify(v: &VulnFinding, probe: Option<&RedTeamTest>) -> Weakness {
    if let Some(t) = probe {
        let cat = t.category.to_ascii_lowercase();
        if cat.contains("sql") {
            return Weakness::SqlInjection;
        }
        if cat.contains("cross-site") || cat.contains("xss") {
            return Weakness::Xss;
        }
        if cat.contains("access control") {
            if t.technique.to_ascii_lowercase().contains("cors") {
                return Weakness::Cors;
            }
            return Weakness::ObjectAccess;
        }
        if cat.contains("injection") {
            let hay = format!("{} {}", t.technique, t.description).to_ascii_lowercase();
            if hay.contains("template") || hay.contains("ssti") {
                return Weakness::TemplateInjection;
            }
            if hay.contains("header") || hay.contains("crlf") {
                return Weakness::HeaderInjection;
            }
        }
        if cat.contains("enumeration") {
            return Weakness::InformationDisclosure;
        }
    }

    let hay = format!("{} {} {} {}", v.title, v.description, v.evidence, v.affected).to_ascii_lowercase();

    if v.cve.is_some() {
        return Weakness::Cve;
    }
    if hay.contains("sqli") || hay.contains("sql injection") {
        return Weakness::SqlInjection;
    }
    if hay.contains("xss") || hay.contains("cross-site") {
        return Weakness::Xss;
    }
    if hay.contains("cors") {
        return Weakness::Cors;
    }
    if hay.contains("idor") || hay.contains("object access") || hay.contains("unauthenticated") {
        return Weakness::ObjectAccess;
    }
    if hay.contains("ssti") || hay.contains("template injection") {
        return Weakness::TemplateInjection;
    }
    if hay.contains("crlf") || hay.contains("header injection") {
        return Weakness::HeaderInjection;
    }
    if hay.contains("exposed")
        || hay.contains("disclosure")
        || hay.contains("sensitive")
        || hay.contains("publicly reachable")
        || hay.contains("information leak")
    {
        return Weakness::InformationDisclosure;
    }
    if hay.contains("ssh")
        || hay.contains("rdp")
        || hay.contains("smb")
        || hay.contains("telnet")
        || hay.contains("ftp")
        || hay.contains("ldap")
    {
        return Weakness::WeakService;
    }
    Weakness::Generic
}

/// The first affected asset of a finding, with any ` [param]` suffix
/// removed.
fn primary_asset(v: &VulnFinding) -> String {
    v.affected
        .split(';')
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

/// The parameter the probe targeted, when there was one.
fn probe_parameter(v: &VulnFinding, probe: Option<&RedTeamTest>) -> Option<String> {
    probe.and_then(|t| t.parameter.clone()).or_else(|| {
        let a = primary_asset(v);
        a.find('[').and_then(|i| {
            let rest = &a[i + 1..];
            rest.find(']').map(|j| rest[..j].to_string())
        })
    })
}

/// Build the operator-facing exploitation guidance for a finding.
pub fn exploit_guidance(results: &ReconResults, v: &VulnFinding) -> ExploitGuidance {
    let probe = origin_probe(results, v);
    let family = classify(v, probe);
    let asset = primary_asset(v);
    let param = probe_parameter(v, probe);
    let payload = probe.map(|t| t.payload.clone()).unwrap_or_default();

    match family {
        Weakness::SqlInjection => sqli_guidance(&asset, param.as_deref(), &payload, v),
        Weakness::Xss => xss_guidance(&asset, param.as_deref(), &payload, v),
        Weakness::ObjectAccess => object_guidance(&asset, param.as_deref(), &payload, v),
        Weakness::Cors => cors_guidance(&asset, v),
        Weakness::TemplateInjection => ssti_guidance(&asset, param.as_deref(), &payload),
        Weakness::HeaderInjection => header_guidance(&asset, param.as_deref(), &payload),
        Weakness::InformationDisclosure => disclosure_guidance(&asset, &payload, v),
        Weakness::Cve => cve_guidance(v),
        Weakness::WeakService => service_guidance(&asset, v),
        Weakness::Generic => generic_guidance(&asset, v),
    }
}

fn no_exec_rail(extra: &str) -> String {
    format!(
        "These commands were NOT executed against the target during this engagement. \
         They are operator guidance for a controlled environment — run them only \
         against a system you own or are explicitly authorized to test, keep the \
         request count minimal, and prefer a staging replica. {}",
        extra
    )
}

fn sqli_guidance(asset: &str, param: Option<&str>, payload: &str, v: &VulnFinding) -> ExploitGuidance {
    let p = param.unwrap_or("id");
    let mut commands = Vec::new();
    commands.push(format!(
        "# 1. Re-establish the differential this engagement observed\ncurl -sS -o /dev/null -w '%{{http_code}} %{{size_download}}\\n' '{}'",
        asset
    ));
    if !payload.is_empty() {
        commands.push(format!(
            "# 2. Replay the payload that was sent during the engagement\ncurl -sS '{}'",
            payload
        ));
    }
    commands.push(format!(
        "# 3. Enumerate the schema (read-only; add --dump only with written authorization)\nsqlmap -u \"{}\" -p {} --batch --dbs --level=3 --risk=1",
        asset, p
    ));
    ExploitGuidance {
        summary: format!(
            "The parameter `{}` on {} accepts attacker-controlled input that reaches the \
             database layer. An unauthenticated attacker can change the query's meaning \
             and read data the application never intended to return.",
            p, asset
        ),
        preconditions: vec![
            "The parameter is reachable without authentication (as observed in this engagement)."
                .to_string(),
            "The application's database account can read the tables the query touches."
                .to_string(),
            "No WAF or input filter blocks the differential — the engagement's baseline \
             comparison already proved the behaviour differs from unmodified input."
                .to_string(),
        ],
        steps: vec![
            "Re-establish the differential: replay the boolean pair from the evidence \
             block and confirm the true and false branches still diverge."
                .to_string(),
            "Determine the injectable position and column count with ORDER BY probes."
                .to_string(),
            "Enumerate the database schema, then the tables reachable from the injected \
             query."
                .to_string(),
            "Extract only what proves impact — one row, one column — and record it."
                .to_string(),
            "Stop. Do not dump bulk data, do not write, and do not escalate to file or \
             command access without a separate authorization."
                .to_string(),
        ],
        commands,
        safety: no_exec_rail(
            "Use `--dbs` (schema only). Any `--dump` or `--os-shell` step is a separate \
             decision that needs its own written authorization.",
        ),
    }
    .with_confidence_note(v)
}

fn xss_guidance(asset: &str, param: Option<&str>, payload: &str, v: &VulnFinding) -> ExploitGuidance {
    let p = param.unwrap_or("q");
    let mut commands = Vec::new();
    if !payload.is_empty() {
        commands.push(format!(
            "# 1. Replay the payload that was sent during the engagement\ncurl -sS '{}'",
            payload
        ));
    }
    commands.push(format!(
        "# 2. Check whether the response encodes the marker\ncurl -sS '{}' | grep -n '<' | head -20",
        asset
    ));
    commands.push(
        "# 3. Confirm execution in a real browser context (against a saved copy of the \
         response). The engine proved the payload is reflected unencoded — it did not \
         execute JavaScript in a victim's browser."
            .to_string(),
    );
    ExploitGuidance {
        summary: format!(
            "The parameter `{}` on {} reflects attacker input into the response without \
             output encoding. In a victim's browser this runs script in the origin of \
             {} — session theft, actions taken as the victim, or credential phishing.",
            p, asset, asset
        ),
        preconditions: vec![
            "A victim must load a URL the attacker controls (a crafted link, or a \
             stored payload rendered on a page they visit)."
                .to_string(),
            "The response's Content-Type must be rendered as HTML or script context by \
             the browser — check before assuming script execution."
                .to_string(),
            "A session cookie that is not `HttpOnly` turns the reflection into session \
             theft; check the cookie attributes separately."
                .to_string(),
        ],
        steps: vec![
            "Confirm the marker is reflected verbatim in the HTML source (not inside a \
             comment or a text node the browser escapes)."
                .to_string(),
            "Determine the injection context: HTML body, attribute, URL, JavaScript string \
             or CSS — the payload that works depends on it."
                .to_string(),
            "Verify script execution in an isolated browser against a saved copy of the \
             response."
                .to_string(),
            "Assess the impact: can a payload read `document.cookie`, issue an \
             authenticated request, or rewrite the page?"
                .to_string(),
            "Report the context and the impact separately — a reflected marker with no \
             script execution is a much smaller finding."
                .to_string(),
        ],
        commands,
        safety: no_exec_rail(
            "Use a benign canary marker (`nc-canary-<random>`). Never load a live XSS \
             proof against an operator whose session you did not own.",
        ),
    }
    .with_confidence_note(v)
}

fn object_guidance(
    asset: &str,
    param: Option<&str>,
    payload: &str,
    v: &VulnFinding,
) -> ExploitGuidance {
    let p = param.unwrap_or("id");
    let mut commands = Vec::new();
    if !payload.is_empty() {
        commands.push(format!(
            "# 1. Replay the substitution that was sent during the engagement\ncurl -sS '{}'",
            payload
        ));
    }
    commands.push(format!(
        "# 2. Compare your own object against a neighbour's identifier\n\
         curl -sS -o /dev/null -w '%{{http_code}} %{{size_download}}\\n' '{}'",
        asset
    ));
    ExploitGuidance {
        summary: format!(
            "The object identifier `{}` on {} is not checked against the requesting \
             identity. Changing the identifier returns another tenant's or another \
             user's record instead of a denial — a direct unauthorized-object-access \
             (IDOR / BOLA) path.",
            p, asset
        ),
        preconditions: vec![
            "The request needs no privilege the attacker does not already have — the \
             engagement observed the other record being returned."
                .to_string(),
            "The attacker can enumerate or guess valid identifiers. Numeric identifiers \
             are trivially guessable; UUIDs require a separate leak."
                .to_string(),
            "The returned record contains something worth protecting (PII, order data, \
             internal documents)."
                .to_string(),
        ],
        steps: vec![
            "Establish the baseline: request a record the attacker owns and record the \
             response shape."
                .to_string(),
            "Substitute the identifier of a record the attacker does not own — start with \
             the smallest step (id+1) and stay within the three-object bound the \
             doctrine sets."
                .to_string(),
            "Compare the two responses field by field. A different record returned under \
             the same status code is the finding."
                .to_string(),
            "Stop after the confirmation. Do not enumerate the whole table."
                .to_string(),
        ],
        commands,
        safety: no_exec_rail(
            "Doctrine §13.6 bounds this: prove the mechanism on your own object first, \
             then confirm on at most three non-owned objects with the smallest request \
             that demonstrates the boundary.",
        ),
    }
    .with_confidence_note(v)
}

fn cors_guidance(asset: &str, v: &VulnFinding) -> ExploitGuidance {
    ExploitGuidance {
        summary: format!(
            "The CORS policy on {} reflects an arbitrary Origin **and** allows \
             credentials. A page on any attacker-controlled origin can therefore read \
             authenticated responses from this endpoint with the victim's session.",
            asset
        ),
        preconditions: vec![
            "A victim visits an attacker-controlled page while authenticated to this \
             application."
                .to_string(),
            "The browser attaches the session cookie to the cross-origin request — the \
             cookie must not be `SameSite=Strict` for the request to carry it."
                .to_string(),
            "The endpoint's response contains data the attacker should not read."
                .to_string(),
        ],
        steps: vec![
            "Send the request with an attacker `Origin` and read both `Access-Control-\
             Allow-Origin` and `Access-Control-Allow-Credentials`."
                .to_string(),
            "Confirm the response is actually readable cross-origin: the ACAO header \
             must echo the attacker's origin (not `*`) **and** ACAC must be `true`."
                .to_string(),
            "Determine what the endpoint returns when authenticated — that is the data \
             the attack would exfiltrate."
                .to_string(),
            "Chain it: this only becomes a standalone finding when it yields account \
             takeover, authentication bypass or mass data exposure."
                .to_string(),
        ],
        commands: vec![format!(
            "curl -sS -D - -o /dev/null -H 'Origin: https://nc-evil-origin.example' '{}'",
            asset
        )],
        safety: no_exec_rail(
            "A wildcard `Access-Control-Allow-Origin: *` **without** credentials is a \
             hardening note, not this vulnerability — the browser refuses to attach \
             credentials to a wildcard response.",
        ),
    }
    .with_confidence_note(v)
}

fn ssti_guidance(asset: &str, param: Option<&str>, payload: &str) -> ExploitGuidance {
    let p = param.unwrap_or("view");
    let mut commands = Vec::new();
    if !payload.is_empty() {
        commands.push(format!(
            "# 1. Replay the differential probe that was sent during the engagement\n\
             curl -sS '{}'",
            payload
        ));
    }
    commands.push(format!(
        "# 2. Arithmetic probe — evaluates to 21 if the template engine evaluated it\n\
         curl -sS '{}?{}={{7*3}}'",
        asset, p
    ));
    ExploitGuidance {
        summary: format!(
            "The parameter `{}` on {} is interpolated into a server-side template. An \
             attacker controls template syntax, which usually means code execution in \
             the rendering context once the right object graph is reachable.",
            p, asset
        ),
        preconditions: vec![
            "The application renders the parameter through a template engine rather than \
             escaping it."
                .to_string(),
            "The template context exposes objects whose methods can be called — the \
             arithmetic probe proved evaluation, not code execution."
                .to_string(),
        ],
        steps: vec![
            "Identify the template engine from its error text or its evaluation syntax."
                .to_string(),
            "Confirm evaluation with arithmetic (the engagement already did this)."
                .to_string(),
            "Enumerate the reachable object graph read-only — string builtins first."
                .to_string(),
            "Escalate to command execution only in a lab with a disposable container; it \
             is a different authorization than reading data."
                .to_string(),
        ],
        commands,
        safety: no_exec_rail(
            "Template injection escalates from arithmetic to code execution quickly. \
             Keep the proof at the arithmetic stage against production.",
        ),
    }
}

fn header_guidance(asset: &str, param: Option<&str>, payload: &str) -> ExploitGuidance {
    let p = param.unwrap_or("url");
    let mut commands = Vec::new();
    if !payload.is_empty() {
        commands.push(format!(
            "# 1. Replay the payload that was sent during the engagement\ncurl -sS -D - -o /dev/null '{}'",
            payload
        ));
    }
    commands.push(format!(
        "# 2. Inspect the response headers for an injected header\n\
         curl -sS -D - -o /dev/null '{}'",
        asset
    ));
    ExploitGuidance {
        summary: format!(
            "The parameter `{}` on {} reaches a response header. An attacker who can \
             inject a CRLF sequence controls the response's header block — a cache \
             poisoning, session-fixation or response-splitting primitive.",
            p, asset
        ),
        preconditions: vec![
            "The parameter's value is placed into a header without stripping CR/LF."
                .to_string(),
            "The response passes through a cache, a CDN or a reverse proxy that honours \
             the injected header — this is what turns the primitive into cache \
             poisoning."
                .to_string(),
        ],
        steps: vec![
            "Confirm the injected header appears in the response (the engagement already \
             observed the split)."
                .to_string(),
            "Check what sits in front of the application: a shared cache turns this into \
             cache poisoning for every user."
                .to_string(),
            "Assess session fixation: can the injected header set a cookie the victim \
             will then use?"
                .to_string(),
        ],
        commands,
        safety: no_exec_rail(
            "Do not test the cache-poisoning variant against a shared production cache \
             without a written authorization that names it.",
        ),
    }
}

fn disclosure_guidance(asset: &str, payload: &str, v: &VulnFinding) -> ExploitGuidance {
    let mut commands = Vec::new();
    if !payload.is_empty() {
        commands.push(format!(
            "# 1. Replay the path that was sent during the engagement\ncurl -sS -D - '{}'",
            payload
        ));
    }
    commands.push(format!(
        "# 2. Confirm the response differs from the site's baseline page\n\
         curl -sS -o /dev/null -w '%{{http_code}} %{{size_download}}\\n' '{}'",
        asset
    ));
    ExploitGuidance {
        summary:
            "A file or resource that should not be public was served with content \
             distinct from the site's own pages. The engagement confirmed the \
             difference against the baseline, so this is a real disclosure rather than \
             a catch-all route answering 200."
                .to_string(),
        preconditions: vec![
            "The resource is reachable without authentication.".to_string(),
            "The content is meaningful to an attacker — a source archive, a credential \
             file, a backup, or a version-control directory."
                .to_string(),
        ],
        steps: vec![
            "Confirm the response body differs from the site's baseline page (the \
             engagement already ran this comparison)."
                .to_string(),
            "Classify the content: source code, configuration, credentials, or a backup."
                .to_string(),
            "For version-control directories, enumerate the reachable objects and check \
             whether the history contains secrets."
                .to_string(),
            "Report the exact files exposed — a list, not a dump.".to_string(),
        ],
        commands,
        safety: no_exec_rail(
            "Read only the minimum needed to prove the class of content. Do not download \
             large archives or secret stores.",
        ),
    }
    .with_confidence_note(v)
}

fn cve_guidance(v: &VulnFinding) -> ExploitGuidance {
    let cve = v.cve.clone().unwrap_or_else(|| "the advisory".into());
    let mut commands = Vec::new();
    if let Some(r) = &v.reference {
        commands.push(format!("# 1. Read the advisory\nopen '{}'", r));
    }
    commands.push(
        "# 2. Confirm the running version still falls inside the affected range\n\
         #    (the version shown in the evidence block was observed on the target)"
            .to_string(),
    );
    commands
        .push("# 3. Reproduce the vendor's proof-of-concept in a lab, then against staging".to_string());
    ExploitGuidance {
        summary: format!(
            "The target runs a product and version that fall inside the published \
             affected range for {}. The advisory describes a reachable weakness; this \
             engagement did **not** trigger it, so exploitability is a strong lead \
             rather than a demonstrated impact.",
            cve
        ),
        preconditions: vec![
            "The observed version must still be inside the advisory's affected range — \
             re-check after any upgrade."
                .to_string(),
            "The vulnerable code path or configuration must be reachable from the \
             position the advisory describes."
                .to_string(),
            "Any authentication or configuration precondition in the advisory must be \
             satisfiable."
                .to_string(),
        ],
        steps: vec![
            "Read the advisory and confirm the affected version range includes the \
             observed version."
                .to_string(),
            "Check whether the specific configuration or feature the advisory needs is \
             present on the target."
                .to_string(),
            "Reproduce the advisory's proof-of-concept in a lab first; then, with \
             authorization, against staging."
                .to_string(),
            "Only then consider a minimal, non-destructive validation against the \
             authorised target."
                .to_string(),
        ],
        commands,
        safety: no_exec_rail(
            "A version match is not exploitation. Doctrine §13.3 forbids reporting a \
             version match as a confirmed vulnerability, and this entry's confidence \
             reflects that.",
        ),
    }
    .with_confidence_note(v)
}

fn service_guidance(asset: &str, v: &VulnFinding) -> ExploitGuidance {
    let mut commands = Vec::new();
    commands.push(format!(
        "# 1. Confirm the service and version\nnmap -sV '{}'",
        asset
    ));
    ExploitGuidance {
        summary: format!(
            "An administrative or remote-access service is exposed on {}. The value of \
             the exposure depends entirely on the authentication the service demands — \
             that is the first thing to establish.",
            asset
        ),
        preconditions: vec![
            "The service must be reachable from the attacker's position — an exposed \
             port on a perimeter host is, a port behind an internal perimeter is not."
                .to_string(),
            "The service's authentication must be weak, absent, or bypassable."
                .to_string(),
        ],
        steps: vec![
            "Establish what the service requires: banner, version, and whether \
             authentication is enforced before any action."
                .to_string(),
            "Review the service's known weaknesses for the confirmed version."
                .to_string(),
            "Do not attempt credential attacks — doctrine forbids spraying and stuffing. \
             A single test credential supplied by the operator is in bounds."
                .to_string(),
        ],
        commands,
        safety: no_exec_rail(
            "No credential attacks. Doctrine §1 forbids spraying, stuffing and \
             uncontrolled authentication attempts.",
        ),
    }
    .with_confidence_note(v)
}

fn generic_guidance(asset: &str, v: &VulnFinding) -> ExploitGuidance {
    let mut commands = Vec::new();
    commands.push(format!(
        "# 1. Re-read the recorded evidence\ncurl -sS -D - '{}'",
        asset
    ));
    ExploitGuidance {
        summary: format!(
            "The engagement recorded a differential behaviour on {}. The evidence block \
             holds the exact request and response that differ from the baseline; the \
             exploitation route follows from that difference.",
            asset
        ),
        preconditions: vec![
            "The request that produced the difference is reproducible — re-run it \
             verbatim before drawing a conclusion."
                .to_string(),
        ],
        steps: vec![
            "Reproduce the recorded request and confirm the response still differs from \
             the unmodified baseline."
                .to_string(),
            "Identify the control that was bypassed and the boundary it protects."
                .to_string(),
            "Establish the attacker's outcome concretely — what an attacker gets that \
             they should not have."
                .to_string(),
        ],
        commands,
        safety: no_exec_rail(""),
    }
    .with_confidence_note(v)
}

impl ExploitGuidance {
    /// Add the confidence caveat to the safety rail.
    ///
    /// The rail has to carry the confidence too, because the operator is
    /// about to read commands next to it — a POSSIBLE finding's commands
    /// and a CONFIRMED finding's commands must not read the same.
    fn with_confidence_note(mut self, v: &VulnFinding) -> Self {
        let conf = v.confidence.trim().to_ascii_uppercase();
        let note = match conf.as_str() {
            "CONFIRMED" => {
                "The weakness itself was executed and observed; the exploitation route \
                 beyond that observation was not."
            }
            "LIKELY" => {
                "The weakness is well supported but was not independently triggered a \
                 second time — verify the route before relying on it."
            }
            "POSSIBLE" => {
                "This is a candidate. Reproduce the evidence block first; if the \
                 behaviour does not differ from the baseline, there is no vulnerability."
            }
            _ => {
                "This entry is unconfirmed. Reproduce the evidence block before acting \
                 on it."
            }
        };
        self.safety = format!("{} {}", self.safety, note);
        self
    }
}

// =============================================================================
// The finding detail payload the interactive drill-down consumes
// =============================================================================

/// Everything the interactive finding drill-down needs for one finding.
#[derive(Debug, Clone, Serialize)]
pub struct FindingDetail {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub severity_color: String,
    pub confidence: String,
    pub affected: Vec<String>,
    pub cve: Option<String>,
    pub description: String,
    pub evidence: String,
    pub proof_basis: String,
    pub proof_basis_note: String,
    pub technique: Option<String>,
    pub payload: Option<String>,
    pub parameter: Option<String>,
    pub mitre: Option<String>,
    pub cwe: Option<String>,
    pub reference: Option<String>,
    pub exploit_sources: Vec<String>,
    pub exploitation: ExploitGuidance,
    pub remediation: Vec<String>,
    /// The judge, prosecutor and defence, when the finding was adjudicated.
    pub adjudication: Option<AdjudicationDetail>,
}

/// The adjudication record for one upheld finding.
#[derive(Debug, Clone, Serialize)]
pub struct AdjudicationDetail {
    pub verdict: String,
    pub decided_by: String,
    pub confidence: String,
    pub cited_evidence: Vec<String>,
    pub rationale: String,
    pub attributed_to: Option<String>,
}

/// Build the drill-down payload for every defensible finding.
///
/// The adjudication lookup matches the judgement to the finding by title
/// and confidence. The title alone is not a safe key — two distinct
/// findings can share a title while differing by CVE — so the confidence
/// the judge assigned has to agree as well.
pub fn build_finding_details(results: &ReconResults) -> Vec<FindingDetail> {
    let mut out = Vec::new();
    for (idx, v) in defensible_findings(results).iter().enumerate() {
        let id = format!("f{}", idx);
        let probe = origin_probe(results, v);
        let basis = proof_basis(results, v);
        let adj = results.adjudication.as_ref().and_then(|a| {
            a.upheld.iter().find(|j| {
                j.finding == v.title
                    && (j.confidence == v.confidence || j.confidence.eq_ignore_ascii_case(v.confidence.trim()))
            })
        });

        out.push(FindingDetail {
            id: id.clone(),
            title: v.title.clone(),
            severity: severity_name(&v.severity),
            severity_color: severity_hex(&v.severity),
            confidence: v.confidence.clone(),
            affected: v
                .affected
                .split(';')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            cve: v.cve.clone(),
            description: v.description.clone(),
            evidence: v.evidence.clone(),
            proof_basis: basis.label().to_string(),
            proof_basis_note: basis.explanation().to_string(),
            technique: probe.map(|t| t.technique.clone()),
            payload: probe.map(|t| t.payload.clone()),
            parameter: probe.and_then(|t| t.parameter.clone()),
            mitre: probe.and_then(|t| t.mitre.clone()),
            cwe: probe.and_then(|t| t.cwe.clone()),
            reference: v.reference.clone(),
            exploit_sources: v.exploit_sources.clone(),
            exploitation: exploit_guidance(results, v),
            remediation: v.next_steps.clone(),
            adjudication: adj.map(|j| AdjudicationDetail {
                verdict: if j.upheld { "UPHELD".into() } else { "REJECTED".into() },
                decided_by: if j.evidence.is_empty() {
                    "engine evidence gate".to_string()
                } else {
                    "model judge".to_string()
                },
                confidence: j.confidence.clone(),
                cited_evidence: j.evidence.clone(),
                rationale: j.rationale.clone(),
                attributed_to: j.attributed_to.clone(),
            }),
        });
    }
    out
}

/// The severity label used in the drill-down.
fn severity_name(s: &crate::types::Severity) -> String {
    format!("{:?}", s).to_uppercase()
}

/// The severity colour used in the drill-down.
fn severity_hex(s: &crate::types::Severity) -> String {
    match s {
        crate::types::Severity::Critical => "#ef4444".to_string(),
        crate::types::Severity::High => "#f97316".to_string(),
        crate::types::Severity::Medium => "#fbbf24".to_string(),
        crate::types::Severity::Low => "#22d3ee".to_string(),
        crate::types::Severity::Info => "#64748b".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{redteam_cat, Severity};

    fn empty_results() -> ReconResults {
        ReconResults {
            meta: Default::default(),
            target: Default::default(),
            ports: Vec::new(),
            vulns: Vec::new(),
            dns: None,
            subdomains: Vec::new(),
            subdirs: Vec::new(),
            http: Vec::new(),
            webscan: Vec::new(),
            snmp: None,
            ldap: None,
            netbios: None,
            smb: None,
            whois: None,
            dorks: Vec::new(),
            graph: Default::default(),
            ai_plan: None,
            ai_report: None,
            ai_model: None,
            ai_decisions: Vec::new(),
            pivots: Vec::new(),
            cve_refs: Vec::new(),
            cves: Vec::new(),
            module_log: Vec::new(),
            phases: Vec::new(),
            api_endpoints: Vec::new(),
            attack_paths: Vec::new(),
            exploitation_recommendations: Vec::new(),
            redteam: Default::default(),
            hypotheses: Vec::new(),
            coverage: Vec::new(),
            scope_denials: Vec::new(),
            egress_profile: "balanced".into(),
            egress_hosts: Vec::new(),
            plan: None,
            subagents: Vec::new(),
            adjudication: None,
            rejected_findings: Vec::new(),
        }
    }

    fn finding(title: &str, desc: &str) -> VulnFinding {
        VulnFinding {
            title: title.into(),
            severity: Severity::High,
            confidence: "CONFIRMED".into(),
            cve: None,
            affected: "http://target/item?id=42".into(),
            evidence: "differs from baseline".into(),
            description: desc.into(),
            reference: None,
            exploit_available: None,
            exploit_sources: Vec::new(),
            remediation_priority: Some(3),
            next_steps: vec!["fix it".into()],
        }
    }

    #[test]
    fn a_cors_wildcard_is_not_a_defensible_finding() {
        let v = finding(
            "Broken Access Control — CORS wildcard policy",
            "The server returns Access-Control-Allow-Origin: * with no credentials.",
        );
        assert!(is_hardening_finding(&v));
    }

    #[test]
    fn a_cors_reflection_is_a_defensible_finding() {
        let v = finding(
            "Broken Access Control — CORS origin reflection",
            "The server reflects the arbitrary Origin header and allows credentials.",
        );
        assert!(!is_hardening_finding(&v));
    }

    #[test]
    fn keyword_cve_hits_are_candidates_not_findings() {
        let mut results = empty_results();
        results.cves.push(CveEntry {
            id: "CVE-2024-0001".into(),
            product: String::new(),
            description: "unrelated".into(),
            severity: "CRITICAL".into(),
            score: 9.8,
            url: "https://nvd.nist.gov/vuln/detail/CVE-2024-0001".into(),
            cvss_vector: None,
            exploit_available: false,
            exploit_sources: Vec::new(),
            published_date: None,
            modified_date: None,
            version: None,
            match_kind: "keyword".into(),
        });
        assert_eq!(verified_cves(&results).len(), 0);
        assert_eq!(unverified_cves(&results).len(), 1);
    }

    #[test]
    fn the_exploitation_rail_always_says_not_executed() {
        let results = empty_results();
        let v = finding("SQL Injection — boolean differential", "the query changed");
        let g = exploit_guidance(&results, &v);
        assert!(
            g.safety.contains("NOT executed"),
            "the rail must state the commands were not run: {}",
            g.safety
        );
        assert!(!g.steps.is_empty());
        assert!(!g.commands.is_empty());
    }

    #[test]
    fn a_hardening_note_never_reaches_the_defensible_set() {
        let mut results = empty_results();
        results.vulns.push(finding(
            "Broken Access Control — CORS wildcard policy",
            "Access-Control-Allow-Origin: * without credentials",
        ));
        results.redteam.access_control.push(RedTeamTest {
            category: redteam_cat::HARDENING_NOTE.into(),
            technique: "CORS wildcard policy".into(),
            target_url: "http://target/".into(),
            parameter: None,
            payload: "Origin: https://nc-evil-origin.example".into(),
            severity: Severity::Info,
            confidence: "CONFIRMED".into(),
            evidence: "Access-Control-Allow-Origin: *".into(),
            description: "public-resource policy".into(),
            remediation: "no action required".into(),
            mitre: None,
            cwe: Some("CWE-942".into()),
            cvss: None,
        });
        assert_eq!(defensible_findings(&results).len(), 0);
        assert_eq!(hardening_notes(&results).len(), 1);
    }
}
