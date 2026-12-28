//! Nmap NSE as a first-class, agent-selectable primitive.
//!
//! NSE is not a side effect of the port scan. It is a **route**: the
//! planner sees an observed surface, picks the script family that suits
//! that surface, and the engine runs it with a budget and a deny-list.
//!
//! Three properties make this a primitive rather than a convenience:
//!
//! 1. **The agent chooses the script family.** `nse_scan:http` runs the
//!    `http-vuln-*` family against the observed web surface;
//!    `nse_scan:smb` runs `smb-vuln-*` against the share server;
//!    `nse_scan:ldap` runs `ldap-rootdse` against the directory. The
//!    vocabulary is the route table in `src/surface.rs`, not a fixed list
//!    the engine walks.
//!
//! 2. **The engine expands the family, then filters it.** nmap's own
//!    `intrusive` category is not enough: `ssh-brute` is neither
//!    intrusive nor an exploit, and doctrine §1 forbids uncontrolled
//!    credential attacks. So the engine enumerates the family from
//!    nmap's script database, removes every script that is intrusive,
//!    an exploit, a DoS, a broadcast, a credential attack or a known
//!    host-crashing check, and records both the kept and the dropped
//!    lists as evidence.
//!
//! 3. **Every run is bounded.** A surface gets a script cap, a
//!    per-script timeout and a whole-host timeout. A family that would
//!    otherwise run two hundred scripts runs the budgeted subset and
//!    says so.
//!
//! A failed probe is a **note**, never a clean result: if nmap is absent
//! or the run fails, the record says why.

use crate::surface::ServiceClass;
use crate::types::{Severity, VulnFinding};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// The default number of scripts one surface may run.
pub const DEFAULT_MAX_SCRIPTS: usize = 12;
/// The default per-script timeout, in seconds.
pub const DEFAULT_SCRIPT_TIMEOUT: u64 = 30;
/// The default whole-host timeout, in seconds.
pub const DEFAULT_HOST_TIMEOUT: u64 = 150;
/// The default number of surfaces one engagement may script.
pub const DEFAULT_MAX_SURFACES: usize = 6;

/// nmap categories that are never run, whatever family asked for them.
///
/// * `intrusive` — nmap's own marker for a script that may affect the
///   target's state.
/// * `exploit` — the script executes the attack rather than detecting it.
/// * `dos` — the script can degrade or crash the target.
/// * `broadcast` — the script leaves the target and touches the network.
/// * `auth` — the script authenticates, which is a credential attack
///   unless the operator has explicitly authorised it.
///
/// Doctrine §1 forbids uncontrolled credential attacks and §7 forbids
/// "destroy/modify data"; the category list is where those rules are
/// enforced against a third-party script database.
pub const DENIED_CATEGORIES: &[&str] = &["intrusive", "exploit", "dos", "broadcast", "auth"];

/// Script-name fragments that are denied regardless of their categories.
///
/// These catch the checks whose danger is in the *name* rather than in
/// the category nmap assigns them.
pub const DENIED_NAME_FRAGMENTS: &[&str] = &[
    "brute",        // credential attack
    "shellshock",   // executes a payload
    "conficker",    // documented as able to crash the host
    "ms17-010",     // documented as able to crash the host
    "flood",        // denial of service
    "malware",      // writes to the host
    "backdoor",     // writes to the host
    "cve2017-5638", // executes a payload
];

/// The script families the agent may select.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NseCategory {
    /// Everything nmap marks `safe`.
    Safe,
    /// nmap's curated `default` set.
    Default,
    /// nmap's `vuln` set, minus every denied category.
    Vuln,
    /// The `http-vuln-*` family.
    HttpVuln,
    /// The `smb-vuln-*` family.
    SmbVuln,
    /// The `http-enum` family.
    HttpEnum,
    /// The `http-title` family.
    HttpTitle,
    /// The `http-headers` family.
    HttpHeaders,
    /// The `ssl-cert` family.
    SslCert,
    /// The `ldap-rootdse` script.
    LdapRootDse,
    /// The `dns-*` family.
    Dns,
    /// The `netbios-*` family.
    Netbios,
    /// The `ftp-*` family.
    Ftp,
    /// The `ssh-*` family.
    Ssh,
    /// The `mysql-*` family.
    Mysql,
    /// The `redis-*` family.
    Redis,
    /// The SMB inventory scripts (`smb-os-discovery`, `smb-shares`, …).
    SmbDiscovery,
}

impl NseCategory {
    /// Every selectable family.
    pub const ALL: &'static [NseCategory] = &[
        NseCategory::Safe,
        NseCategory::Default,
        NseCategory::Vuln,
        NseCategory::HttpVuln,
        NseCategory::SmbVuln,
        NseCategory::HttpEnum,
        NseCategory::HttpTitle,
        NseCategory::HttpHeaders,
        NseCategory::SslCert,
        NseCategory::LdapRootDse,
        NseCategory::Dns,
        NseCategory::Netbios,
        NseCategory::Ftp,
        NseCategory::Ssh,
        NseCategory::Mysql,
        NseCategory::Redis,
        NseCategory::SmbDiscovery,
    ];

    /// The nmap script expression that expands this family.
    pub fn expr(&self) -> &'static str {
        match self {
            NseCategory::Safe => "safe",
            NseCategory::Default => "default",
            NseCategory::Vuln => "vuln",
            NseCategory::HttpVuln => "http-vuln-*",
            NseCategory::SmbVuln => "smb-vuln-*",
            NseCategory::HttpEnum => "http-enum",
            NseCategory::HttpTitle => "http-title",
            NseCategory::HttpHeaders => "http-headers",
            NseCategory::SslCert => "ssl-cert",
            NseCategory::LdapRootDse => "ldap-rootdse",
            NseCategory::Dns => "dns-*",
            NseCategory::Netbios => "netbios-*",
            NseCategory::Ftp => "ftp-*",
            NseCategory::Ssh => "ssh-*",
            NseCategory::Mysql => "mysql-*",
            NseCategory::Redis => "redis-*",
            NseCategory::SmbDiscovery => "smb-os-discovery,smb-shares,smb2-*",
        }
    }

    /// The family name as it appears in the action ledger.
    pub fn as_str(&self) -> &'static str {
        match self {
            NseCategory::Safe => "safe",
            NseCategory::Default => "default",
            NseCategory::Vuln => "vuln",
            NseCategory::HttpVuln => "http-vuln",
            NseCategory::SmbVuln => "smb-vuln",
            NseCategory::HttpEnum => "http-enum",
            NseCategory::HttpTitle => "http-title",
            NseCategory::HttpHeaders => "http-headers",
            NseCategory::SslCert => "ssl-cert",
            NseCategory::LdapRootDse => "ldap-rootdse",
            NseCategory::Dns => "dns",
            NseCategory::Netbios => "netbios",
            NseCategory::Ftp => "ftp",
            NseCategory::Ssh => "ssh",
            NseCategory::Mysql => "mysql",
            NseCategory::Redis => "redis",
            NseCategory::SmbDiscovery => "smb-discovery",
        }
    }

    /// Resolve a mode string — from a route, a plan step or a model's
    /// own wording — into a family.
    ///
    /// The mode vocabulary is open: an unknown mode falls back to the
    /// family the observed service class suggests, and a mode that names
    /// a family directly is accepted.
    pub fn from_mode(mode: &str) -> Option<Self> {
        let m = mode.trim().to_ascii_lowercase();
        if m.is_empty() {
            return None;
        }
        // A direct family name.
        for c in NseCategory::ALL {
            if c.as_str() == m || c.expr() == m {
                return Some(*c);
            }
        }
        // Common aliases.
        match m.as_str() {
            "http-vuln" | "web-vuln" | "web" | "httpvuln" => Some(NseCategory::HttpVuln),
            "smb-vuln" | "smbvuln" => Some(NseCategory::SmbVuln),
            "http" => Some(NseCategory::HttpVuln),
            "smb" => Some(NseCategory::SmbVuln),
            "ldap" | "ldap-rootdse" => Some(NseCategory::LdapRootDse),
            "netbios" => Some(NseCategory::Netbios),
            "dns" => Some(NseCategory::Dns),
            "ftp" => Some(NseCategory::Ftp),
            "ssh" => Some(NseCategory::Ssh),
            "mysql" => Some(NseCategory::Mysql),
            "redis" => Some(NseCategory::Redis),
            "ssl" | "tls" | "ssl-cert" => Some(NseCategory::SslCert),
            "safe" => Some(NseCategory::Safe),
            "default" => Some(NseCategory::Default),
            "vuln" | "vulnerability" | "vulnerabilities" => Some(NseCategory::Vuln),
            _ => None,
        }
    }

    /// The family the engine picks for an observed service class.
    ///
    /// This is the default when the planner names a surface but not a
    /// family — the engine still does something sensible rather than
    /// refusing to act.
    pub fn for_class(class: ServiceClass) -> Option<Self> {
        Some(match class {
            ServiceClass::Http | ServiceClass::Https => NseCategory::HttpVuln,
            ServiceClass::Smb => NseCategory::SmbVuln,
            ServiceClass::Netbios => NseCategory::Netbios,
            ServiceClass::Ldap => NseCategory::LdapRootDse,
            ServiceClass::Dns => NseCategory::Dns,
            ServiceClass::Ftp | ServiceClass::Ftps => NseCategory::Ftp,
            ServiceClass::Ssh => NseCategory::Ssh,
            ServiceClass::Mysql => NseCategory::Mysql,
            ServiceClass::Redis => NseCategory::Redis,
            ServiceClass::Unknown => NseCategory::Safe,
            _ => return None,
        })
    }
}

/// One script in nmap's script database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptInfo {
    /// The script's name (`smb-vuln-ms08-067`).
    pub name: String,
    /// The categories nmap assigns it.
    pub categories: Vec<String>,
}

/// The budget a single surface's script run may consume.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NseBudget {
    /// The maximum number of scripts to run against the surface.
    pub max_scripts: usize,
    /// The per-script timeout, in seconds.
    pub script_timeout: u64,
    /// The whole-host timeout, in seconds.
    pub host_timeout: u64,
    /// The maximum number of surfaces one engagement may script.
    pub max_surfaces: usize,
}

impl Default for NseBudget {
    fn default() -> Self {
        NseBudget {
            max_scripts: DEFAULT_MAX_SCRIPTS,
            script_timeout: DEFAULT_SCRIPT_TIMEOUT,
            host_timeout: DEFAULT_HOST_TIMEOUT,
            max_surfaces: DEFAULT_MAX_SURFACES,
        }
    }
}

/// The result of one script against one surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NseScriptRun {
    /// The script's id.
    pub id: String,
    /// The output the script produced.
    pub output: String,
    /// The categories nmap assigned the script.
    pub categories: Vec<String>,
}

/// The result of one scripted surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NseRun {
    /// The host that was scripted.
    pub host: String,
    /// The port that was scripted.
    pub port: u16,
    /// The transport.
    pub proto: String,
    /// The family that was selected.
    pub category: String,
    /// The scripts the engine selected and ran.
    pub scripts_selected: Vec<String>,
    /// The scripts the engine dropped, and why.
    pub scripts_denied: Vec<String>,
    /// The script results — **the engine-selected scripts only**.
    ///
    /// nmap runs a few scripts of its own whenever service detection is
    /// enabled (`fingerprint-strings`, and the version probes). Those are
    /// not part of the family the engine selected, so they are reported
    /// separately in `nmap_automatic` rather than counted as evidence
    /// that the selected family engaged.
    pub results: Vec<NseScriptRun>,
    /// The scripts nmap ran on its own account, outside the selected
    /// family. Recorded so the reader can see what else was executed, but
    /// never treated as a result of the family.
    #[serde(default)]
    pub nmap_automatic: Vec<NseScriptRun>,
    /// Factual observations the scripts produced.
    pub observations: Vec<String>,
    /// Caveats — what the run could not establish.
    pub notes: Vec<String>,
    /// How long the run took.
    pub duration_secs: u64,
}

/// The result of a set of scripted surfaces.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NseRunResults {
    /// The runs that happened.
    pub runs: Vec<NseRun>,
    /// The mechanisms the runs used.
    pub tools_available: Vec<String>,
    /// Notes about the run as a whole.
    pub notes: Vec<String>,
}

impl NseRunResults {
    /// Convert the established weaknesses into register entries.
    ///
    /// A vulnerability-labelled NSE output is **live evidence**: the
    /// script ran against the target and the target answered. It is
    /// promoted at `LIKELY` by default, and at `CONFIRMED` only when
    /// the output carries a concrete vulnerable-state verdict rather
    /// than a version inference — the same bar doctrine §13.3 sets for
    /// the rest of the engine.
    pub fn to_vuln_findings(&self) -> Vec<VulnFinding> {
        let mut out = Vec::new();
        for run in &self.runs {
            for script in &run.results {
                let verdict = classify_nse_output(&script.id, &script.output);
                let (confidence, detail) = match verdict {
                    NseVerdict::Vulnerable { confidence, detail } => (confidence, detail),
                    NseVerdict::NotVulnerable => continue,
                    NseVerdict::Observation => continue,
                };
                let cve = first_cve(&script.output);
                out.push(VulnFinding {
                    title: nse_finding_title(&script.id),
                    severity: nse_severity(&script.id, &script.output),
                    confidence: confidence.to_string(),
                    cve: cve.clone(),
                    affected: format!("{}:{}/{}", run.host, run.port, run.proto),
                    evidence: format!(
                        "NSE script `{}` against {}:{}/{} (family `{}`): {}",
                        script.id,
                        run.host,
                        run.port,
                        run.proto,
                        run.category,
                        truncate(&script.output, 1200)
                    ),
                    description: format!(
                        "{}. Established by the Nmap NSE script `{}`, which was run against \
                         the live target as part of the `{}` family. The script was selected \
                         under the engine's deny-list: intrusive, exploit, denial-of-service \
                         and credential-attack scripts are never run. No exploitation was \
                         performed by the engine.",
                        detail, script.id, run.category
                    ),
                    reference: Some(format!(
                        "https://nmap.org/nsedoc/scripts/{}.html",
                        script.id
                    )),
                    exploit_available: None,
                    exploit_sources: Vec::new(),
                    remediation_priority: Some(crate::types::remediation_priority(&nse_severity(
                        &script.id,
                        &script.output,
                    ))),
                    next_steps: vec![
                        "Confirm the finding independently before remediation: reproduce the \
                         check and verify the vulnerable behaviour, then apply the vendor's \
                         fix or configuration guidance."
                            .to_string(),
                    ],
                });
            }
        }
        out
    }
}

/// What a script's output says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NseVerdict {
    /// The script reported a vulnerable state.
    Vulnerable {
        /// The confidence the output supports.
        confidence: &'static str,
        /// What the script established.
        detail: String,
    },
    /// The script reported a negative result.
    NotVulnerable,
    /// The script produced an observation, not a verdict.
    Observation,
}

/// Classify a script's output.
///
/// The markers are the ones nmap's own detection scripts print. A
/// negative control ("Not vulnerable") is important: it is the evidence
/// that the check **ran** and found nothing, which is what lets the
/// coverage ledger close the pair.
pub fn classify_nse_output(script_id: &str, output: &str) -> NseVerdict {
    let lower = output.to_ascii_lowercase();

    // A negative verdict wins over a positive one: several scripts print
    // both ("VULNERABLE: no" / "Host is not vulnerable").
    const NEGATIVE: &[&str] = &[
        "not vulnerable",
        "appears to be patched",
        "is not affected",
        "not affected",
        "no vulnerability",
        "vulnerable: no",
        "state: safe",
        "host is safe",
    ];
    if NEGATIVE.iter().any(|m| lower.contains(m)) {
        return NseVerdict::NotVulnerable;
    }

    const STRONG: &[&str] = &[
        "vulnerable",
        "infected",
        "is exploitable",
        "allows remote code execution",
        "allows unauthenticated",
        "state: vulnerable",
    ];
    const WEAK: &[&str] = &[
        "appears vulnerable",
        "may be vulnerable",
        "possibly vulnerable",
        "potentially vulnerable",
        "might be vulnerable",
        "seems vulnerable",
        // Scripts that hedge without using the word "vulnerable" at all.
        // "CVE-2017-5638 may affect this host" is a hedged **positive**
        // statement — the script named an advisory and said it might
        // apply. Reading that as a mere observation would discard a
        // real signal; reading it as confirmed would overstate it. It
        // is LIKELY.
        "may affect",
        "might affect",
        "could affect",
        "may apply",
        "might apply",
    ];

    let strong = STRONG.iter().any(|m| lower.contains(m));
    let weak = WEAK.iter().any(|m| lower.contains(m));

    if strong {
        // A script that names a CVE but could not verify the affected
        // product version is a conclusion, not a trigger.
        let confidence = if first_cve(output).is_some() && !has_explicit_state(output) {
            "LIKELY"
        } else {
            "CONFIRMED"
        };
        return NseVerdict::Vulnerable {
            confidence,
            detail: format!(
                "The NSE script `{}` reported a vulnerable state against the target",
                script_id
            ),
        };
    }
    if weak {
        return NseVerdict::Vulnerable {
            confidence: "LIKELY",
            detail: format!(
                "The NSE script `{}` reported a possible vulnerable state against the target; \
                 the report is hedged and needs independent confirmation",
                script_id
            ),
        };
    }
    NseVerdict::Observation
}

/// Whether the output states the vulnerable state explicitly.
fn has_explicit_state(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("state: vulnerable") || lower.contains("host is vulnerable")
}

/// The first CVE identifier in a text.
pub fn first_cve(text: &str) -> Option<String> {
    let upper = text.to_ascii_uppercase();
    let start = upper.find("CVE-")?;
    let rest = &upper[start + 4..];
    let year_end = rest.find('-')?;
    if year_end < 4 || !rest[..year_end].chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let tail = &rest[year_end + 1..];
    let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() < 4 {
        return None;
    }
    Some(format!("CVE-{}-{}", &rest[..year_end], digits))
}

/// The severity a script's output supports.
///
/// The severity is read from the output in three passes, strongest first:
///
/// 1. An **explicit** severity the script printed (`Severity: HIGH`).
/// 2. The **impact class** the output names (`Remote Code Execution`,
///    `SQL Injection`, `Authentication Bypass`, …). This is the script
///    telling us what the confirmed weakness would give an attacker,
///    and it is evidence — the same evidence the finding's description
///    quotes. Rating a confirmed remote-code-execution check as
///    *Medium* because the script family is `http-vuln` under-rates the
///    finding and would let it slip below the §9 stop threshold.
/// 3. The **family default**, which is the floor for a check whose
///    output says nothing about impact.
///
/// A family default is never a ceiling: a `dns-vuln` check that confirms
/// a remote-code-execution condition is Critical regardless of which
/// script family found it.
fn nse_severity(script_id: &str, output: &str) -> Severity {
    let lower = output.to_ascii_lowercase();

    // 1. An explicit severity in the output wins.
    for needle in [
        "severity: critical",
        "risk factor: critical",
        "severity: high",
        "risk factor: high",
        "severity: medium",
        "risk factor: medium",
        "severity: low",
        "risk factor: low",
    ] {
        if lower.contains(needle) {
            let label = needle
                .rsplit(": ")
                .next()
                .unwrap_or("medium")
                .trim()
                .to_string();
            return Severity::from_label(&label);
        }
    }

    // 2. The impact class the output names.
    //
    // These phrases are ordered strongest-first, and the first match
    // wins. They describe what an attacker would obtain, which is the
    // axis severity is defined on.
    const IMPACT: &[(&str, &str)] = &[
        ("remote code execution", "critical"),
        ("remote code exec", "critical"),
        ("arbitrary code execution", "critical"),
        ("command injection", "critical"),
        ("arbitrary file write", "critical"),
        ("sql injection", "high"),
        ("authentication bypass", "high"),
        ("auth bypass", "high"),
        ("privilege escalation", "high"),
        ("elevation of privilege", "high"),
        ("directory traversal", "medium"),
        ("path traversal", "medium"),
        ("information disclosure", "medium"),
        ("information leak", "medium"),
        ("header injection", "medium"),
        ("cross-site scripting", "medium"),
        ("xss", "medium"),
        ("denial of service", "medium"),
    ];
    for (needle, label) in IMPACT {
        if lower.contains(needle) {
            return Severity::from_label(label);
        }
    }

    // 3. The family default — the floor for an output that says nothing
    //    about impact.
    let by_family = if script_id.starts_with("smb-vuln") || script_id.starts_with("smb2") {
        "high"
    } else if script_id.starts_with("http-vuln") {
        "medium"
    } else if script_id.starts_with("ssl-") {
        "medium"
    } else if script_id.starts_with("dns-") {
        "low"
    } else {
        "medium"
    };
    Severity::from_label(by_family)
}

/// A stable title for a script's finding.
///
/// A script whose name carries a CVE identifier is titled with the CVE
/// in its canonical `CVE-YYYY-NNNN` form, because that is the string
/// the operator will search for in a tracker and the one the CVE
/// reference in the drill-down carries. Everything else is titled from
/// the script's own name.
pub fn nse_finding_title(script_id: &str) -> String {
    // `http-vuln-cve2015-1635` → `CVE-2015-1635`.
    if let Some(cve) = script_id_cve(script_id) {
        return format!("NSE check reported a vulnerable state — {}", cve);
    }
    let human = script_id.replace(['-', '_'], " ");
    let mut out = String::new();
    for word in human.split_whitespace() {
        if out.is_empty() {
            out.push_str(&capitalise(word));
        } else {
            out.push(' ');
            out.push_str(word);
        }
    }
    format!("NSE check reported a vulnerable state — {}", out)
}

/// The CVE identifier embedded in a script's name, if any.
///
/// The nmap naming convention is `<family>-cve<year>-<number>`, so the
/// digits are recovered from the name rather than from the script's
/// output — the output may omit the CVE entirely.
fn script_id_cve(script_id: &str) -> Option<String> {
    let lower = script_id.to_ascii_lowercase();
    let at = lower.find("cve")?;
    let rest = &lower[at + 3..];

    // The nmap naming convention is `cve<year>-<number>`, so the year
    // is the run of digits that follows `cve` and the number is the run
    // that follows the separator.
    let year_len = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if year_len < 4 {
        return None;
    }
    let year = &rest[..4];
    let mut tail = &rest[year_len..];
    if let Some(stripped) = tail.strip_prefix('-') {
        tail = stripped;
    }
    let number: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    if number.len() < 4 {
        return None;
    }
    Some(format!("CVE-{}-{}", year, number))
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… [truncated]", &s[..end])
}

/// The nmap executable to use.
pub fn nmap_path() -> Option<String> {
    for candidate in ["/usr/sbin/nmap", "/usr/bin/nmap", "/usr/local/bin/nmap"] {
        if std::path::Path::new(candidate).exists() {
            return Some(candidate.to_string());
        }
    }
    // Fall back to PATH.
    std::process::Command::new("sh")
        .args(["-c", "command -v nmap 2>/dev/null"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Whether nmap is installed.
pub fn nse_available() -> bool {
    nmap_path().is_some()
}

/// The installed nmap's version line, for the evidence record.
///
/// The version is read from the binary that will actually run the
/// scripts, so the evidence names the tool the engagement used rather
/// than a version the engine assumed.
pub fn nmap_version() -> String {
    nmap_path()
        .and_then(|p| {
            std::process::Command::new(p)
                .arg("--version")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_string()
                })
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "nmap (version unknown)".to_string())
}

/// The cached script inventory.
fn inventory_cache() -> &'static Mutex<HashMap<String, Vec<ScriptInfo>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Vec<ScriptInfo>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Enumerate the scripts matching an nmap script expression.
///
/// The enumeration comes from nmap's own script database, so the set is
/// whatever the installed nmap actually ships — not a list hardcoded in
/// this file that would drift from the binary.
pub async fn script_inventory(expr: &str) -> Result<Vec<ScriptInfo>> {
    {
        let cache = inventory_cache().lock().unwrap();
        if let Some(hit) = cache.get(expr) {
            return Ok(hit.clone());
        }
    }

    let nmap = nmap_path().context("nmap is not installed")?;
    let out = tokio::process::Command::new(&nmap)
        .args(["--script-help", expr])
        .kill_on_drop(true)
        .output()
        .await
        .with_context(|| format!("failed to run `{} --script-help {}`", nmap, expr))?;

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = parse_script_help(&text);

    let mut cache = inventory_cache().lock().unwrap();
    cache.insert(expr.to_string(), parsed.clone());
    Ok(parsed)
}

/// Parse `nmap --script-help` output into script records.
pub fn parse_script_help(text: &str) -> Vec<ScriptInfo> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_end();
        if t.is_empty() || t.starts_with(char::is_whitespace) {
            continue;
        }
        // A script name is a bare token with no spaces.
        if t.contains(' ') || t.contains('\t') {
            continue;
        }
        if !t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            continue;
        }
        // The next non-empty line must be the category line.
        let mut cats = Vec::new();
        for next in lines.iter().skip(i + 1) {
            let n = next.trim();
            if n.is_empty() {
                continue;
            }
            if let Some(rest) = n.strip_prefix("Categories:") {
                cats = rest
                    .split_whitespace()
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
            }
            break;
        }
        if cats.is_empty() {
            continue;
        }
        out.push(ScriptInfo {
            name: t.to_string(),
            categories: cats,
        });
    }
    out
}

/// Decide whether a script may run.
pub fn script_allowed(info: &ScriptInfo) -> Result<(), String> {
    for c in &info.categories {
        if DENIED_CATEGORIES.contains(&c.as_str()) {
            return Err(format!(
                "category `{}` is denied by the engine's safety policy",
                c
            ));
        }
    }
    let lower = info.name.to_ascii_lowercase();
    for frag in DENIED_NAME_FRAGMENTS {
        if lower.contains(frag) {
            return Err(format!(
                "script name matches the denied fragment `{}`",
                frag
            ));
        }
    }
    Ok(())
}

/// Select the scripts for a family, honouring the budget.
///
/// The returned tuple is `(selected, denied)`. The denied list is kept
/// because it is evidence: the operator can see that the family
/// contained `smb-vuln-ms17-010` and the engine refused to run it.
pub fn select_scripts(inventory: &[ScriptInfo], budget: &NseBudget) -> (Vec<String>, Vec<String>) {
    let mut selected = Vec::new();
    let mut denied = Vec::new();
    for info in inventory {
        match script_allowed(info) {
            Err(why) => denied.push(format!("{} — {}", info.name, why)),
            Ok(()) => selected.push(info.name.clone()),
        }
    }
    selected.sort();
    denied.sort();
    if selected.len() > budget.max_scripts {
        let dropped = selected.split_off(budget.max_scripts);
        for name in dropped {
            denied.push(format!(
                "{} — over the per-surface script budget of {}",
                name, budget.max_scripts
            ));
        }
    }
    (selected, denied)
}

/// A request to script one surface.
#[derive(Debug, Clone)]
pub struct NseRequest {
    /// The address to script.
    pub ip: IpAddr,
    /// The host name, for evidence.
    pub host: String,
    /// The port to script.
    pub port: u16,
    /// The transport.
    pub proto: String,
    /// The script family.
    pub category: NseCategory,
    /// The budget.
    pub budget: NseBudget,
}

/// Run one scripted surface.
///
/// The function never panics and never fabricates: if nmap is missing or
/// the run fails, the returned record carries the reason in `notes` and
/// has no results.
pub async fn run_nse(req: &NseRequest) -> NseRun {
    let started = std::time::Instant::now();
    let mut run = NseRun {
        host: req.host.clone(),
        port: req.port,
        proto: req.proto.clone(),
        category: req.category.as_str().to_string(),
        scripts_selected: Vec::new(),
        scripts_denied: Vec::new(),
        results: Vec::new(),
        nmap_automatic: Vec::new(),
        observations: Vec::new(),
        notes: Vec::new(),
        duration_secs: 0,
    };

    let Some(nmap) = nmap_path() else {
        run.notes
            .push("nmap is not installed, so the NSE script family could not be run".to_string());
        run.duration_secs = started.elapsed().as_secs();
        return run;
    };

    let inventory = match script_inventory(req.category.expr()).await {
        Ok(i) => i,
        Err(e) => {
            run.notes.push(format!(
                "could not enumerate the `{}` script family: {}",
                req.category.as_str(),
                e
            ));
            run.duration_secs = started.elapsed().as_secs();
            return run;
        }
    };

    if inventory.is_empty() {
        run.notes.push(format!(
            "the installed nmap ships no scripts matching `{}`",
            req.category.expr()
        ));
        run.duration_secs = started.elapsed().as_secs();
        return run;
    }

    let (selected, denied) = select_scripts(&inventory, &req.budget);
    run.scripts_denied = denied;
    if selected.is_empty() {
        run.notes.push(format!(
            "every script in the `{}` family was denied by the engine's safety policy",
            req.category.as_str()
        ));
        run.duration_secs = started.elapsed().as_secs();
        return run;
    }
    run.scripts_selected = selected.clone();

    let script_arg = selected.join(",");
    let mut args: Vec<String> = vec![
        "-Pn".into(),
        "-n".into(),
        "-T3".into(),
        "--max-retries".into(),
        "1".into(),
        // Service detection, at the *light* intensity.
        //
        // NSE scripts gate on the service nmap identified, not on the port
        // number alone: `http-vuln-*` carries `portrule = shortport.http`,
        // which matches a known HTTP port **or** a port nmap named `http`.
        // Without `-sV` an HTTP service on an unusual port stays `amcs` in
        // nmap's port table and every HTTP script is silently skipped — the
        // family "runs" and produces nothing, which reads exactly like a
        // clean target. `--version-light` (intensity 2) is the cheap probe
        // set; `--version-all` was measured against a real HTTP server and
        // stalled past its host timeout, so it is not used.
        "-sV".into(),
        "--version-light".into(),
        "--script-timeout".into(),
        req.budget.script_timeout.to_string(),
        "--host-timeout".into(),
        format!("{}s", req.budget.host_timeout),
        "--script".into(),
        script_arg,
        "-p".into(),
        nmap_port_spec(req.port, &req.proto),
        "-oX".into(),
        "-".into(),
        req.ip.to_string(),
    ];
    // Host-level scripts (netbios, smb-os-discovery) need the port list
    // to be non-empty for nmap to engage the target; keep it as given.
    let _ = &mut args;

    let outcome = tokio::time::timeout(
        Duration::from_secs(req.budget.host_timeout + 30),
        tokio::process::Command::new(&nmap)
            .args(&args)
            .kill_on_drop(true)
            .output(),
    )
    .await;

    let output = match outcome {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            run.notes.push(format!("failed to run nmap: {}", e));
            run.duration_secs = started.elapsed().as_secs();
            return run;
        }
        Err(_) => {
            run.notes.push(format!(
                "the nmap run exceeded the host timeout of {}s and was stopped",
                req.budget.host_timeout
            ));
            run.duration_secs = started.elapsed().as_secs();
            return run;
        }
    };

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // nmap reports its own failures in the XML's `<runstats>` block
    // (`exit="error" errormsg="…"`). Reading them out matters: without
    // this, an illegal argument or a missing script database produced a
    // run that looked like "the scripts found nothing", which is a lie
    // about what was tested.
    if let Some(err) = nmap_run_error(&text) {
        run.notes.push(format!("nmap reported an error: {}", err));
        run.duration_secs = started.elapsed().as_secs();
        return run;
    }
    if !output.status.success() && text.trim().is_empty() {
        run.notes
            .push(format!("nmap exited with {}", output.status));
        run.duration_secs = started.elapsed().as_secs();
        return run;
    }

    // Split nmap's own scripts out from the selected family.
    //
    // With service detection on, nmap runs a handful of scripts of its own
    // (`fingerprint-strings` and the version probes). Those are real
    // execution, but they are **not** the family the engine selected and
    // they carry no verdict about it. Counting them as the family's output
    // would turn "nmap identified the service" into "the vulnerability
    // scripts reported something", which is the exact substitution the
    // evidence bar forbids.
    let scripts = parse_nse_xml(&text);
    let (family, automatic) = split_family(scripts, &selected);

    if family.is_empty() {
        // The family was launched but nothing reported.
        //
        // Nmap omits a script from its XML output when the script produced
        // no output at all, and an HTTP script that finds nothing normally
        // prints nothing. So "no output" is genuinely ambiguous: it can
        // mean *"the script ran and found nothing"* or *"the script's port
        // rule excluded this service and it never ran"*. The engine must
        // not pick one — it says exactly that, and names the two causes.
        run.notes.push(format!(
            "the `{}` family produced no report against {}:{}/{}: either the scripts' port \
             rules did not match this service, or they ran and found nothing to report — \
             nmap does not distinguish the two in its output",
            req.category.as_str(),
            req.host,
            req.port,
            req.proto
        ));
        run.observations.push(format!(
            "the `{}` script family was selected ({} script(s)) and refused by policy ({} \
             script(s)), and nmap reported no result for it",
            req.category.as_str(),
            selected.len(),
            run.scripts_denied.len()
        ));
    }
    if !automatic.is_empty() {
        let names: Vec<String> = automatic.iter().map(|s| s.id.clone()).collect();
        run.observations.push(format!(
            "nmap additionally ran {} script(s) of its own account ({}); these are service \
             detection, not part of the `{}` family, and are not treated as its results",
            names.len(),
            names.join(", "),
            req.category.as_str()
        ));
    }
    for s in &automatic {
        run.nmap_automatic.push(NseScriptRun {
            id: s.id.clone(),
            output: s.output.clone(),
            categories: Vec::new(),
        });
    }
    for s in family {
        let categories = inventory
            .iter()
            .find(|i| i.name == s.id)
            .map(|i| i.categories.clone())
            .unwrap_or_default();
        match classify_nse_output(&s.id, &s.output) {
            NseVerdict::NotVulnerable => {
                run.observations.push(format!(
                    "{}: the check ran and reported the target not vulnerable ({})",
                    s.id,
                    truncate(&s.output, 240)
                ));
            }
            NseVerdict::Observation => {
                if s.output.trim().is_empty() {
                    // The script *ran* and had nothing to report. That is
                    // the evidence a `no_issue_found` outcome needs — it is
                    // materially different from the script never running.
                    run.observations
                        .push(format!("{}: the check ran and reported nothing", s.id));
                } else {
                    run.observations
                        .push(format!("{}: {}", s.id, truncate(&s.output, 240)));
                }
            }
            NseVerdict::Vulnerable { .. } => {}
        }
        run.results.push(NseScriptRun {
            id: s.id,
            output: s.output,
            categories,
        });
    }

    run.duration_secs = started.elapsed().as_secs();
    run
}

/// A script result recovered from nmap's XML output.
#[derive(Debug, Clone)]
pub struct XmlScript {
    /// The script's id.
    pub id: String,
    /// The script's output.
    pub output: String,
}

/// Split nmap's script output into the selected family and the scripts
/// nmap ran on its own account.
///
/// With service detection enabled, nmap runs a few scripts of its own
/// (`fingerprint-strings` and the version probes). Those are real
/// execution, but they are not the family the engine selected and they
/// carry no verdict about it. Counting them as the family's output would
/// turn *"nmap identified the service"* into *"the vulnerability scripts
/// reported something"* — the exact substitution the evidence bar
/// forbids.
///
/// Splitting them here (rather than inline in `run_nse`) keeps the rule
/// testable without an nmap binary.
pub fn split_family(
    scripts: Vec<XmlScript>,
    selected: &[String],
) -> (Vec<XmlScript>, Vec<XmlScript>) {
    let mut family = Vec::new();
    let mut automatic = Vec::new();
    for s in scripts {
        if selected.iter().any(|sel| sel == &s.id) {
            family.push(s);
        } else {
            automatic.push(s);
        }
    }
    (family, automatic)
}

/// Build nmap's port specification for a port and protocol.
///
/// nmap does **not** accept the OpenSSL-style `8766/tcp` spelling. Its
/// syntax is `-p T:8766` for TCP, `-p U:53` for UDP and `-p S:…` for
/// SCTP, and an unprefixed port means TCP. Passing `8766/tcp` makes nmap
/// abort with *"Your port specifications are illegal"* before it ever
/// touches the target, so the family runs and reports nothing.
///
/// This was found by running the primitive against a live fixture, not by
/// reading the source: the first live run selected the right scripts,
/// refused the right scripts, and then produced no output at all.
pub fn nmap_port_spec(port: u16, proto: &str) -> String {
    match proto.trim().to_ascii_lowercase().as_str() {
        "udp" | "u" => format!("U:{}", port),
        "sctp" | "s" => format!("S:{}", port),
        _ => format!("T:{}", port),
    }
}

/// Read nmap's own error message out of its XML output.
///
/// nmap reports a failed run as
/// `<finished … exit="error" errormsg="…"/>` inside `<runstats>`. The
/// message is the only accurate account of *why* the scan did not happen,
/// so it is surfaced rather than replaced with a guess.
pub fn nmap_run_error(xml: &str) -> Option<String> {
    let start = xml.find("<finished")?;
    let tag_end = find_tag_end(xml, start)?;
    let tag = &xml[start..tag_end];
    let exit = xml_attr(tag, "exit").unwrap_or_default();
    if exit != "error" {
        return None;
    }
    let msg = xml_attr(tag, "errormsg").unwrap_or_default();
    if msg.trim().is_empty() {
        Some("nmap exited with an error and gave no message".to_string())
    } else {
        Some(msg)
    }
}

/// Recover the script results from nmap's XML output.
///
/// nmap's XML carries each script's verdict in an `output` attribute, so
/// the parse is a targeted attribute read rather than a general XML
/// walk — which keeps the module dependency-free.
pub fn parse_nse_xml(text: &str) -> Vec<XmlScript> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = text[cursor..].find("<script") {
        let start = cursor + rel;
        // Make sure this is a tag and not a longer word.
        let after = text[start + 7..].chars().next();
        if !matches!(after, Some(c) if c.is_whitespace() || c == '>' || c == '/') {
            cursor = start + 7;
            continue;
        }
        let Some(tag_end) = find_tag_end(text, start) else {
            break;
        };
        let tag = &text[start..tag_end];
        let id = xml_attr(tag, "id").unwrap_or_default();
        let output = xml_attr(tag, "output").unwrap_or_default();
        if !id.is_empty() {
            out.push(XmlScript { id, output });
        }
        cursor = tag_end + 1;
    }
    out
}

/// Find the end of a tag, respecting quoted attribute values.
fn find_tag_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => {
                if c == b'"' || c == b'\'' {
                    quote = Some(c);
                } else if c == b'>' {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

/// Read an attribute out of a tag.
fn xml_attr(tag: &str, name: &str) -> Option<String> {
    let needle = format!("{}=\"", name);
    let start = tag.find(&needle)? + needle.len();
    let rest = &tag[start..];
    let end = rest.find('"')?;
    Some(xml_unescape(&rest[..end]))
}

/// Decode the XML entities nmap emits.
///
/// The entity names are written as bare ASCII so the decoder is not
/// itself rewritten by anything that normalises markup in source files.
pub fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_end) = s[i..].find(';') {
                let name = &s[i + 1..i + rel_end];
                let replacement = match name {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => decode_numeric_entity(name),
                };
                if let Some(r) = replacement {
                    out.push(r);
                    i += rel_end + 1;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Decode an XML numeric character reference.
///
/// nmap writes the newline inside a script's output as `&#xa;` rather
/// than as a literal newline, because the output is embedded in an XML
/// attribute. A decoder that only knows the five named entities leaves
/// `&#xa;` in the text — so the operator reads a banner with `&#xa;`
/// where the line breaks should be, and the JSON archive carries the
/// escape sequence instead of the text it stands for.
///
/// Both the decimal (`&#10;`) and hexadecimal (`&#xA;`) forms are
/// accepted, and a reference to a code point that XML 1.0 does not allow
/// as a character is left alone rather than silently replaced — the text
/// is evidence, and a lossy decoder makes evidence that does not say what
/// was observed.
fn decode_numeric_entity(name: &str) -> Option<char> {
    let body = name.strip_prefix('#')?;
    let code = match body.strip_prefix(['x', 'X']) {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => body.parse::<u32>().ok()?,
    };
    // XML 1.0 legal characters: tab, LF, CR, and the printable range.
    if !(code == 0x09 || code == 0x0a || code == 0x0d || (0x20..=0xd7ff).contains(&code)) {
        return None;
    }
    char::from_u32(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_help_output_is_parsed() {
        let text = r#"
Starting Nmap 7.993 ( https://nmap.org ) at 2026-11-28 08:35 +0530

http-vuln-cve2006-3392
Categories: exploit vuln intrusive
https://nmap.org/nsedoc/scripts/http-vuln-cve2006-3392.html
  Exploits a file disclosure vulnerability.

smb-vuln-ms08-067
Categories: vuln safe
https://nmap.org/nsedoc/scripts/smb-vuln-ms08-067.html
  Checks for the MS08-067 vulnerability.
"#;
        let scripts = parse_script_help(text);
        assert_eq!(scripts.len(), 2);
        assert_eq!(scripts[0].name, "http-vuln-cve2006-3392");
        assert!(scripts[0].categories.contains(&"intrusive".to_string()));
        assert_eq!(scripts[1].name, "smb-vuln-ms08-067");
        assert!(scripts[1].categories.contains(&"safe".to_string()));
    }

    #[test]
    fn intrusive_and_brute_scripts_are_denied() {
        let intrusive = ScriptInfo {
            name: "http-vuln-cve2006-3392".into(),
            categories: vec!["exploit".into(), "vuln".into(), "intrusive".into()],
        };
        assert!(script_allowed(&intrusive).is_err());

        let brute = ScriptInfo {
            name: "ssh-brute".into(),
            categories: vec!["auth".into(), "vuln".into()],
        };
        assert!(script_allowed(&brute).is_err());

        let safe = ScriptInfo {
            name: "smb-vuln-ms08-067".into(),
            categories: vec!["vuln".into(), "safe".into()],
        };
        assert!(script_allowed(&safe).is_ok());
    }

    #[test]
    fn name_fragments_are_denied_even_in_a_permitted_category() {
        let crashing = ScriptInfo {
            name: "smb-vuln-ms17-010".into(),
            categories: vec!["vuln".into()],
        };
        assert!(script_allowed(&crashing).is_err());

        let credential = ScriptInfo {
            name: "redis-brute".into(),
            categories: vec!["vuln".into()],
        };
        assert!(script_allowed(&credential).is_err());
    }

    #[test]
    fn the_budget_caps_the_selected_scripts() {
        let inventory: Vec<ScriptInfo> = (0..30)
            .map(|i| ScriptInfo {
                name: format!("http-vuln-test-{}", i),
                categories: vec!["vuln".into()],
            })
            .collect();
        let budget = NseBudget {
            max_scripts: 5,
            ..NseBudget::default()
        };
        let (selected, denied) = select_scripts(&inventory, &budget);
        assert_eq!(selected.len(), 5);
        assert_eq!(denied.len(), 25);
        assert!(denied.iter().any(|d| d.contains("budget")));
    }

    #[test]
    fn numeric_character_references_are_decoded() {
        // nmap writes the newline inside a script's output as `&#xa;`.
        // Leaving it in place puts the escape sequence into the banner
        // the operator reads and into the archived JSON.
        assert_eq!(
            xml_unescape("HTTP/1.1 200 OK&#xa;Content-Type: text/html"),
            "HTTP/1.1 200 OK\nContent-Type: text/html"
        );
        assert_eq!(xml_unescape("&#65;&#x42;"), "AB");
        assert_eq!(xml_unescape("<b>"), "<b>");
        assert_eq!(xml_unescape("a & b"), "a & b");
    }

    #[test]
    fn the_severity_follows_the_impact_the_output_names() {
        // A confirmed remote-code-execution check is Critical whatever
        // family found it. Rating it Medium because the family is
        // `http-vuln` under-rates the finding and lets it slip below
        // the §9 stop threshold.
        let rce =
            "VULNERABLE:\n  Remote Code Execution in HTTP.sys (MS15-034)\n    State: VULNERABLE";
        assert_eq!(
            nse_severity("http-vuln-cve2015-1635", rce),
            Severity::Critical
        );

        let sqli = "VULNERABLE:\n  SQL Injection in the login form\n    State: VULNERABLE";
        assert_eq!(nse_severity("http-vuln-cve2011-3192", sqli), Severity::High);

        let bypass = "VULNERABLE:\n  Authentication Bypass\n    State: VULNERABLE";
        assert_eq!(nse_severity("http-vuln-test", bypass), Severity::High);
    }

    #[test]
    fn an_explicit_severity_in_the_output_beats_the_impact_phrase() {
        let out = "Severity: LOW\n  Remote Code Execution\n  State: VULNERABLE";
        assert_eq!(nse_severity("http-vuln-test", out), Severity::Low);
    }

    #[test]
    fn the_family_default_is_the_floor_when_the_output_says_nothing() {
        let bare = "VULNERABLE:\n  State: VULNERABLE";
        assert_eq!(nse_severity("http-vuln-test", bare), Severity::Medium);
        assert_eq!(nse_severity("smb-vuln-test", bare), Severity::High);
        assert_eq!(nse_severity("dns-vuln-test", bare), Severity::Low);
    }

    #[test]
    fn a_script_naming_a_cve_is_titled_with_the_cve() {
        assert_eq!(
            nse_finding_title("http-vuln-cve2015-1635"),
            "NSE check reported a vulnerable state — CVE-2015-1635"
        );
        // A script with no CVE falls back to its own name.
        assert_eq!(
            nse_finding_title("http-shellshock"),
            "NSE check reported a vulnerable state — Http shellshock"
        );
    }

    #[test]
    fn an_illegal_numeric_reference_is_left_alone() {
        // The text is evidence. A reference to a code point XML 1.0 does
        // not allow is kept verbatim rather than silently dropped or
        // replaced with a replacement character.
        assert_eq!(xml_unescape("before&#0;after"), "before&#0;after");
        assert_eq!(xml_unescape("&#x110000;"), "&#x110000;");
        assert_eq!(xml_unescape("&#notanumber;"), "&#notanumber;");
    }

    #[test]
    fn nse_xml_script_output_is_recovered() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun>
<host><ports><port protocol="tcp" portid="80">
<state state="open" reason="syn-ack"/>
<service name="http" product="nginx"/>
<script id="http-title" output="Example & Domain"/>
<script id="http-vuln-test" output="State: VULNERABLE">
  <elem key="x">y</elem>
</script>
</port></ports>
<hostscript><script id="smb-os-discovery" output="Windows 10"/></hostscript>
</host>
</nmaprun>"#;
        let scripts = parse_nse_xml(xml);
        assert_eq!(scripts.len(), 3);
        assert_eq!(scripts[0].id, "http-title");
        assert_eq!(scripts[0].output, "Example & Domain");
        assert!(scripts[1].output.contains("VULNERABLE"));
        assert_eq!(scripts[2].id, "smb-os-discovery");
    }

    #[test]
    fn vulnerable_output_is_confirmed_and_negative_output_is_not() {
        assert!(matches!(
            classify_nse_output("http-vuln-x", "State: VULNERABLE"),
            NseVerdict::Vulnerable {
                confidence: "CONFIRMED",
                ..
            }
        ));
        assert_eq!(
            classify_nse_output("http-vuln-x", "Host is not vulnerable"),
            NseVerdict::NotVulnerable
        );
        assert_eq!(
            classify_nse_output("http-title", "Example Domain"),
            NseVerdict::Observation
        );
    }

    #[test]
    fn a_cve_named_without_an_explicit_state_stays_likely() {
        assert!(matches!(
            classify_nse_output(
                "http-vuln-cve2017-5638",
                "CVE-2017-5638 may affect this host"
            ),
            NseVerdict::Vulnerable {
                confidence: "LIKELY",
                ..
            }
        ));
    }

    #[test]
    fn cve_identifiers_are_extracted() {
        assert_eq!(
            first_cve("This is CVE-2021-44228 exactly"),
            Some("CVE-2021-44228".to_string())
        );
        assert_eq!(first_cve("no identifier here"), None);
    }

    #[test]
    fn the_mode_vocabulary_resolves() {
        assert_eq!(NseCategory::from_mode("http"), Some(NseCategory::HttpVuln));
        assert_eq!(NseCategory::from_mode("smb"), Some(NseCategory::SmbVuln));
        assert_eq!(
            NseCategory::from_mode("ldap"),
            Some(NseCategory::LdapRootDse)
        );
        assert_eq!(NseCategory::from_mode("nonsense"), None);
    }

    #[test]
    fn every_class_with_a_default_family_has_one() {
        for class in crate::surface::ALL_CLASSES {
            if let Some(cat) = NseCategory::for_class(*class) {
                assert!(!cat.expr().is_empty());
            }
        }
    }

    #[test]
    fn the_port_specification_uses_nmaps_own_syntax() {
        // nmap rejects `8766/tcp` outright: "Your port specifications are
        // illegal". The family must use the `T:`/`U:` prefixes.
        assert_eq!(nmap_port_spec(8766, "tcp"), "T:8766");
        assert_eq!(nmap_port_spec(53, "udp"), "U:53");
        assert_eq!(nmap_port_spec(53, "UDP"), "U:53");
        assert_eq!(nmap_port_spec(445, "tcp"), "T:445");
        assert_eq!(nmap_port_spec(22, ""), "T:22");
    }

    #[test]
    fn nmaps_own_error_is_read_out_of_the_xml() {
        let xml = r#"<nmaprun><runstats><finished time="1" exit="error"
          errormsg="Error #487: Your port specifications are illegal."/>
        <hosts up="0" down="0" total="0"/></runstats></nmaprun>"#;
        let err = nmap_run_error(xml).expect("the error must be surfaced");
        assert!(
            err.contains("port specifications are illegal"),
            "got: {}",
            err
        );
    }

    #[test]
    fn a_successful_run_has_no_error_to_report() {
        let xml = r#"<nmaprun><runstats><finished time="1" exit="success"
          summary="Nmap done"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>"#;
        assert!(nmap_run_error(xml).is_none());
    }

    #[test]
    fn nmaps_own_scripts_are_not_counted_as_the_selected_family() {
        // This is the shape nmap actually produces with `-sV`: the
        // fingerprint script nmap runs by itself, plus the family the
        // engine asked for.
        let scripts = vec![
            XmlScript {
                id: "fingerprint-strings".into(),
                output: "GetRequest: HTTP/1.1 200 OK".into(),
            },
            XmlScript {
                id: "http-vuln-cve2011-3192".into(),
                output: "State: VULNERABLE".into(),
            },
        ];
        let selected = vec!["http-vuln-cve2011-3192".to_string()];
        let (family, automatic) = split_family(scripts, &selected);
        assert_eq!(family.len(), 1);
        assert_eq!(family[0].id, "http-vuln-cve2011-3192");
        assert_eq!(automatic.len(), 1);
        assert_eq!(automatic[0].id, "fingerprint-strings");
    }
}
