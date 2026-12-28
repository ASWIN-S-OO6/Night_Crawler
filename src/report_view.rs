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

use crate::types::{CveEntry, ReconResults, RedTeamResults, RedTeamTest, VulnFinding};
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
    results
        .redteam
        .all()
        .into_iter()
        .filter(|t| t.is_hardening_note())
        .collect()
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
    results
        .cves
        .iter()
        .filter(|c| c.is_version_verified())
        .collect()
}

/// CVE references that are only keyword or mirror hits.
///
/// The NVD fuzzy-keyword endpoint answers with unrelated products and the
/// mirror search answers with whatever it felt like. A hit from either has
/// no observed product and no observed version, so it is a *candidate
/// reference* and nothing more. It is shown in its own section with that
/// label, and it never reaches the findings table.
pub fn unverified_cves(results: &ReconResults) -> Vec<&CveEntry> {
    results
        .cves
        .iter()
        .filter(|c| !c.is_version_verified())
        .collect()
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
    origin_probe_in(&results.redteam, v)
}

/// The red-team probe a finding came from, without requiring the whole
/// result set. This lets the recursive agent use the same attribution before
/// its final results are assembled.
pub fn origin_probe_in<'a>(
    redteam: &'a RedTeamResults,
    v: &VulnFinding,
) -> Option<&'a RedTeamTest> {
    let all = redteam.all();
    if let Some(t) = all
        .iter()
        .find(|t| !t.is_hardening_note() && v.title == format!("{} — {}", t.category, t.technique))
    {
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
    // The directory and local-escalation families read their facts from
    // the live target: the security descriptor bytes came out of the
    // directory's own `nTSecurityDescriptor`, and the file permissions
    // came out of the running host's filesystem. Both are executed
    // observations, so they must not be downgraded to "unverified" — that
    // downgrade would tell the operator to re-test something the
    // engagement already read directly.
    //
    // The stable identifier is the authority here: it is machine-generated
    // by the module that read the target, so it cannot be lost when a
    // title is reworded.
    if let Some(kind) = stable_family_id(results, v) {
        if (is_ad_family_id(&kind) || PrivEscWeakness::is_privesc_id(&kind))
            && !v.evidence.trim().is_empty()
        {
            return ProofBasis::ExecutedLive;
        }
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
    is_static_cve_conclusion_in(&results.cves, v)
}

/// The version-match check without the whole result set. The CVE register
/// remains the authority; the prose prefix is only the legacy fallback.
pub fn is_static_cve_conclusion_in(cves: &[CveEntry], v: &VulnFinding) -> bool {
    let cve_id = match v.cve.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id,
        None => return false,
    };
    if cves
        .iter()
        .any(|c| c.id.eq_ignore_ascii_case(cve_id) && c.is_version_verified())
    {
        return true;
    }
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
    /// A directory-level escalation path: DCSync, GenericAll, WriteDacl,
    /// a roastable service principal, delegation, nested group membership
    /// or a weak domain password policy.
    ActiveDirectory,
    /// A local privilege-escalation path on the host the agent runs on:
    /// sudo, SUID, a writable cron target, a writable systemd unit, a
    /// writable PATH directory or the Docker socket.
    LocalPrivilegeEscalation,
    Generic,
}

/// The Active Directory weakness sub-family.
///
/// The sub-family decides which exploitation route the guidance gives —
/// DCSync is a replication request, Kerberoasting is an offline ticket
/// crack, and a weak password policy is a configuration change. They are
/// not interchangeable, so they are not one block of prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdWeakness {
    Dcsync,
    AllExtendedRights,
    GenericAll,
    WriteDacl,
    WriteOwner,
    WriteMemberOf,
    WritePassword,
    WriteServicePrincipalName,
    UnrestrictedDacl,
    SpnRoast,
    AsrepRoast,
    UnconstrainedDelegation,
    ConstrainedDelegation,
    Rbcd,
    GroupMembership,
    PasswordPolicy,
    StaleCredentials,
}

impl AdWeakness {
    /// Classify the directory escalation path from its stable kind.
    pub fn from_kind(kind: &str) -> AdWeakness {
        match kind {
            "dcsync_get_changes" | "dcsync_get_changes_all" | "dcsync_set_secret" => {
                AdWeakness::Dcsync
            }
            "all_extended_rights" => AdWeakness::AllExtendedRights,
            "generic_all" => AdWeakness::GenericAll,
            "generic_all_object_type" => AdWeakness::GenericAll,
            "write_dacl" => AdWeakness::WriteDacl,
            "write_owner" => AdWeakness::WriteOwner,
            "write_memberof" => AdWeakness::WriteMemberOf,
            "write_password" | "set_password" => AdWeakness::WritePassword,
            "write_serviceprincipalname" => AdWeakness::WriteServicePrincipalName,
            "write_properties" => AdWeakness::GenericAll,
            "unrestricted_dacl" => AdWeakness::UnrestrictedDacl,
            "owner_is_principal" => AdWeakness::WriteOwner,
            "spn_roast" => AdWeakness::SpnRoast,
            "asrep_roast" => AdWeakness::AsrepRoast,
            "unconstrained_delegation" => AdWeakness::UnconstrainedDelegation,
            "constrained_delegation" => AdWeakness::ConstrainedDelegation,
            "rbcd" => AdWeakness::Rbcd,
            "group_membership" => AdWeakness::GroupMembership,
            "password_policy" => AdWeakness::PasswordPolicy,
            "stale_credentials" => AdWeakness::StaleCredentials,
            _ => AdWeakness::GenericAll,
        }
    }

    /// Classify the directory escalation path from the finding's own text.
    ///
    /// The report view holds the register entry, not the escalation path,
    /// so the family is recovered from the title the register carries. The
    /// title is machine-generated by the AD module, so the markers are
    /// stable.
    pub fn from_text(hay: &str) -> AdWeakness {
        if hay.contains("dcsync rights granted") {
            AdWeakness::Dcsync
        } else if hay.contains("all extended rights granted") {
            AdWeakness::AllExtendedRights
        } else if hay.contains("genericall") || hay.contains("blanket grant") {
            AdWeakness::GenericAll
        } else if hay.contains("writedacl") {
            AdWeakness::WriteDacl
        } else if hay.contains("writeowner") || hay.contains("unprivileged owner") {
            AdWeakness::WriteOwner
        } else if hay.contains("write access to memberof") {
            AdWeakness::WriteMemberOf
        } else if hay.contains("write access to a password attribute")
            || hay.contains("password-setting right")
        {
            AdWeakness::WritePassword
        } else if hay.contains("write access to serviceprincipalname") {
            AdWeakness::WriteServicePrincipalName
        } else if hay.contains("no effective acl") {
            AdWeakness::UnrestrictedDacl
        } else if hay.contains("kerberoastable") {
            AdWeakness::SpnRoast
        } else if hay.contains("as-rep roastable") {
            AdWeakness::AsrepRoast
        } else if hay.contains("unconstrained delegation") {
            AdWeakness::UnconstrainedDelegation
        } else if hay.contains("resource-based constrained delegation") {
            AdWeakness::Rbcd
        } else if hay.contains("constrained delegation") {
            AdWeakness::ConstrainedDelegation
        } else if hay.contains("nested membership") {
            AdWeakness::GroupMembership
        } else if hay.contains("weak domain password policy") {
            AdWeakness::PasswordPolicy
        } else if hay.contains("stale credential") {
            AdWeakness::StaleCredentials
        } else {
            AdWeakness::GenericAll
        }
    }
}

/// The local privilege-escalation weakness sub-family.
///
/// The classification is driven by the finding's **stable identifier** —
/// the machine-generated `id` the privesc module assigns — because prose
/// markers drift whenever a title is reworded, and a reworded title used
/// to send a local finding to the generic web guidance block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivEscWeakness {
    SudoNoPasswd,
    SuidRoot,
    SgidInventory,
    CronWritableTarget,
    SystemdWritableExec,
    WritablePathDirs,
    DockerSocket,
    WritableSensitiveFile,
    SudoersWritable,
    ContainerRuntime,
    UserNamespaces,
    CredentialExposure,
    Generic,
}

impl PrivEscWeakness {
    /// Classify the local escalation finding from its stable identifier.
    ///
    /// The identifiers are the ones `modules::privesc` emits. Prose is
    /// deliberately *not* consulted here — see the enum's documentation.
    pub fn from_id(id: &str) -> PrivEscWeakness {
        match id.trim().to_ascii_lowercase().as_str() {
            "sudo_nopasswd" => PrivEscWeakness::SudoNoPasswd,
            "suid_inventory" | "suid_root" => PrivEscWeakness::SuidRoot,
            "sgid_inventory" => PrivEscWeakness::SgidInventory,
            "cron_writable_target"
            | "cron_world_writable_target"
            | "cron_dangerous_world_writable_arg" => PrivEscWeakness::CronWritableTarget,
            "systemd_writable_exec" | "systemd_writable_unit" => {
                PrivEscWeakness::SystemdWritableExec
            }
            "writable_path_dir" | "writable_path_dirs" | "relative_path_entry" => {
                PrivEscWeakness::WritablePathDirs
            }
            "docker_socket" | "docker_group" => PrivEscWeakness::DockerSocket,
            "writable_sensitive_file" | "privileged_config_writable" => {
                PrivEscWeakness::WritableSensitiveFile
            }
            "writable_sudoers" => PrivEscWeakness::SudoersWritable,
            "container_runtime" => PrivEscWeakness::ContainerRuntime,
            "userns" | "no_new_privs" | "seccomp_filter" => PrivEscWeakness::UserNamespaces,
            "shadow_readable" | "ssh_private_key_exposed" | "bash_history_exposed" => {
                PrivEscWeakness::CredentialExposure
            }
            _ => PrivEscWeakness::Generic,
        }
    }

    /// True when the identifier belongs to the local escalation family.
    ///
    /// This is the authoritative membership test: a finding whose id is
    /// one the privesc module emits is a local escalation finding, whatever
    /// its prose says.
    pub fn is_privesc_id(id: &str) -> bool {
        !matches!(PrivEscWeakness::from_id(id), PrivEscWeakness::Generic)
    }
}

/// Classify a finding into a weakness family.
///
/// The classifier reads the whole record — title, description, evidence and
/// the originating probe's category — because the same words can appear in
/// a benign context ("the response did not reflect the payload") and in a
/// real one.
pub fn classify(results: &ReconResults, v: &VulnFinding, probe: Option<&RedTeamTest>) -> Weakness {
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

    let hay = format!(
        "{} {} {} {}",
        v.title, v.description, v.evidence, v.affected
    )
    .to_ascii_lowercase();

    if v.cve.is_some() {
        return Weakness::Cve;
    }
    // The directory-level and local escalation families are detected
    // **before** the generic service family, because a DCSync finding
    // mentions "ldap" and would otherwise be filed as a weak service.
    //
    // Both families are recognised by their **stable identifier** first:
    // the ids are machine-generated by the modules that emit them, so they
    // cannot drift when a title is reworded. Prose markers remain as a
    // fallback for registers written before the ids were persisted.
    let stable = stable_family_id(results, v);
    let stable_kind = stable.as_deref().unwrap_or("");
    if is_ad_finding(&hay) || is_ad_family_id(stable_kind) {
        return Weakness::ActiveDirectory;
    }
    if is_privesc_finding(&hay) || PrivEscWeakness::is_privesc_id(stable_kind) {
        return Weakness::LocalPrivilegeEscalation;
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

/// True when the finding describes a directory-level escalation path.
///
/// The markers are the ones the AD module emits in the finding's title —
/// they are stable, machine-generated and specific to the directory
/// families. A plain "LDAP anonymous bind" observation does not match,
/// because it is an enumeration result and not an escalation path.
fn is_ad_finding(hay: &str) -> bool {
    const MARKERS: &[&str] = &[
        "dcsync rights granted",
        "all extended rights granted",
        "genericall on a directory object",
        "blanket grant on a directory object type",
        "writedacl on a directory object",
        "writeowner on a directory object",
        "unprivileged owner of a directory object",
        "write access to memberof",
        "write access to a password attribute",
        "write access to serviceprincipalname",
        "unqualified write access to a directory object",
        "password-setting right",
        "directory object with no effective acl",
        "kerberoastable service account",
        "as-rep roastable account",
        "unconstrained delegation enabled",
        "constrained delegation configured",
        "resource-based constrained delegation configured",
        "nested membership in a privileged group",
        "weak domain password policy",
        "stale credential on a directory account",
        "ms-ds-replication-get-changes",
        "ds-replication-get-changes",
    ];
    MARKERS.iter().any(|m| hay.contains(m))
}

/// True when the finding describes a local privilege-escalation path.
fn is_privesc_finding(hay: &str) -> bool {
    const MARKERS: &[&str] = &[
        "sudo nopasswd",
        "sudo permits",
        "suid root",
        "suid binary",
        "sgid binary",
        "writable cron target",
        "cron target is writable",
        "writable systemd",
        "systemd unit is writable",
        "writable path director",
        "docker socket",
        "sudoers is writable",
        "sudoers file is writable",
        "writable sensitive file",
    ];
    MARKERS.iter().any(|m| hay.contains(m))
}

/// True when the finding's identifier belongs to the Active Directory
/// family.
///
/// The identifiers are the `kind` strings the AD module assigns to an
/// escalation path, and they are the authority: a title that no longer
/// contains the marker word still names a directory finding.
pub fn is_ad_family_id(id: &str) -> bool {
    const IDS: &[&str] = &[
        "dcsync_get_changes",
        "dcsync_get_changes_all",
        "dcsync_set_secret",
        "all_extended_rights",
        "generic_all",
        "generic_all_object_type",
        "write_dacl",
        "write_owner",
        "owner_is_principal",
        "write_memberof",
        "write_password",
        "write_serviceprincipalname",
        "write_properties",
        "set_password",
        "unrestricted_dacl",
        "spn_roast",
        "asrep_roast",
        "unconstrained_delegation",
        "constrained_delegation",
        "rbcd",
        "password_policy",
        "stale_credentials",
        "group_nesting",
    ];
    let id = id.trim().to_ascii_lowercase();
    IDS.iter().any(|i| id == *i)
}

/// The ATT&CK technique and CWE the native identity modules assigned to a
/// finding.
///
/// The red-team probes carry their own technique and CWE mappings, but the
/// Active Directory and local-escalation modules read their facts straight
/// from the target — a security descriptor or a file's mode — and they map
/// those facts to ATT&CK and CWE as well. Without this lookup the drill-down
/// would show an empty ATT&CK tab for exactly the findings whose technique
/// is most specific (DCSync, T1003.006).
pub fn native_attack_mapping(
    results: &ReconResults,
    v: &VulnFinding,
) -> (Option<String>, Option<String>) {
    if let Some(ad) = results.ad.as_ref() {
        if let Some(p) = ad
            .escalation_paths
            .iter()
            .find(|p| crate::types::ad_finding_title(p) == v.title)
        {
            return (p.mitre.clone(), p.cwe.clone());
        }
    }
    if let Some(pe) = results.privesc.as_ref() {
        if let Some(f) = pe.findings.iter().find(|f| f.title == v.title) {
            return (f.mitre.clone(), f.cwe.clone());
        }
    }
    (None, None)
}

/// The stable machine-generated identifier of the finding, when it came
/// from one of the native identity modules.
///
/// The AD and privesc modules assign every path and every finding a
/// stable `kind`/`id`. Those identifiers are the **authority** on what
/// family a finding belongs to — the prose title can be reworded, and a
/// reworded title used to send a local filesystem finding to the generic
/// *web* guidance block, which emitted `curl` commands for a Linux
/// permission fact.
///
/// The lookup is by title because the register entry is the projection of
/// the path, and the title is what the projection carries.
pub fn stable_family_id(results: &ReconResults, v: &VulnFinding) -> Option<String> {
    stable_family_id_in(results.ad.as_ref(), results.privesc.as_ref(), v)
}

/// The stable identifier lookup without the whole result set. Native AD and
/// local-privilege modules use this during both planning and rendering.
pub fn stable_family_id_in(
    ad: Option<&crate::types::AdResults>,
    privesc: Option<&crate::types::PrivEscResults>,
    v: &VulnFinding,
) -> Option<String> {
    if let Some(ad) = ad {
        if let Some(p) = ad
            .escalation_paths
            .iter()
            .find(|p| crate::types::ad_finding_title(p) == v.title)
        {
            return Some(p.kind.clone());
        }
    }
    if let Some(pe) = privesc {
        if let Some(f) = pe.findings.iter().find(|f| f.title == v.title) {
            return Some(f.id.clone());
        }
    }
    None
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
    let family = classify(results, v, probe);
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
        Weakness::ActiveDirectory => ad_guidance(results, &asset, v),
        Weakness::LocalPrivilegeEscalation => privesc_guidance(results, &asset, v),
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

fn sqli_guidance(
    asset: &str,
    param: Option<&str>,
    payload: &str,
    v: &VulnFinding,
) -> ExploitGuidance {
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
            "The application's database account can read the tables the query touches.".to_string(),
            "No WAF or input filter blocks the differential — the engagement's baseline \
             comparison already proved the behaviour differs from unmodified input."
                .to_string(),
        ],
        steps: vec![
            "Re-establish the differential: replay the boolean pair from the evidence \
             block and confirm the true and false branches still diverge."
                .to_string(),
            "Determine the injectable position and column count with ORDER BY probes.".to_string(),
            "Enumerate the database schema, then the tables reachable from the injected \
             query."
                .to_string(),
            "Extract only what proves impact — one row, one column — and record it.".to_string(),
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

fn xss_guidance(
    asset: &str,
    param: Option<&str>,
    payload: &str,
    v: &VulnFinding,
) -> ExploitGuidance {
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
            "Stop after the confirmation. Do not enumerate the whole table.".to_string(),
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
            "The endpoint's response contains data the attacker should not read.".to_string(),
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
            "Confirm evaluation with arithmetic (the engagement already did this).".to_string(),
            "Enumerate the reachable object graph read-only — string builtins first.".to_string(),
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
            "The parameter's value is placed into a header without stripping CR/LF.".to_string(),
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
        summary: "A file or resource that should not be public was served with content \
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
    commands.push(
        "# 3. Reproduce the vendor's proof-of-concept in a lab, then against staging".to_string(),
    );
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
            "The service's authentication must be weak, absent, or bypassable.".to_string(),
        ],
        steps: vec![
            "Establish what the service requires: banner, version, and whether \
             authentication is enforced before any action."
                .to_string(),
            "Review the service's known weaknesses for the confirmed version.".to_string(),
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

/// The exploitation guidance for a directory-level escalation path.
///
/// The route differs per family, and the difference matters: DCSync is a
/// replication request the directory will answer, Kerberoasting is an
/// **offline** crack of a service ticket, and a weak password policy is a
/// configuration change. Handing the operator one generic block for all
/// three would be as useless as handing them a CVE number.
fn ad_guidance(results: &ReconResults, asset: &str, v: &VulnFinding) -> ExploitGuidance {
    // The stable identifier decides the family: the AD module assigns a
    // `kind` to every escalation path and that kind is machine-generated.
    // Prose is only a fallback for registers written before the paths were
    // persisted alongside the findings.
    let hay = format!("{} {}", v.title, v.evidence).to_ascii_lowercase();
    let sub = match stable_family_id(results, v) {
        Some(kind) if is_ad_family_id(&kind) => AdWeakness::from_kind(&kind),
        _ => AdWeakness::from_text(&hay),
    };

    let principal = v
        .title
        .rsplit("— ")
        .next()
        .unwrap_or(asset)
        .trim()
        .to_string();

    let (summary, preconditions, steps, commands, rail) = match sub {
        AdWeakness::Dcsync => (
            format!(
                "The directory's own security descriptor grants replication rights \
                 (Get-Changes / Get-Changes-All) to {}. A principal holding those rights \
                 can ask the domain controller to replicate the directory's secrets, \
                 which yields the KRBTGT hash and every domain account hash.",
                principal
            ),
            vec![
                "The attacker must control the principal that holds the replication \
                 grant — possessing it is what turns this from a misconfiguration into \
                 a domain compromise."
                    .to_string(),
                "The replication request must reach a domain controller. Port 135 and \
                 the RPC dynamic ports must be reachable."
                    .to_string(),
                "The request must be sent from a host the domain controller accepts \
                 as a replication client."
                    .to_string(),
            ],
            vec![
                "Confirm the grant by reading the domain object's \
                 `nTSecurityDescriptor` and checking for the two replication GUIDs \
                 — this is the same parse the engagement performed."
                    .to_string(),
                "Confirm the principal can authenticate to the domain before \
                 attempting replication; a grant on an account that cannot log in is \
                 latent rather than live."
                    .to_string(),
                "Request replication for the domain and the configuration partition \
                 separately — a partial replication still yields useful material."
                    .to_string(),
                "Record the accounts and machine accounts that came back. That list is \
                 the measurable impact."
                    .to_string(),
            ],
            vec![
                "# 1. Confirm the replication grant on the domain object\n\
                 #    (read-only — the engagement already parsed this descriptor)\n\
                 ldapsearch -x -H ldap://<DC>:389 -b \"<DOMAIN_DN>\" \\\n  \
                   -s base '(objectClass=domain)' nTSecurityDescriptor"
                    .to_string(),
                "# 2. Replicate the domain partition using the compromised principal\n\
                 #    (offline crack afterwards; nothing is modified on the DC)\n\
                 secretsdump.py -just-dc-user '<DOMAIN>'/'<USER>':'<PASSWORD>'@<DC>"
                    .to_string(),
                "# 3. Replicate the configuration partition (GPOs, trusts, ACLs)\n\
                 secretsdump.py -just-dc-user '<DOMAIN>'/'<USER>':'<PASSWORD>'@<DC> \\\n  \
                   -configuration"
                    .to_string(),
            ],
            "Replication extracts credentials. Treat the output as a secret: store it \
             encrypted, do not paste it into tickets or chat, and rotate the affected \
             accounts after the engagement.",
        ),
        AdWeakness::GenericAll => (
            format!(
                "The directory object grants GenericAll to {}. GenericAll is the \
                 union of every object-specific right — the attacker can rewrite the \
                 object's DACL, take ownership, change its attributes and write a new \
                 password on it.",
                principal
            ),
            vec![
                "The attacker must control the principal that holds the grant.".to_string(),
                "The target object must be one where GenericAll is materially \
                 dangerous — the domain object, an OU, a Group Policy container, a \
                 user or a computer."
                    .to_string(),
            ],
            vec![
                "Identify what the target object is and what GenericAll would let the \
                 attacker change on it."
                    .to_string(),
                "Re-read the object's DACL and confirm the grant is present now, not \
                 only at enumeration time."
                    .to_string(),
                "Demonstrate the weakest consequence first — for a user object, a \
                 password reset; for a GPO, an owner change. Record the exact object \
                 you touched."
                    .to_string(),
                "Escalate the chain — a GenericAll on a user that is a member of a \
                 privileged group is a path to that group."
                    .to_string(),
            ],
            vec![
                "# 1. Confirm the grant on the object\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<OBJECT_DN>' \\\n  \
                   -s base '(objectClass=*)' nTSecurityDescriptor"
                    .to_string(),
                "# 2. Show the principal's group memberships\n\
                 #    (read-only; establishes whether the grant is directly useful)\n\
                 net group '<DOMAIN>\\\\<GROUP>' -S '<DC>'"
                    .to_string(),
                "# 3. If the object is a user: demonstrate the password reset in a \
                 controlled environment\n\
                 #    net user '<TARGET_USER>' '<NEW_PASSWORD>' -S '<DC>'"
                    .to_string(),
            ],
            "Any write to a directory object changes the target's security posture. \
             Demonstrate the change on a disposable object you own, and record every \
             object DN you touched.",
        ),
        AdWeakness::WriteDacl => (
            format!(
                "The directory object grants WriteDacl to {}. WriteDacl lets the \
                 attacker rewrite the object's permission list, which converts a \
                 non-administrative principal into one that holds any right on that \
                 object — including the rights that were deliberately not granted.",
                principal
            ),
            vec![
                "The attacker must control the principal that holds the grant.".to_string(),
                "The target object must be a directory object whose DACL is the \
                 control being bypassed."
                    .to_string(),
            ],
            vec![
                "Read the current DACL and record it before any change — the 'before' \
                 state is the evidence of the weakness."
                    .to_string(),
                "Grant yourself the minimal right you need on a disposable object you \
                 own, and confirm the DACL now differs."
                    .to_string(),
                "Work out what the newly-held right unlocks — on the domain object, \
                 that is the difference between a low-privilege account and DCSync."
                    .to_string(),
            ],
            vec![
                "# 1. Record the current DACL (read-only)\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<OBJECT_DN>' \\\n  \
                   -s base '(objectClass=*)' nTSecurityDescriptor"
                    .to_string(),
                "# 2. Show the current ACL with the effective rights of each trustee\n\
                 #    (PowerShell, on a domain-joined host)\n\
                 Get-Acl -LiteralPath 'AD:\\<OBJECT_DN>' | Format-List"
                    .to_string(),
            ],
            "Rewriting a DACL is a write operation against the target. Prove the \
             technique on an object you created, and restore the original DACL \
             afterwards.",
        ),
        AdWeakness::SpnRoast => (
            format!(
                "The account {0} carries a servicePrincipalName. A service ticket \
                 requested for that SPN is encrypted with the account's password, so \
                 anyone who can request the ticket can crack it offline without \
                 touching the account's failed-login counter.",
                principal
            ),
            vec![
                "The attacker must be able to request a service ticket for the SPN — \
                 that means any authenticated domain principal, on a network where \
                 the KDC is reachable."
                    .to_string(),
                "The account's password must be weak enough to recover offline. A \
                 14-character random password does not fall to an offline crack."
                    .to_string(),
            ],
            vec![
                "Enumerate every SPN in the domain and triage by account privilege — \
                 a service account that is a Domain Admin is the first target."
                    .to_string(),
                "Request one ticket per SPN. Requesting a ticket does not modify the \
                 account and does not increment a lockout counter."
                    .to_string(),
                "Crack the ticket offline and record which accounts recovered. That \
                 count is the measured impact."
                    .to_string(),
                "Check the recovered credential's group memberships before assuming a \
                 path — the value of the crack is the privilege it unlocks."
                    .to_string(),
            ],
            vec![
                "# 1. List the service principals (read-only)\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<DOMAIN_DN>' \\\n  \
                   '(servicePrincipalName=*)' servicePrincipalName sAMAccountName"
                    .to_string(),
                "# 2. Request the service tickets and crack them offline\n\
                 #    (nothing is executed against the account)\n\
                 GetUserSPNs.py -request '<DOMAIN>/<USER>':'<PASSWORD>'@<DC> \\\n  \
                   -dc-ip <DC>"
                    .to_string(),
            ],
            "Requesting a service ticket is a normal Kerberos operation but it is \
             still authentication activity. Use a single authorised test account, \
             and never spray.",
        ),
        AdWeakness::AsrepRoast => (
            format!(
                "The account {0} does not require Kerberos pre-authentication. An \
                 AS-REP request therefore returns a response encrypted with the \
                 account's password, which can be cracked offline — and the attempt \
                 leaves no failed-login trace.",
                principal
            ),
            vec![
                "The attacker must be able to send an AS-REQ for the account to a \
                 domain controller."
                    .to_string(),
                "The account's password must be weak enough to recover offline.".to_string(),
            ],
            vec![
                "Confirm the account's `DONT_REQ_PREAUTH` bit is still set.".to_string(),
                "Request the AS-REP and crack it offline.".to_string(),
                "Check the recovered credential's memberships before treating it as \
                 a privilege path."
                    .to_string(),
            ],
            vec![
                "# 1. List the accounts that do not require pre-authentication\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<DOMAIN_DN>' \\\n  \
                   '(userAccountControl:1.2.840.113556.1.4.803:=4194304)' \\\n  \
                   sAMAccountName userAccountControl"
                    .to_string(),
                "# 2. Request and crack the AS-REP responses offline\n\
                 #    (none of this authenticates against the account)\n\
                 GetNPUsers.py -request '<DOMAIN>/<USER>':'<PASSWORD>'@<DC> \\\n  \
                   -dc-ip <DC>"
                    .to_string(),
            ],
            "An AS-REP request is unauthenticated and silent. It is in bounds only \
             against a domain you are authorised to assess.",
        ),
        AdWeakness::UnconstrainedDelegation => (
            format!(
                "The account {0} is trusted for unconstrained delegation. Any \
                 credential it authenticates with can be captured by a rogue service \
                 it connects to, because the delegation accepts a TGT for any \
                 service.",
                principal
            ),
            vec![
                "The attacker must be able to influence a service the delegated \
                 account connects to, or intercept its traffic."
                    .to_string(),
                "The account must actually authenticate with a credential worth \
                 capturing."
                    .to_string(),
            ],
            vec![
                "Confirm the delegation flag on the account and on any computer \
                 accounts it applies to."
                    .to_string(),
                "Identify what the account authenticates with — a domain admin login \
                 is the worst case, a service account is the common case."
                    .to_string(),
                "Demonstrate the capture in a lab, then report the reachable TGT \
                 sources."
                    .to_string(),
            ],
            vec![
                "# 1. List the accounts trusted for unconstrained delegation\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<DOMAIN_DN>' \\\n  \
                   '(msDS-AllowedToDelegateTo=*)' sAMAccountName \\\n  \
                   msDS-AllowedToDelegateTo userAccountControl"
                    .to_string(),
                "# 2. Cross-reference against accounts that hold privileged rights\n\
                 #    (read-only)\n\
                 net group '<DOMAIN>\\\\<GROUP>' -S '<DC>'"
                    .to_string(),
            ],
            "Exploiting delegation means capturing a credential. Perform the capture \
             in a lab; report the delegation configuration rather than a captured \
             TGT.",
        ),
        AdWeakness::ConstrainedDelegation => (
            format!(
                "The account {0} is configured for constrained delegation to a \
                 specific service. If that delegation targets a service whose \
                 authentication accepts a delegated ticket, the account can be used \
                 to authenticate to it without holding its own credential.",
                principal
            ),
            vec![
                "The attacker must control the delegated account.".to_string(),
                "The delegated service must accept S4U2Self or S4U2Proxy tickets.".to_string(),
            ],
            vec![
                "Read the `msDS-AllowedToDelegateTo` value and confirm the target \
                 service."
                    .to_string(),
                "Determine whether the target service is fronted by a web server that \
                 accepts Kerberos — that is where the delegated ticket lands."
                    .to_string(),
                "Establish the account's privilege before assessing the chain.".to_string(),
            ],
            vec![
                "# 1. Read the constrained-delegation configuration\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<DOMAIN_DN>' \\\n  \
                   '(msDS-AllowedToDelegateTo=*)' sAMAccountName \\\n  \
                   msDS-AllowedToDelegateTo"
                    .to_string(),
                "# 2. Request the delegated ticket (S4U2Proxy)\n\
                 #    (this is authentication activity — only against an authorised \
                 # domain)\n\
                 getST.py -self '<DOMAIN>/<USER>':'<PASSWORD>' -dc-ip <DC> \\\n  \
                   -S '<SPN>'"
                    .to_string(),
            ],
            "Requesting a delegated ticket is authentication activity against the \
             target service. Do it with a single authorised test account only.",
        ),
        AdWeakness::GroupMembership => (
            format!(
                "The principal {0} reaches a privileged group through group nesting. \
                 Effective rights in Active Directory are the union of every group a \
                 principal is a member of, directly or transitively — a nested \
                 membership grants the nested group's rights.",
                principal
            ),
            vec![
                "The attacker must control the principal, or be able to add themselves \
                 to a group on the path."
                    .to_string(),
                "The path must not be blocked by group scoping or by a conditional \
                 restriction on the target group."
                    .to_string(),
            ],
            vec![
                "Walk the membership chain explicitly and record every hop — the \
                 chain is the finding."
                    .to_string(),
                "Check whether any hop is scoped or conditioned; a scope can remove \
                 the effective right."
                    .to_string(),
                "Establish the target group's real privilege, not its name — a \
                 group called 'Domain Admins' in a non-production domain is not the \
                 same thing."
                    .to_string(),
            ],
            vec![
                "# 1. Read the direct memberships of the principal\n\
                 #    (read-only)\n\
                 net user '<PRINCIPAL>' -S '<DC>'"
                    .to_string(),
                "# 2. Walk each group's own memberships until a privileged group is \
                 reached\n\
                 net group '<GROUP>' -S '<DC>'"
                    .to_string(),
                "# 3. Confirm the effective privilege of the target group\n\
                 #    (read-only)\n\
                 dsquery group 'CN=<GROUP>,<DOMAIN_DN>' -attr member -S '<DC>'"
                    .to_string(),
            ],
            "Membership enumeration is read-only. Adding yourself to a group is a \
             write — demonstrate it only on a disposable group you own.",
        ),
        AdWeakness::PasswordPolicy => (
            format!(
                "The domain's password policy is weak enough to make a large-scale \
                 guessing attack viable: {}. The engagement read the policy \
                 attributes directly from the domain object.",
                v.evidence
            ),
            vec![
                "The policy must actually be enforced by the domain's effective \
                 settings — a baseline policy may be overridden per-OU."
                    .to_string(),
                "The attacker must be able to authenticate from a position where \
                 the failed-login lockout does not protect the accounts."
                    .to_string(),
            ],
            vec![
                "Read the effective `domainPasswordPolicy` and any per-OU overrides.".to_string(),
                "Compare the policy against the accounts that actually exist and \
                 are privileged."
                    .to_string(),
                "Report the concrete policy values as the impact — the minimum \
                 length, the history size and the lockout threshold."
                    .to_string(),
            ],
            vec![
                "# 1. Read the effective domain password policy\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<DOMAIN_DN>' \\\n  \
                   -s base '(objectClass=domain)' minPwdLength pwdHistoryLength \\\n  \
                   lockoutThreshold lockoutDuration maxPwdAge"
                    .to_string(),
                "# 2. Read any per-OU fine-grained password policies\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<DOMAIN_DN>' \\\n  \
                   '(objectClass=msDS-PasswordPolicy)' minPwdLength pwdHistoryLength \\\n  \
                   lockoutThreshold"
                    .to_string(),
            ],
            "A weak password policy is a configuration finding. Doctrine forbids \
             password spraying: do not test it by guessing against real accounts.",
        ),
        AdWeakness::AllExtendedRights => (
            format!(
                "The directory object grants All Extended Rights to {}. On the domain \
                 object that set includes the replication rights, so the grant is a \
                 DCSync path by another name — it lets the principal replicate the \
                 directory's secrets without needing a separate Get-Changes grant.",
                principal
            ),
            vec![
                "The attacker must control the principal that holds the grant.".to_string(),
                "The grant must be on an object where extended rights are meaningful — \
                 on the domain object it is a replication grant."
                    .to_string(),
            ],
            vec![
                "Read the domain object's `nTSecurityDescriptor` and confirm the \
                 All-Extended-Rights GUID (`e362a86b-69c1-4d8d-a6a8-f36eb1863f07`) \
                 is present."
                    .to_string(),
                "Confirm the principal can authenticate to the domain — a grant on an \
                 account that cannot log in is latent rather than live."
                    .to_string(),
                "Replicate the domain partition and record the accounts that came \
                 back. That count is the measured impact."
                    .to_string(),
            ],
            vec![
                "# 1. Confirm the grant on the domain object\n\
                 ldapsearch -x -H ldap://<DC>:389 -b \"<DOMAIN_DN>\" \\\n  \
                   -s base '(objectClass=domain)' nTSecurityDescriptor"
                    .to_string(),
                "# 2. Replicate using the compromised principal\n\
                 #    (offline crack afterwards; nothing is modified on the DC)\n\
                 secretsdump.py -just-dc-user '<DOMAIN>'/'<USER>':'<PASSWORD>'@<DC>"
                    .to_string(),
            ],
            "Replication extracts credentials. Treat the output as a secret, store it \
             encrypted, and rotate the affected accounts after the engagement.",
        ),
        AdWeakness::WriteOwner => (
            format!(
                "The directory object is owned by {}, and the owner is implicitly \
                 granted WriteDacl — so the principal can rewrite the object's \
                 permission list and grant itself any right on it, including the \
                 rights that were deliberately withheld.",
                principal
            ),
            vec![
                "The attacker must control the owning principal.".to_string(),
                "The target object must be one where the owner can make a material \
                 change — the domain object, an OU, a Group Policy container, a user \
                 or a computer."
                    .to_string(),
            ],
            vec![
                "Read the object's owner and record it before any change.".to_string(),
                "Determine what the owner can change — on a Group Policy container, \
                 that is the policy itself, which is the path to every host the policy \
                 applies to."
                    .to_string(),
                "Reset the ownership to a privileged service or administrator principal \
                 as the remediation."
                    .to_string(),
            ],
            vec![
                "# 1. Read the object's owner (read-only)\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<OBJECT_DN>' \\\n  \
                   -s base '(objectClass=*)' nTSecurityDescriptor owner"
                    .to_string(),
                "# 2. Show the owner as the directory resolves it\n\
                 dsgetowner '<OBJECT_DN>' -S '<DC>'"
                    .to_string(),
            ],
            "Taking ownership is a write against the target. Prove the technique on \
             an object you created, and restore the original owner afterwards.",
        ),
        AdWeakness::WriteMemberOf => (
            format!(
                "The directory grants {0} write access to the `memberOf` attribute of \
                 a group. That attribute is the group's membership list, so the grant \
                 lets the principal add itself — or any account it controls — to the \
                 group, and inherit every right the group holds.",
                principal
            ),
            vec![
                "The attacker must control the principal that holds the grant.".to_string(),
                "The target group must be one whose membership carries privilege — a \
                 group named 'Domain Admins' in a non-production domain is not the \
                 same thing."
                    .to_string(),
                "The write must not be blocked by a conditional or scoped restriction \
                 on the attribute."
                    .to_string(),
            ],
            vec![
                "Read the group's current `member` list and record it.".to_string(),
                "Confirm the group's effective privilege — what it can do, not what it \
                 is called."
                    .to_string(),
                "Add the test principal and confirm the membership change took effect. \
                 That is the proof; the group's privileges are the impact."
                    .to_string(),
                "Remove the test principal again.".to_string(),
            ],
            vec![
                "# 1. Read the group's membership (read-only)\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<GROUP_DN>' \\\n  \
                   -s base '(objectClass=group)' member"
                    .to_string(),
                "# 2. Add the test principal (a write — on a disposable group you own)\n\
                 net group '<DOMAIN>\\\\<GROUP>' '<DOMAIN>\\\\<TEST_USER>' \\\n  \
                   /add -S '<DC>'"
                    .to_string(),
                "# 3. Remove it again\n\
                 net group '<DOMAIN>\\\\<GROUP>' '<DOMAIN>\\\\<TEST_USER>' \\\n  \
                   /delete -S '<DC>'"
                    .to_string(),
            ],
            "Adding a group member is a write against the target. Demonstrate it on a \
             disposable group you own, and remove the membership afterwards.",
        ),
        AdWeakness::WritePassword => (
            format!(
                "The directory grants {0} write access to an account's password \
                 attribute. A write to that attribute sets the credential outright — \
                 the account does not need to be locked, and no password-change \
                 notification is sent to the user.",
                principal
            ),
            vec![
                "The attacker must control the principal that holds the grant.".to_string(),
                "The target must be an account whose credential is worth taking — a \
                 privileged user, a service account, or a computer account."
                    .to_string(),
            ],
            vec![
                "Read the account's `pwdLastSet` and `userAccountControl` before the \
                 change so the before-state is on record."
                    .to_string(),
                "Confirm the write path is the attribute itself and not the delegated \
                 password-reset control-access right — the two need different \
                 remediation."
                    .to_string(),
                "Set a known password on a disposable account you own and confirm the \
                 account authenticates with it."
                    .to_string(),
                "Check the compromised account's group memberships — the credential's \
                 value is the privilege it unlocks."
                    .to_string(),
            ],
            vec![
                "# 1. Read the account's current credential state (read-only)\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<USER_DN>' \\\n  \
                   -s base '(objectClass=*)' userAccountControl pwdLastSet \\\n  \
                   nTSecurityDescriptor"
                    .to_string(),
                "# 2. Set the password through the delegated reset right\n\
                 #    (a write — only against an account you own)\n\
                 net user '<TARGET_USER>' '<NEW_PASSWORD>' -S '<DC>'"
                    .to_string(),
            ],
            "Setting a password is a write against the target and it takes over the \
             account. Demonstrate it only on an account you own, and rotate the \
             credential afterwards.",
        ),
        AdWeakness::WriteServicePrincipalName => (
            format!(
                "The directory grants {0} write access to `servicePrincipalName`. The \
                 attacker can attach a service principal to an account it controls, \
                 which turns that account into a Kerberoasting target — and, when the \
                 account is a domain controller or a privileged user, into a path to \
                 the privileges it already holds.",
                principal
            ),
            vec![
                "The attacker must control the principal that holds the grant.".to_string(),
                "The target account must be one whose credential is weak enough to \
                 recover offline."
                    .to_string(),
            ],
            vec![
                "Confirm the write grant on the target account's security descriptor.".to_string(),
                "Record the account's current SPNs so the before-state is on record.".to_string(),
                "Add the SPN on a disposable account you own, request the service \
                 ticket, and crack it offline. That is the measurable proof."
                    .to_string(),
            ],
            vec![
                "# 1. Read the account's current SPNs (read-only)\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<USER_DN>' \\\n  \
                   -s base '(objectClass=*)' servicePrincipalName"
                    .to_string(),
                "# 2. Request the service ticket and crack it offline\n\
                 #    (the request does not modify the account)\n\
                 GetUserSPNs.py -request '<DOMAIN>/<USER>':'<PASSWORD>'@<DC> \\\n  \
                   -dc-ip <DC>"
                    .to_string(),
            ],
            "Requesting a service ticket is authentication activity against the KDC. \
             Use a single authorised test account, and never spray.",
        ),
        AdWeakness::UnrestrictedDacl => (
            format!(
                "The directory object {0} carries no effective discretionary ACL — the \
                 descriptor has no DACL, or an explicitly null one. The directory \
                 server therefore applies no restriction to it, and any principal that \
                 can reach it is treated as fully privileged on it.",
                asset
            ),
            vec![
                "The attacker must be able to reach the object — anonymously, or as \
                 any principal at all."
                    .to_string(),
                "The object must be one where the absence of a restriction is \
                 materially dangerous — the domain object, an OU, a user or a computer."
                    .to_string(),
            ],
            vec![
                "Re-read the object's descriptor and confirm the DACL really is \
                 absent or null — a null DACL and an absent DACL are different \
                 conditions with the same effect."
                    .to_string(),
                "Determine what an unprivileged write on this object reaches.".to_string(),
                "Restore a restrictive DACL and confirm the descriptor changes.".to_string(),
            ],
            vec![
                "# 1. Read the object's descriptor (read-only)\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<OBJECT_DN>' \\\n  \
                   -s base '(objectClass=*)' nTSecurityDescriptor"
                    .to_string(),
                "# 2. Show the effective access to the object\n\
                 accesscheck -u '<DOMAIN>\\\\<TEST_USER>' \\\n  \
                   '<OBJECT_DN>' -S '<DC>'"
                    .to_string(),
            ],
            "Restoring a DACL is a write against the target. Demonstrate it on an \
             object you created.",
        ),
        AdWeakness::Rbcd => (
            format!(
                "Resource-based constrained delegation is configured on {0} for a \
                 service that accepts delegated tickets. A principal that can write \
                 the delegation configuration can then authenticate to that service \
                 as any user it chooses, which is a direct path to the service's \
                 privileges.",
                principal
            ),
            vec![
                "The attacker must be able to write the `msDS-AllowedToDelegateTo` \
                 attribute on the target — commonly because the account is \
                 low-privilege but its own DACL permits the write."
                    .to_string(),
                "The target service must accept S4U2Self or S4U2Proxy tickets.".to_string(),
            ],
            vec![
                "Read the delegation configuration on the target account.".to_string(),
                "Confirm the attacker can write it — the grant that makes this \
                 exploitable is the real finding, not the delegation itself."
                    .to_string(),
                "Establish what the target service's identity is worth.".to_string(),
            ],
            vec![
                "# 1. Read the delegation configuration (read-only)\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<ACCOUNT_DN>' \\\n  \
                   -s base '(objectClass=*)' msDS-AllowedToDelegateTo \\\n  \
                   msDS-AllowedToActOnBehalfOfOtherIdentity"
                    .to_string(),
                "# 2. Request the delegated ticket (S4U2Proxy)\n\
                 #    (authentication activity — only against an authorised domain)\n\
                 getST.py -self '<DOMAIN>/<USER>':'<PASSWORD>' -dc-ip <DC> \\\n  \
                   -S '<SPN>'"
                    .to_string(),
            ],
            "Requesting a delegated ticket is authentication activity against the \
             target service. Do it with a single authorised test account only.",
        ),
        AdWeakness::StaleCredentials => (
            format!(
                "The directory account {0} holds a credential that has not been \
                 changed in a long time. A long-lived credential is a standing \
                 liability: it survives every password-policy rotation cycle that \
                 does not explicitly cover it, and it is the credential an attacker \
                 tries first after any other access.",
                principal
            ),
            vec![
                "The account must still be enabled and still able to authenticate.".to_string(),
                "The credential must still be its original credential — a stale \
                 `pwdLastSet` on a disabled account is not a finding."
                    .to_string(),
            ],
            vec![
                "Read the account's `pwdLastSet` and `userAccountControl` and confirm \
                 the account is enabled."
                    .to_string(),
                "Check whether the account is a service account — those are supposed \
                 to have long-lived credentials, and the fix is rotation rather than \
                 expiry."
                    .to_string(),
                "Confirm the account's privilege before treating age as impact.".to_string(),
            ],
            vec![
                "# 1. Read the credential state and age (read-only)\n\
                 ldapsearch -x -H ldap://<DC>:389 -b '<USER_DN>' \\\n  \
                   -s base '(objectClass=*)' pwdLastSet userAccountControl \\\n  \
                   accountExpires"
                    .to_string(),
                "# 2. Show the account's last logon (read-only)\n\
                 net user '<TARGET_USER>' -S '<DC>'"
                    .to_string(),
            ],
            "Reading credential metadata is read-only. Rotating a credential is a \
             write against the target and belongs to the remediation window, not to \
             the assessment.",
        ),
    };

    ExploitGuidance {
        summary,
        preconditions,
        steps,
        commands,
        safety: no_exec_rail(rail),
    }
    .with_confidence_note(v)
}

/// The exploitation guidance for a local privilege-escalation path.
///
/// Every route here is a *configuration* the engagement read from the
/// running host. The commands are the operator's to run, and they are
/// written so the operator verifies the condition rather than assumes it.
fn privesc_guidance(results: &ReconResults, asset: &str, v: &VulnFinding) -> ExploitGuidance {
    // The stable identifier decides the family. Prose is only a fallback
    // for registers written before the ids were persisted — a reworded
    // title used to send a local finding to the generic web guidance
    // block, which produced `curl` commands for a Linux filesystem fact.
    let hay = format!("{} {}", v.title, v.evidence).to_ascii_lowercase();
    let by_id = stable_family_id(results, v)
        .map(|id| PrivEscWeakness::from_id(&id))
        .unwrap_or(PrivEscWeakness::Generic);
    let sub = if by_id != PrivEscWeakness::Generic {
        by_id
    } else if hay.contains("sudo nopasswd") || hay.contains("sudo permits") {
        PrivEscWeakness::SudoNoPasswd
    } else if hay.contains("suid root") || hay.contains("suid binary") {
        PrivEscWeakness::SuidRoot
    } else if hay.contains("writable cron target") || hay.contains("cron target is writable") {
        PrivEscWeakness::CronWritableTarget
    } else if hay.contains("writable systemd") || hay.contains("systemd unit is writable") {
        PrivEscWeakness::SystemdWritableExec
    } else if hay.contains("writable path director") {
        PrivEscWeakness::WritablePathDirs
    } else if hay.contains("docker socket") {
        PrivEscWeakness::DockerSocket
    } else if hay.contains("sudoers is writable") || hay.contains("sudoers file is writable") {
        PrivEscWeakness::SudoersWritable
    } else if hay.contains("writable sensitive file") {
        PrivEscWeakness::WritableSensitiveFile
    } else {
        PrivEscWeakness::Generic
    };

    let (summary, preconditions, steps, commands, rail) = match sub {
        PrivEscWeakness::SudoNoPasswd => (
            "The sudo configuration permits the current user to run a command as \
             root without supplying a password. The engagement read this from the \
             host's sudo policy, so the rule exists — whether the command can \
             actually reach a root shell is the next step."
                .to_string(),
            vec![
                "The current user must be the one the rule names — sudo rules are \
                 per-user and per-group."
                    .to_string(),
                "The permitted command must be able to execute attacker-controlled \
                 arguments, or the attacker must be able to replace the binary it \
                 calls."
                    .to_string(),
            ],
            vec![
                "List the exact rule with `sudo -l` and note whether NOPASSWD is \
                 set."
                    .to_string(),
                "Determine whether the permitted command takes a path or an argument \
                 that the attacker controls."
                    .to_string(),
                "Prefer the lowest-impact proof: run `sudo -l` itself, or a command \
                 that only reads a root-only file. Do not open a root shell unless \
                 the engagement calls for it."
                    .to_string(),
            ],
            vec![
                "# 1. Confirm the rule and its exact scope\nsudo -l".to_string(),
                "# 2. Test the permitted command with no password (read-only proof)\n\
                 sudo -n <PERMITTED_COMMAND> --version"
                    .to_string(),
                "# 3. If the command accepts a path, check whether that path is \
                 writable\nls -l <PATH_IN_RULE>"
                    .to_string(),
            ],
            "Run the proof as a non-interactive check. Do not modify anything the \
             sudo rule reaches, and do not leave a root shell running.",
        ),
        PrivEscWeakness::SuidRoot => (
            "A binary on the host is set-user-ID root. A SUID binary that the \
             current user can execute runs with the owner's privileges, and any \
             such binary that reads its arguments from an attacker-controlled \
             location is a route to root."
                .to_string(),
            vec![
                "The current user must be able to execute the binary.".to_string(),
                "The binary must have a known privilege-escalation behaviour \
                 (GTFOBins-style), or must load a library or configuration the \
                 attacker can influence."
                    .to_string(),
            ],
            vec![
                "Confirm the SUID bit and the owner with `ls -l` and `stat`.".to_string(),
                "Identify the binary and check it against the known escalation list — \
                 not every SUID binary is exploitable."
                    .to_string(),
                "Demonstrate the read-only primitive first (`id` under the binary, or \
                 a file read) rather than the full escalation."
                    .to_string(),
            ],
            vec![
                "# 1. Confirm the SUID bit, the owner and the real path\n\
                 find / -xdev -type f -perm -4000 2>/dev/null -exec ls -l {} \\;\n\
                 #    (the engagement already produced this list)"
                    .to_string(),
                "# 2. Check the real path — a writable PATH component means a \
                 replacement attack\n\
                 namei -l <BINARY_PATH>"
                    .to_string(),
                "# 3. Establish the effective privilege without changing anything\n\
                 <BINARY_PATH> --help"
                    .to_string(),
            ],
            "Exploiting a SUID binary normally means writing a file or spawning a \
             shell as root. Prove the primitive read-only first, and write only to \
             a path you own.",
        ),
        PrivEscWeakness::CronWritableTarget => (
            "A scheduled task executes a file or command the current user can \
             rewrite. Cron runs the task as the scheduling user — usually root — so \
             the next run executes the attacker's content with that identity."
                .to_string(),
            vec![
                "The task must actually be scheduled and active — a commented-out \
                 line in a crontab file is not a route."
                    .to_string(),
                "The rewrite must survive until the next run.".to_string(),
            ],
            vec![
                "Read the crontab and the system cron directories to confirm which \
                 entry runs the writable target."
                    .to_string(),
                "Confirm the task's schedule and the user it runs as.".to_string(),
                "Prove the write permission without changing the file's content — \
                 `test -w` and the file's mode are enough."
                    .to_string(),
            ],
            vec![
                "# 1. Read the schedules (read-only)\n\
                 crontab -l; sudo cat /etc/crontab 2>/dev/null\n\
                 ls -la /etc/cron.*/ /var/spool/cron/ 2>/dev/null"
                    .to_string(),
                "# 2. Confirm the target is writable by the current user\n\
                 ls -l <TARGET>; test -w <TARGET> && echo WRITABLE"
                    .to_string(),
                "# 3. Confirm the scheduling user and the run interval\n\
                 #    (read-only)\n\
                 grep -R '<TARGET>' /etc/crontab /etc/cron.*/ /var/spool/cron/ 2>/dev/null"
                    .to_string(),
            ],
            "Rewriting a cron target is a persistent change to the host. Prove the \
             write permission without writing, and restore the file byte-for-byte \
             if the engagement requires the demonstration.",
        ),
        PrivEscWeakness::SystemdWritableExec => (
            "A systemd unit runs an executable the current user can replace, or the \
             unit file itself is writable. systemd executes the unit's command as \
             the unit's `User=`, so replacing the binary changes what runs with \
             that identity."
                .to_string(),
            vec![
                "The unit must be enabled or running — an inactive unit is a \
                 latent route."
                    .to_string(),
                "The writable path must be the one the unit actually executes.".to_string(),
            ],
            vec![
                "List the units and read the `ExecStart` line of each.".to_string(),
                "Check the writability of the unit file and of every path in \
                 `ExecStart`."
                    .to_string(),
                "Establish the identity the unit runs as before assessing the impact.".to_string(),
            ],
            vec![
                "# 1. Read the units and their ExecStart lines (read-only)\n\
                 systemctl list-unit-files --state=enabled --no-pager\n\
                 grep -R '^ExecStart=' /etc/systemd/system /lib/systemd/system 2>/dev/null"
                    .to_string(),
                "# 2. Check whether the unit file or the executed binary is writable\n\
                 ls -l <UNIT_FILE> <EXEC_BINARY>; test -w <EXEC_BINARY> && echo WRITABLE"
                    .to_string(),
                "# 3. Confirm the identity the unit runs as\n\
                 systemctl show <UNIT> -p User -p Group"
                    .to_string(),
            ],
            "Replacing a systemd binary changes what the host executes on the next \
             service start. Verify the route in a lab, and restore the original \
             binary if you demonstrate it.",
        ),
        PrivEscWeakness::WritablePathDirs => (
            "A directory on the current user's PATH is writable. When a privileged \
             user or a service runs a command by bare name, the writable directory \
             is searched first, so the attacker supplies the binary instead."
                .to_string(),
            vec![
                "A privileged or different-identity process must actually invoke a \
                 bare command name that resolves through this PATH."
                    .to_string(),
                "The writable directory must precede the legitimate one in the PATH.".to_string(),
            ],
            vec![
                "Print the PATH of the identity that would run the command, not just \
                 the current shell's."
                    .to_string(),
                "Enumerate the writable directories on that PATH and their order.".to_string(),
                "Find which commands are invoked by bare name — a script's shebang, a \
                 cron entry, or a service unit."
                    .to_string(),
            ],
            vec![
                "# 1. Read the PATH of the target identity\n\
                 #    (read-only)\n\
                 sudo -u <TARGET_USER> -i bash -c 'echo $PATH'"
                    .to_string(),
                "# 2. List the PATH entries and mark the writable ones\n\
                 #    (read-only)\n\
                 IFS=:; for d in $PATH; do [ -w \"$d\" ] && echo \"WRITABLE: $d\"; done"
                    .to_string(),
                "# 3. Find the commands invoked by bare name\n\
                 grep -R -E '(^|[^/[:alnum:]_.-])[a-zA-Z][a-zA-Z0-9_.-]*[[:space:]]' \\\n  \
                   /etc/cron* /etc/systemd/system 2>/dev/null | head -50"
                    .to_string(),
            ],
            "Dropping a binary into a PATH directory is a persistence mechanism. Prove \
             the route by showing the resolution order, not by planting a payload.",
        ),
        PrivEscWeakness::DockerSocket => (
            "The Docker daemon socket is readable by the current user. Access to the \
             socket is equivalent to root on the host — a new container can be \
             started with the host's filesystem mounted."
                .to_string(),
            vec![
                "The Docker daemon must be reachable through that socket.".to_string(),
                "The host must allow the mount the attack would use — a rootless or \
                 restricted daemon does not."
                    .to_string(),
            ],
            vec![
                "Confirm the socket's permissions and that the current user can talk \
                 to the daemon."
                    .to_string(),
                "List the existing containers and their privilege level — read-only.".to_string(),
                "Establish the daemon's configuration before assessing whether a \
                 host mount is permitted."
                    .to_string(),
            ],
            vec![
                "# 1. Confirm socket access and daemon reachability (read-only)\n\
                 ls -l /var/run/docker.sock; docker version"
                    .to_string(),
                "# 2. List the containers and their privilege level (read-only)\n\
                 docker ps -a --no-trunc"
                    .to_string(),
                "# 3. Check whether a privileged container already exists\n\
                 #    (read-only)\n\
                 docker inspect --format '{{.HostConfig.Privileged}}' <CONTAINER>"
                    .to_string(),
            ],
            "Starting a container with the host filesystem mounted is root on the \
             host and leaves a trace. Confirm the socket access first; do not mount \
             the host unless the engagement explicitly requires the demonstration.",
        ),
        PrivEscWeakness::SudoersWritable => (
            "The sudoers file, or a file included by it, is writable by the current \
             user. A sudoers rule grants a command with root's authority, and a \
             writable policy file means the attacker writes the rule."
                .to_string(),
            vec![
                "The writable file must actually be included by the active sudoers \
                 configuration — an orphan file is not a route."
                    .to_string(),
                "sudo must not refuse to read a sudoers file the user cannot own, \
                 because sudo ignores world-writable policy files by default."
                    .to_string(),
            ],
            vec![
                "Read the include directives in the active sudoers configuration.".to_string(),
                "Confirm the included file is writable and check the ownership — sudo \
                 ignores files that are world-writable."
                    .to_string(),
                "Establish whether the daemon also honours the included file.".to_string(),
            ],
            vec![
                "# 1. Read the include directives (read-only)\n\
                 grep -R '^#includedir\\|^@include' /etc/sudoers /etc/sudoers.d/ 2>/dev/null"
                    .to_string(),
                "# 2. Check ownership and writability of the included files\n\
                 ls -l /etc/sudoers.d/; test -w /etc/sudoers.d/<FILE> && echo WRITABLE"
                    .to_string(),
                "# 3. Confirm the daemon's view of the policy (read-only)\n\
                 sudo -l"
                    .to_string(),
            ],
            "Writing to a sudoers file grants root. Prove the write permission \
             without writing, and never add a rule to a live policy.",
        ),
        PrivEscWeakness::WritableSensitiveFile => (
            "A file that a privileged process reads is writable by the current \
             user. Depending on what the process does with the file's contents, \
             that is a route to the identity the process runs as."
                .to_string(),
            vec![
                "A privileged process must actually read the file — a writable file \
                 nothing reads is a hygiene issue, not an escalation."
                    .to_string(),
                "The content the attacker writes must reach the process in a form \
                 the process acts on."
                    .to_string(),
            ],
            vec![
                "Confirm the file's mode, owner and group.".to_string(),
                "Find the privileged process that reads it — a config file for a \
                 service, a library path, a script's include."
                    .to_string(),
                "Establish what the process does with the content before assessing \
                 the impact."
                    .to_string(),
            ],
            vec![
                "# 1. Confirm the file's mode and writability (read-only)\n\
                 ls -l <FILE>; test -w <FILE> && echo WRITABLE"
                    .to_string(),
                "# 2. Find what reads it\n\
                 grep -R '<FILE>' /etc /opt /usr/local 2>/dev/null | head -20"
                    .to_string(),
            ],
            "Writing to a file a privileged process reads changes that process's \
             behaviour. Confirm the write permission without writing.",
        ),
        PrivEscWeakness::SgidInventory => (
            "The host carries root-owned setgid executables. A setgid binary runs \
             with the group's privilege, so one that interprets its argument or \
             loads a library from a user-writable path is a route to that \
             group's identity."
                .to_string(),
            vec![
                "A setgid binary is only a path when the attacker controls an \
                 argument it interprets or a file it loads — `/usr/bin/write` and \
                 `/usr/bin/wall` are not."
                    .to_string(),
                "The group must carry privilege the current user does not already \
                 hold."
                    .to_string(),
            ],
            vec![
                "Record the setgid inventory and compare it against the \
                 distribution's package set — an unfamiliar entry is the signal."
                    .to_string(),
                "For each candidate, determine whether it takes a writable path or \
                 an argument that resolves through PATH."
                    .to_string(),
                "Test the shell-escape path on a file you own before drawing a \
                 conclusion."
                    .to_string(),
            ],
            vec![
                "# 1. List the setgid inventory (read-only)\n\
                 find / -xdev -perm /g+s -type f 2>/dev/null | head -40"
                    .to_string(),
                "# 2. Check whether any of them is an interpreter or editor\n\
                 find / -xdev -perm /g+s -type f \\( -name '*sh' -o -name 'awk' \
                 -o -name 'find' -o -name 'vi' -o -name 'perl' \\) 2>/dev/null"
                    .to_string(),
            ],
            "A setgid inventory is a starting point, not a demonstrated \
             escalation. Confirm the specific binary's behaviour before \
             treating it as a path.",
        ),
        PrivEscWeakness::ContainerRuntime => (
            "The process appears to be running inside a container. A container \
             boundary is only a boundary if the runtime configuration actually \
             enforces it — a privileged container, a host mount or a shared \
             namespace removes it."
                .to_string(),
            vec![
                "The runtime configuration must be readable — `/proc/1/cgroup` and \
                 the container spec decide what the boundary is."
                    .to_string(),
                "The container must not be privileged, must not mount the host \
                 filesystem, and must not share the host PID or network \
                 namespace."
                    .to_string(),
            ],
            vec![
                "Establish which container runtime and which isolation mode are in \
                 use."
                    .to_string(),
                "Read the mount table and the capability set — those two decide \
                 whether the container can reach the host."
                    .to_string(),
                "Check for a mounted host path, a host network, or a shared PID \
                 namespace; each one is a separate escape route."
                    .to_string(),
            ],
            vec![
                "# 1. Identify the runtime and the cgroup (read-only)\n\
                 cat /proc/1/cgroup; cat /proc/self/status | grep -i cap"
                    .to_string(),
                "# 2. Look for host mounts and namespace sharing\n\
                 findmnt -rno TARGET,SOURCE,FSTYPE,OPTIONS | head -30\n\
                 ls -l /proc/self/ns/"
                    .to_string(),
            ],
            "Container presence is not container escape. Confirm the specific \
             configuration weakness before treating it as a path.",
        ),
        PrivEscWeakness::UserNamespaces => (
            "The kernel allows unprivileged user namespaces, or a namespace \
             restriction is not in force. User namespaces let a process map an \
             arbitrary UID inside a namespace, which is the first step of most \
             kernel-exploit chains and the mechanism behind several namespace \
             escapes."
                .to_string(),
            vec![
                "A kernel exploit must exist that is reachable through the \
                 namespace — without one, the capability is a hardening gap, not \
                 a path."
                    .to_string(),
                "The relevant sysctls must be enabled and the LSM or seccomp \
                 policy must not block the namespace operations."
                    .to_string(),
            ],
            vec![
                "Read the namespace sysctls and record their values.".to_string(),
                "Determine whether a namespace can actually be created by the \
                 current user."
                    .to_string(),
                "Check the running kernel version against published namespace \
                 escape advisories, and confirm the affected configuration "
                    .to_string(),
            ],
            vec![
                "# 1. Read the namespace controls (read-only)\n\
                 sysctl kernel.unprivileged_userns_clone user.max_user_namespaces \
                 2>/dev/null\n\
                 cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null"
                    .to_string(),
                "# 2. Check whether a namespace can be created\n\
                 unshare -Ur echo NAMESPACE_CREATED"
                    .to_string(),
            ],
            "Namespace availability is a precondition, not an escalation. It \
             becomes a finding when a specific escape exists for the running \
             kernel and configuration.",
        ),
        PrivEscWeakness::CredentialExposure => (
            "A credential store on the host is readable by the current identity — \
             a shadow database, a private key, or another user's shell history. \
             Reading it is the escalation: the recovered credential is the new \
             identity."
                .to_string(),
            vec![
                "The recovered credential must authenticate somewhere — a stale \
                 key or a history file full of old commands is not a path."
                    .to_string(),
                "Reading a credential store is itself the sensitive act; the \
                 operator must be authorised for it."
                    .to_string(),
            ],
            vec![
                "Confirm the permission that produced the access — the mode and \
                 owner of the file."
                    .to_string(),
                "Identify what the file holds and whether the credentials are \
                 still valid."
                    .to_string(),
                "Establish where the credential authenticates and what privilege \
                 it carries; that is the impact."
                    .to_string(),
            ],
            vec![
                "# 1. Confirm the permission (read-only)\n\
                 ls -l <FILE>; stat -c '%A %U:%G %n' <FILE>"
                    .to_string(),
                "# 2. Establish whether the credential is still live — with an \
                 account you own, never by guessing against real accounts"
                    .to_string(),
            ],
            "Do not print credential contents into a terminal, a ticket or a \
             chat. Record what was readable and where it authenticates, not \
             the secret itself.",
        ),
        PrivEscWeakness::Generic => (
            format!(
                "The engagement read a local privilege-escalation condition from the \
                 host's own configuration on {}. The evidence block names the exact \
                 file and permission, so the condition can be verified directly.",
                asset
            ),
            vec![
                "The current user must actually be able to act on the condition — a \
                 root-owned file the user cannot reach is not a path."
                    .to_string(),
            ],
            vec![
                "Re-read the evidence and confirm the permission by hand.".to_string(),
                "Identify the privileged process that consumes the file, binary or \
                 configuration involved."
                    .to_string(),
                "Establish the identity that process runs as.".to_string(),
            ],
            vec![
                "# 1. Re-read the recorded condition (read-only)\n\
                 ls -l <PATH_FROM_EVIDENCE>"
                    .to_string(),
                "# 2. Confirm the effective identity of the current user\nid".to_string(),
            ],
            "Confirm the condition read-only first. Escalation demonstrations that \
             write to the host are in bounds only with explicit authorisation.",
        ),
    };

    ExploitGuidance {
        summary,
        preconditions,
        steps,
        commands,
        safety: no_exec_rail(rail),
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
            "Identify the control that was bypassed and the boundary it protects.".to_string(),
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
                    && (j.confidence == v.confidence
                        || j.confidence.eq_ignore_ascii_case(v.confidence.trim()))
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
            // The ATT&CK technique and CWE come from the live probe when
            // there is one. The native identity modules carry their own
            // mappings, and they are used when no probe exists — an AD
            // DCSync finding has no red-team probe behind it, but it does
            // have a technique, and leaving the tab empty would understate
            // what the engagement established.
            mitre: probe
                .and_then(|t| t.mitre.clone())
                .or_else(|| native_attack_mapping(results, v).0),
            cwe: probe
                .and_then(|t| t.cwe.clone())
                .or_else(|| native_attack_mapping(results, v).1),
            reference: v.reference.clone(),
            exploit_sources: v.exploit_sources.clone(),
            exploitation: exploit_guidance(results, v),
            remediation: v.next_steps.clone(),
            adjudication: adj.map(|j| AdjudicationDetail {
                verdict: if j.upheld {
                    "UPHELD".into()
                } else {
                    "REJECTED".into()
                },
                // The decider is read from the authority that recorded it,
                // never re-derived from the presence of a citation: a
                // verdict the citation gate took back still carries the
                // model's citations, and labelling it "model judge" would
                // tell the operator a model ruled on something it never
                // ruled on.
                decided_by: crate::adjudication::judgement_decider(j).to_string(),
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
            ad: None,
            privesc: None,
            service_probes: None,
            nse: None,
            cdn: None,
            coverage: Vec::new(),
            scope_denials: Vec::new(),
            egress_profile: "balanced".into(),
            egress_hosts: Vec::new(),
            plan: None,
            subagents: Vec::new(),
            adjudication: None,
            rejected_findings: Vec::new(),
            coverage_gaps: Vec::new(),
            completion_reason: String::new(),
            evidence: Default::default(),
            discovery_artifacts: Vec::new(),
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
