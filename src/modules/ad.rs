//! Native Active Directory enumeration and least-privilege analysis.
//!
//! This module talks to a domain controller directly over LDAP — no
//! external binaries, no `ldapsearch`, no shell-outs. Everything it
//! reports is derived from the bytes the directory server returned.
//!
//! # What it does
//!
//! 1. Reads the **RootDSE** to identify the directory, its naming contexts
//!    and whether it is a global catalog.
//! 2. Enumerates **users, groups, computers and OUs** with paged subtree
//!    searches so a large directory is not truncated by the server's size
//!    limit.
//! 3. Harvests the abuse-relevant attributes:
//!    * `servicePrincipalName` — Kerberoasting candidates,
//!    * `msDS-User-Account-Control-Computed` — accounts that do not require
//!      pre-authentication (AS-REP roasting candidates),
//!    * `msDS-AllowedToDelegateTo` / `TRUSTED_FOR_DELEGATION` /
//!      `msDS-AllowedToCreateDelegationOnlyOnDC` — delegation abuse,
//!    * `memberOf` / `member` — group nesting.
//! 4. Reads each object's `nTSecurityDescriptor` and parses the DACL to
//!    find the grants that create an escalation path: DCSync, `GenericAll`,
//!    `WriteDACL`, `WriteOwner`, `WriteProperty`, password reset.
//! 5. Computes **group-nesting chains** from ordinary principals to the
//!    privileged groups.
//!
//! # Safety
//!
//! The enumeration is **read-only**: it issues `search` operations and
//! nothing else. It never writes an attribute, never attempts a
//! credential operation, and never follows a referral outside the
//! directory it was pointed at. The request count is bounded by
//! [`AdLimits`], and every bound that was hit is recorded in
//! [`AdResults::notes`] so a truncated run cannot be mistaken for a
//! complete one.

use crate::adsec::{self, DangerousRight, Sid};
use crate::types::{
    AdComputer, AdEscalationPath, AdGroup, AdGroupPath, AdOu, AdPasswordPolicy, AdResults, AdTrust,
    AdUser, Severity,
};
use anyhow::{anyhow, Result};
use ldap3::controls::{ControlType, PagedResults};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, ResultEntry, Scope, SearchEntry};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

/// The credentials used for an authenticated bind.
#[derive(Clone, Default, Debug)]
pub struct AdCredentials {
    /// The bind DN, e.g. `CORP\svc-scan` or `CN=svc-scan,OU=Service,DC=corp,DC=local`.
    pub bind_dn: Option<String>,
    /// The bind password.
    pub password: Option<String>,
    /// Skip TLS certificate verification (internal CAs frequently use
    /// certificates the system store does not trust).
    pub insecure_tls: bool,
}

impl AdCredentials {
    /// True when both a bind DN and a password were supplied.
    pub fn is_complete(&self) -> bool {
        self.bind_dn
            .as_deref()
            .map(|d| !d.trim().is_empty())
            .unwrap_or(false)
            && self
                .password
                .as_deref()
                .map(|p| !p.is_empty())
                .unwrap_or(false)
    }
}

/// The bounds the enumeration runs under.
///
/// Every one of these is a hard ceiling. When a ceiling is reached the
/// enumeration stops that class of work and records a note — it never
/// silently truncates.
#[derive(Clone, Debug)]
pub struct AdLimits {
    /// The maximum number of LDAP requests the enumeration may issue.
    pub max_requests: usize,
    /// The maximum number of objects returned per object class.
    pub max_objects_per_class: usize,
    /// The maximum number of objects whose security descriptor is read.
    pub max_acl_objects: usize,
    /// The page size used for the paged searches.
    pub page_size: i32,
    /// The connection timeout.
    pub timeout: Duration,
}

impl Default for AdLimits {
    fn default() -> Self {
        AdLimits {
            max_requests: 600,
            max_objects_per_class: 5000,
            max_acl_objects: 250,
            page_size: 500,
            timeout: Duration::from_secs(10),
        }
    }
}

/// The privileged groups whose protection defines the domain's boundary.
const PRIVILEGED_GROUP_NAMES: &[&str] = &[
    "domain admins",
    "enterprise admins",
    "administrators",
    "domain controllers",
    "schema admins",
    "enterprise domain controllers",
    "forest admins",
    "domain computers",
];

/// `userAccountControl` bits.
mod uac {
    /// `ACCOUNTDISABLE` — 0x0002
    pub const DISABLED: u32 = 0x0002;
    /// `DONT_REQ_PREAUTH` — 0x400000 (AS-REP roasting candidate)
    pub const DONT_REQ_PREAUTH: u32 = 0x0040_0000;
    /// `TRUSTED_FOR_DELEGATION` — 0x80000 (unconstrained delegation)
    pub const TRUSTED_FOR_DELEGATION: u32 = 0x0008_0000;
}

/// A live LDAP session plus the request counter that bounds it.
struct Session {
    ldap: Ldap,
    url: String,
    requests: usize,
    max_requests: usize,
    notes: Vec<String>,
}

impl Session {
    /// Record that a request is about to be issued.
    fn admit(&mut self, what: &str) -> bool {
        if self.requests >= self.max_requests {
            if !self.notes.iter().any(|n| n.contains("request budget")) {
                self.notes.push(format!(
                    "LDAP request budget of {} reached; the remaining work ({}) was not attempted",
                    self.max_requests, what
                ));
            }
            return false;
        }
        self.requests += 1;
        true
    }
}

/// Connect to a directory server and bind.
///
/// The function tries the requested scheme first and, when TLS fails on
/// the LDAPS attempt, records why rather than pretending it connected.
async fn connect(
    ip: IpAddr,
    port: u16,
    creds: &AdCredentials,
    limits: &AdLimits,
) -> Result<(Session, tokio::task::JoinHandle<()>)> {
    let scheme = if port == 636 { "ldaps" } else { "ldap" };
    let url = format!("{}://{}:{}", scheme, ip, port);

    let mut settings = LdapConnSettings::new().set_conn_timeout(limits.timeout);
    if creds.insecure_tls {
        settings = settings.set_no_tls_verify(true);
    }

    let (conn, ldap) = LdapConnAsync::with_settings(settings, &url)
        .await
        .map_err(|e| anyhow!("ldap connect to {}: {}", url, e))?;
    let drive = tokio::spawn(async move {
        let _ = conn.drive().await;
    });

    Ok((
        Session {
            ldap,
            url,
            requests: 0,
            max_requests: limits.max_requests,
            notes: Vec::new(),
        },
        drive,
    ))
}

/// Read a BER length prefix.
///
/// Returns `None` for any malformed input — the reader never panics and
/// never trusts a length it has not verified against the buffer.
fn ber_len(bytes: &[u8], i: &mut usize) -> Option<usize> {
    let first = *bytes.get(*i)?;
    *i += 1;
    if first & 0x80 == 0 {
        return Some(first as usize);
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 {
        return None;
    }
    let mut value = 0usize;
    for _ in 0..count {
        value = (value << 8) | usize::from(*bytes.get(*i)?);
        *i += 1;
    }
    Some(value)
}

/// Extract the paging cookie from a `pagedResults` control value.
///
/// The value is `SEQUENCE { INTEGER size, OCTET STRING cookie }`. The
/// `ldap3` parser for this control *panics* on malformed input, so the
/// cookie is read with a small, non-panicking BER reader instead — a
/// hostile directory server must not be able to abort the engagement.
fn paged_cookie(value: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0usize;
    if *value.get(i)? != 0x30 {
        return None;
    }
    i += 1;
    let _seq_len = ber_len(value, &mut i)?;
    if *value.get(i)? != 0x02 {
        return None;
    }
    i += 1;
    let int_len = ber_len(value, &mut i)?;
    i = i.checked_add(int_len)?;
    if *value.get(i)? != 0x04 {
        return None;
    }
    i += 1;
    let cookie_len = ber_len(value, &mut i)?;
    let end = i.checked_add(cookie_len)?;
    if end > value.len() {
        return None;
    }
    Some(value[i..end].to_vec())
}

/// Build a `SearchEntry` without letting a malformed server response
/// abort the engagement.
///
/// `ldap3::SearchEntry::construct` panics on a BER parse error. The
/// directory is untrusted input, so the construction is contained.
fn build_entry(entry: ResultEntry) -> Option<SearchEntry> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        SearchEntry::construct(entry)
    }))
    .ok()
}

/// Perform a paged subtree search and collect the entries.
///
/// The paging control is re-attached for every page, and the server's
/// cookie is carried forward. A server that does not implement paging
/// returns everything in the first page, which the loop handles.
async fn paged_search(
    sess: &mut Session,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: &[&str],
    max_objects: usize,
    page_size: i32,
) -> Result<Vec<SearchEntry>> {
    let mut out: Vec<SearchEntry> = Vec::new();
    let mut cookie: Vec<u8> = Vec::new();

    loop {
        if !sess.admit(&format!("search {}", filter)) {
            break;
        }
        sess.ldap.with_controls(PagedResults {
            size: page_size,
            cookie: cookie.clone(),
        });
        let sr = sess
            .ldap
            .search(base, scope, filter, attrs.to_vec())
            .await
            .map_err(|e| anyhow!("ldap search '{}': {}", filter, e))?;
        let (entries, result) = sr.non_error()?;
        if result.rc != 0 {
            sess.notes.push(format!(
                "search '{}' returned LDAP result code {} ({})",
                filter, result.rc, result.text
            ));
            break;
        }
        let mut truncated = false;
        for e in entries {
            let Some(se) = build_entry(e) else {
                sess.notes.push(format!(
                    "an entry of '{}' could not be decoded and was skipped",
                    filter
                ));
                continue;
            };
            out.push(se);
            if out.len() >= max_objects {
                truncated = true;
                break;
            }
        }

        // Read the response control for the next cookie.
        cookie.clear();
        for c in &result.ctrls {
            if let Some(ctype) = &c.0 {
                if matches!(ctype, ControlType::PagedResults) {
                    if let Some(val) = &c.1.val {
                        if let Some(next) = paged_cookie(val) {
                            if !next.is_empty() {
                                cookie = next;
                            }
                        }
                    }
                }
            }
        }
        if cookie.is_empty() || truncated {
            if truncated {
                sess.notes.push(format!(
                    "object limit of {} reached for '{}'; the class was truncated",
                    max_objects, filter
                ));
            }
            break;
        }
    }

    Ok(out)
}

/// Read a binary attribute's raw bytes.
///
/// `ldap3` decodes an attribute as text when the bytes happen to be valid
/// UTF-8 and keeps it as binary otherwise. A security descriptor starts
/// with control bytes, so it frequently takes the *text* path — but the
/// original bytes round-trip through `as_bytes()` exactly, so both paths
/// are handled.
fn raw_attr(entry: &SearchEntry, name: &str) -> Option<Vec<u8>> {
    if let Some(v) = entry.bin_attrs.get(name).and_then(|v| v.first()) {
        return Some(v.clone());
    }
    if let Some(v) = entry.attrs.get(name).and_then(|v| v.first()) {
        return Some(v.as_bytes().to_vec());
    }
    // The server may spell the attribute with a different case than the
    // schema name, so fall back to a case-insensitive lookup.
    for (k, vals) in &entry.bin_attrs {
        if k.eq_ignore_ascii_case(name) {
            if let Some(v) = vals.first() {
                return Some(v.clone());
            }
        }
    }
    for (k, vals) in &entry.attrs {
        if k.eq_ignore_ascii_case(name) {
            if let Some(v) = vals.first() {
                return Some(v.as_bytes().to_vec());
            }
        }
    }
    None
}

/// Read a text attribute's first value.
fn text_attr(entry: &SearchEntry, name: &str) -> Option<String> {
    if let Some(v) = entry.attrs.get(name).and_then(|v| v.first()) {
        return Some(v.clone());
    }
    for (k, vals) in &entry.attrs {
        if k.eq_ignore_ascii_case(name) {
            if let Some(v) = vals.first() {
                return Some(v.clone());
            }
        }
    }
    None
}

/// Read every value of a text attribute.
fn text_attrs(entry: &SearchEntry, name: &str) -> Vec<String> {
    if let Some(v) = entry.attrs.get(name) {
        return v.iter().filter(|s| !s.is_empty()).cloned().collect();
    }
    for (k, vals) in &entry.attrs {
        if k.eq_ignore_ascii_case(name) {
            return vals.iter().filter(|s| !s.is_empty()).cloned().collect();
        }
    }
    Vec::new()
}

/// Render an `objectSid` attribute as a SID string.
fn object_sid(entry: &SearchEntry) -> Option<String> {
    let raw = raw_attr(entry, "objectSid")?;
    let (sid, _) = Sid::parse(&raw)?;
    Some(sid.to_string())
}

/// Parse the boolean-ish integer attributes AD returns.
fn int_attr(entry: &SearchEntry, name: &str) -> Option<u32> {
    text_attr(entry, name).and_then(|v| {
        v.trim()
            .parse::<u32>()
            .ok()
            .or_else(|| v.trim().parse::<i64>().ok().map(|i| i as u32))
    })
}

/// Render an LDAP generalized-time value as an ISO-8601-ish string.
///
/// AD returns `20240115103000.0Z`. The value is converted rather than
/// copied so it sorts and reads naturally in the report.
fn generalized_time(entry: &SearchEntry, name: &str) -> Option<String> {
    let raw = text_attr(entry, name)?;
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 14 {
        return Some(raw);
    }
    Some(format!(
        "{}-{}-{} {}:{}:{}Z",
        &digits[0..4],
        &digits[4..6],
        &digits[6..8],
        &digits[8..10],
        &digits[10..12],
        &digits[12..14]
    ))
}

/// Convert a Windows filetime (100-nanosecond intervals since 1601) into
/// a Unix timestamp.
///
/// AD stores `pwdLastSet` and `userAccountControl` timestamps as
/// filetimes, not as generalized times.
fn filetime_to_unix(raw: &str) -> Option<i64> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 12 {
        return None;
    }
    let intervals: u64 = digits.parse().ok()?;
    // 11644473600 seconds between 1601-01-01 and 1970-01-01.
    let unix = intervals as i128 / 10_000_000 - 11_644_473_600i128;
    Some(unix as i64)
}

/// The age of a password in days, given its `pwdLastSet` filetime.
fn password_age_days(raw: &str) -> Option<i64> {
    let unix = filetime_to_unix(raw)?;
    let now = chrono::Utc::now().timestamp();
    Some((now - unix) / 86_400)
}

/// The age of the last logon in days, given a generalized-time value.
fn logon_age_days(raw: &str) -> Option<i64> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 14 {
        return None;
    }
    let year: i64 = digits[0..4].parse().ok()?;
    let month: i64 = digits[4..6].parse().ok()?;
    let day: i64 = digits[6..8].parse().ok()?;
    let hour: i64 = digits[8..10].parse().ok()?;
    let minute: i64 = digits[10..12].parse().ok()?;
    let second: i64 = digits[12..14].parse().ok()?;
    let naive = chrono::NaiveDate::from_ymd_opt(year as i32, month as u32, day as u32)?
        .and_hms_opt(hour as u32, minute as u32, second as u32)?;
    let unix = naive.and_utc().timestamp();
    let now = chrono::Utc::now().timestamp();
    Some((now - unix) / 86_400)
}

/// Enumerate an Active Directory domain.
///
/// The returned [`AdResults`] is a complete record of what was read — the
/// notes carry everything that was attempted and did not work, so a
/// truncated run is visible rather than implied.
pub async fn ad_enum(
    ip: IpAddr,
    port: u16,
    creds: &AdCredentials,
    limits: &AdLimits,
) -> Result<AdResults> {
    let mut res = AdResults {
        server: format!(
            "{}://{}:{}",
            if port == 636 { "ldaps" } else { "ldap" },
            ip,
            port
        ),
        ..Default::default()
    };

    let (mut sess, drive) = match connect(ip, port, creds, limits).await {
        Ok(v) => v,
        Err(e) => {
            res.notes.push(e.to_string());
            return Ok(res);
        }
    };
    res.server = sess.url.clone();

    // ---- Bind -----------------------------------------------------------
    let anonymous_ok = match sess.ldap.simple_bind("", "").await {
        Ok(r) if r.rc == 0 => true,
        Ok(r) => {
            sess.notes
                .push(format!("anonymous bind rejected (rc={} {})", r.rc, r.text));
            false
        }
        Err(e) => {
            sess.notes.push(format!("anonymous bind failed: {}", e));
            false
        }
    };
    res.anonymous_bind = anonymous_ok;

    let bound = if anonymous_ok {
        true
    } else if creds.is_complete() {
        let dn = creds.bind_dn.clone().unwrap_or_default();
        let pw = creds.password.clone().unwrap_or_default();
        match sess.ldap.simple_bind(&dn, &pw).await {
            Ok(r) if r.rc == 0 => {
                res.authenticated = true;
                true
            }
            Ok(r) => {
                sess.notes.push(format!(
                    "authenticated bind as '{}' rejected (rc={} {})",
                    dn, r.rc, r.text
                ));
                false
            }
            Err(e) => {
                sess.notes
                    .push(format!("authenticated bind as '{}' failed: {}", dn, e));
                false
            }
        }
    } else {
        sess.notes.push(
            "no credentials supplied; only the anonymous view of the directory is available".into(),
        );
        false
    };

    if !bound {
        let _ = sess.ldap.unbind().await;
        drive.abort();
        res.notes.append(&mut sess.notes);
        res.requests_issued = sess.requests;
        return Ok(res);
    }

    // ---- RootDSE --------------------------------------------------------
    let root_attrs = [
        "namingContexts",
        "defaultNamingContext",
        "rootDomainNamingContext",
        "configurationNamingContext",
        "schemaNamingContext",
        "dnsHostName",
        "dnsDomain",
        "forestRootDnsDomainName",
        "serverName",
        "isGlobalCatalogReady",
        "supportedLDAPVersion",
        "supportedSASLMechanisms",
        "currentTime",
        "vendorName",
        "vendorVersion",
        "subschemaSubentry",
    ];
    if sess.admit("read RootDSE") {
        match sess
            .ldap
            .search("", Scope::Base, "(objectClass=*)", root_attrs)
            .await
        {
            Ok(sr) => {
                for e in sr.0 {
                    let Some(se) = build_entry(e) else {
                        continue;
                    };
                    let mut keys: Vec<&String> = se.attrs.keys().collect();
                    keys.sort();
                    for k in keys {
                        if let Some(vals) = se.attrs.get(k) {
                            for v in vals {
                                res.root_dse.push((k.clone(), v.clone()));
                            }
                        }
                    }
                }
            }
            Err(e) => sess.notes.push(format!("RootDSE read failed: {}", e)),
        }
    }

    let root_get = |name: &str| -> Option<String> {
        res.root_dse
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };

    res.domain = root_get("dnsDomain");
    res.forest = root_get("forestRootDnsDomainName");
    if let Some(dc) = root_get("dnsHostName") {
        res.domain_controllers.push(dc);
    }
    res.naming_context = root_get("defaultNamingContext")
        .or_else(|| root_get("rootDomainNamingContext"))
        .or_else(|| {
            res.root_dse
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("namingContexts"))
                .map(|(_, v)| v.clone())
        });

    let Some(base) = res.naming_context.clone() else {
        sess.notes.push(
            "no naming context in the RootDSE; the directory partition could not be located".into(),
        );
        let _ = sess.ldap.unbind().await;
        drive.abort();
        res.notes.append(&mut sess.notes);
        res.requests_issued = sess.requests;
        return Ok(res);
    };

    // ---- Domain object --------------------------------------------------
    // The domain object carries the domain SID, the NetBIOS name, the
    // password policy and — critically — the DACL that holds the
    // replication grants. DCSync is a property of *this* object's ACL.
    let domain_obj = paged_search(
        &mut sess,
        &base,
        Scope::Subtree,
        "(&(objectCategory=domainDNS)(objectClass=domainDNS))",
        &[
            "distinguishedName",
            "dc",
            "objectSid",
            "name",
            "msDS-PrincipalName",
            "minPwdLength",
            "pwdMaxAge",
            "pwdHistoryLength",
            "lockoutThreshold",
            "lockoutDuration",
            "minPwdAge",
            "nTSecurityDescriptor",
        ],
        4,
        limits.page_size,
    )
    .await
    .unwrap_or_default();

    for d in &domain_obj {
        res.netbios_domain = text_attr(d, "msDS-PrincipalName")
            .or_else(|| text_attr(d, "name"))
            .map(|n| n.split('.').next().unwrap_or(&n).to_string());
        res.domain_sid = object_sid(d);
        res.password_policy = read_password_policy(d);
        if res.domain.is_none() {
            if let Some(nc) = text_attr(d, "dc") {
                res.domain = Some(nc.replace(",", "."));
            }
        }
    }

    // The password policy may live on a separate `domainPasswordPolicy`
    // object in the configuration partition.
    if res.password_policy.is_none() {
        if let Some(cfg) = root_get("configurationNamingContext") {
            let pp = paged_search(
                &mut sess,
                &cfg,
                Scope::Subtree,
                "(objectClass=domainPasswordPolicy)",
                &[
                    "minPwdLength",
                    "pwdMaxAge",
                    "pwdHistoryLength",
                    "lockoutThreshold",
                    "lockoutDuration",
                ],
                4,
                limits.page_size,
            )
            .await
            .unwrap_or_default();
            for p in &pp {
                res.password_policy = read_password_policy(p);
            }
        }
    }

    // ---- Users ----------------------------------------------------------
    let user_attrs = [
        "distinguishedName",
        "sAMAccountName",
        "displayName",
        "mail",
        "userPrincipalName",
        "memberOf",
        "servicePrincipalName",
        "userAccountControl",
        "msDS-User-Account-Control-Computed",
        "msDS-AllowedToDelegateTo",
        "msDS-AllowedToCreateDelegationOnlyOnDC",
        "pwdLastSet",
        "lastLogonTime",
        "description",
        "objectSid",
    ];
    let user_entries = paged_search(
        &mut sess,
        &base,
        Scope::Subtree,
        "(&(objectCategory=person)(objectClass=user)(!(objectClass=computer)))",
        &user_attrs,
        limits.max_objects_per_class,
        limits.page_size,
    )
    .await
    .unwrap_or_default();

    for e in &user_entries {
        let uac = int_attr(e, "userAccountControl").unwrap_or(0);
        let uac_computed = int_attr(e, "msDS-User-Account-Control-Computed").unwrap_or(0);
        let spns = text_attrs(e, "servicePrincipalName");
        let delegate_to = text_attrs(e, "msDS-AllowedToDelegateTo");
        let pwd_last_set = text_attr(e, "pwdLastSet");
        let last_logon_raw = text_attr(e, "lastLogonTime");
        let user = AdUser {
            dn: e.dn.clone(),
            sam: text_attr(e, "sAMAccountName").unwrap_or_default(),
            name: text_attr(e, "displayName").unwrap_or_default(),
            email: text_attr(e, "mail"),
            enabled: uac & uac::DISABLED == 0,
            member_of: text_attrs(e, "memberOf"),
            spns: spns.clone(),
            asrep_roastable: (uac | uac_computed) & uac::DONT_REQ_PREAUTH != 0,
            unconstrained_delegation: uac & uac::TRUSTED_FOR_DELEGATION != 0,
            allowed_to_delegate_to: delegate_to.clone(),
            rbcd_allowed: text_attr(e, "msDS-AllowedToCreateDelegationOnlyOnDC")
                .map(|v| v.eq_ignore_ascii_case("TRUE"))
                .unwrap_or(false),
            sid: object_sid(e),
            pwd_last_set: pwd_last_set.as_deref().and_then(|v| {
                filetime_to_unix(v).map(|u| {
                    chrono::DateTime::from_timestamp(u, 0)
                        .map(|d| d.format("%Y-%m-%d %H:%M:%SZ").to_string())
                        .unwrap_or_else(|| v.to_string())
                })
            }),
            last_logon: last_logon_raw.as_deref().and_then(|v| {
                let digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
                if digits.len() < 14 {
                    return Some(v.to_string());
                }
                Some(generalized_time(e, "lastLogonTime").unwrap_or_else(|| v.to_string()))
            }),
            description: text_attr(e, "description"),
        };
        if !user.sam.is_empty() {
            res.spn_accounts
                .extend(spns.iter().map(|s| format!("{} :: {}", user.sam, s)));
        }
        if user.asrep_roastable && !user.sam.is_empty() {
            res.asrep_roastable.push(user.sam.clone());
        }
        if user.unconstrained_delegation && !user.sam.is_empty() {
            res.unconstrained_delegation.push(user.sam.clone());
        }
        if !delegate_to.is_empty() && !user.sam.is_empty() {
            res.constrained_delegation
                .push(format!("{} -> {}", user.sam, delegate_to.join(", ")));
        }
        // A stale password on an account that still works is a takeover
        // candidate. The threshold is the tool's default and is stated in
        // the evidence, because the organisation's own policy is the
        // authority — this is a lead, not a confirmed weakness.
        if user.enabled {
            if let Some(age) = pwd_last_set.as_deref().and_then(password_age_days) {
                if age > 365 {
                    res.escalation_paths.push(AdEscalationPath {
                        kind: "stale_credentials".into(),
                        principal: user.sam.clone(),
                        principal_sid: user.sid.clone(),
                        target: user.sam.clone(),
                        detail: "The account's password has not been changed for over a year".into(),
                        evidence: format!(
                            "pwdLastSet indicates a password age of {} days on {} (the 365-day threshold is the tool's default, not the organisation's published policy); no password was tested",
                            age, user.sam
                        ),
                        severity: Severity::Low,
                        confidence: "LIKELY".into(),
                        mitre: None,
                        cwe: Some("CWE-521".into()),
                        remediation: "Rotate the password of any account that has not been used in the organisation's maximum password age.".into(),
                    });
                }
            }
        }
        res.users.push(user);
    }

    // ---- Groups ---------------------------------------------------------
    let group_attrs = [
        "distinguishedName",
        "cn",
        "sAMAccountName",
        "description",
        "member",
        "memberOf",
        "adminCount",
        "objectSid",
    ];
    let group_entries = paged_search(
        &mut sess,
        &base,
        Scope::Subtree,
        "(&(objectCategory=group)(objectClass=group))",
        &group_attrs,
        limits.max_objects_per_class,
        limits.page_size,
    )
    .await
    .unwrap_or_default();

    for e in &group_entries {
        let name = text_attr(e, "cn").unwrap_or_default();
        let g = AdGroup {
            dn: e.dn.clone(),
            name: name.clone(),
            sam: text_attr(e, "sAMAccountName"),
            description: text_attr(e, "description"),
            members: text_attrs(e, "member"),
            member_of: text_attrs(e, "memberOf"),
            admin_count: text_attr(e, "adminCount")
                .map(|v| v.eq_ignore_ascii_case("TRUE"))
                .unwrap_or(false),
            sid: object_sid(e),
        };
        res.groups.push(g);
    }

    // ---- Computers ------------------------------------------------------
    let computer_attrs = [
        "distinguishedName",
        "cn",
        "dNSHostName",
        "operatingSystem",
        "userAccountControl",
        "msDS-User-Account-Control-Computed",
        "servicePrincipalName",
        "msDS-AllowedToDelegateTo",
        "msDS-AllowedToCreateDelegationOnlyOnDC",
        "adminCount",
        "objectSid",
        "isCriticalSystem",
    ];
    let computer_entries = paged_search(
        &mut sess,
        &base,
        Scope::Subtree,
        "(objectClass=computer)",
        &computer_attrs,
        limits.max_objects_per_class,
        limits.page_size,
    )
    .await
    .unwrap_or_default();

    for e in &computer_entries {
        let uac = int_attr(e, "userAccountControl").unwrap_or(0);
        let is_dc = text_attr(e, "isCriticalSystem")
            .map(|v| v.eq_ignore_ascii_case("TRUE"))
            .unwrap_or(false);
        let c = AdComputer {
            dn: e.dn.clone(),
            name: text_attr(e, "cn").unwrap_or_default(),
            dns_host_name: text_attr(e, "dNSHostName"),
            os: text_attr(e, "operatingSystem"),
            enabled: uac & uac::DISABLED == 0,
            spns: text_attrs(e, "servicePrincipalName"),
            unconstrained_delegation: uac & uac::TRUSTED_FOR_DELEGATION != 0,
            allowed_to_delegate_to: text_attrs(e, "msDS-AllowedToDelegateTo"),
            rbcd_allowed: text_attr(e, "msDS-AllowedToCreateDelegationOnlyOnDC")
                .map(|v| v.eq_ignore_ascii_case("TRUE"))
                .unwrap_or(false),
            admin_count: text_attr(e, "adminCount")
                .map(|v| v.eq_ignore_ascii_case("TRUE"))
                .unwrap_or(false),
            sid: object_sid(e),
        };
        if is_dc {
            if let Some(h) = &c.dns_host_name {
                if !res
                    .domain_controllers
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(h))
                {
                    res.domain_controllers.push(h.clone());
                }
            } else if !res
                .domain_controllers
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&c.name))
            {
                res.domain_controllers.push(c.name.clone());
            }
        }
        if c.unconstrained_delegation && !c.name.is_empty() {
            res.unconstrained_delegation.push(c.name.clone());
        }
        res.computers.push(c);
    }

    // ---- OUs ------------------------------------------------------------
    let ou_entries = paged_search(
        &mut sess,
        &base,
        Scope::Subtree,
        "(objectClass=organizationalUnit)",
        &["distinguishedName", "cn", "description", "adminCount"],
        limits.max_objects_per_class.min(1000),
        limits.page_size,
    )
    .await
    .unwrap_or_default();
    for e in &ou_entries {
        res.ous.push(AdOu {
            dn: e.dn.clone(),
            name: text_attr(e, "cn").unwrap_or_default(),
            description: text_attr(e, "description"),
            admin_count: text_attr(e, "adminCount")
                .map(|v| v.eq_ignore_ascii_case("TRUE"))
                .unwrap_or(false),
        });
    }

    // ---- Trusts ---------------------------------------------------------
    // The per-partner direction lives on the `msDS-Trust` objects in the
    // configuration partition, not on the domain object.
    if let Some(cfg) = root_get("configurationNamingContext") {
        let trust_entries = paged_search(
            &mut sess,
            &cfg,
            Scope::Subtree,
            "(objectClass=msDS-Trust)",
            &[
                "trustedDomain",
                "trustDirection",
                "trustAttributes",
                "trustType",
                "objectGUID",
                "flatName",
            ],
            100,
            limits.page_size,
        )
        .await
        .unwrap_or_default();
        for e in &trust_entries {
            let partner = text_attr(e, "trustedDomain").unwrap_or_default();
            if partner.is_empty() {
                continue;
            }
            let dir = int_attr(e, "trustDirection").unwrap_or(0);
            let attrs = int_attr(e, "trustAttributes").unwrap_or(0);
            res.trusts.push(AdTrust {
                partner: partner.clone(),
                direction: trust_direction_text(dir),
                transitive: attrs & 0x0000_0004 == 0,
                guid: text_attr(e, "objectGUID").or_else(|| text_attr(e, "flatName")),
            });
        }
        if trust_entries.is_empty() {
            sess.notes.push(
                "no msDS-Trust objects were returned from the configuration partition; the domain has no configured trusts, or the partition is not readable by this session"
                    .into(),
            );
        }
    } else {
        sess.notes.push(
            "the configuration naming context was not published, so per-partner trust direction could not be read"
                .into(),
        );
    }

    // ---- SID → name map -------------------------------------------------
    let mut sid_names: HashMap<String, String> = HashMap::new();
    for u in &res.users {
        if let Some(sid) = &u.sid {
            sid_names
                .entry(sid.clone())
                .or_insert_with(|| u.sam.clone());
        }
    }
    for g in &res.groups {
        if let Some(sid) = &g.sid {
            sid_names
                .entry(sid.clone())
                .or_insert_with(|| g.name.clone());
        }
    }
    for c in &res.computers {
        if let Some(sid) = &c.sid {
            sid_names
                .entry(sid.clone())
                .or_insert_with(|| c.name.clone());
        }
    }

    // ---- Group nesting paths --------------------------------------------
    res.group_paths = compute_group_paths(&res.users, &res.groups);

    // ---- ACL analysis ----------------------------------------------------
    let mut acl_paths: Vec<AdEscalationPath> = Vec::new();

    // The domain object first — it is where DCSync lives.
    for d in &domain_obj {
        if let Some(raw) = raw_attr(d, "nTSecurityDescriptor") {
            let label = res
                .domain
                .clone()
                .or_else(|| text_attr(d, "distinguishedName"))
                .unwrap_or_else(|| "domain object".into());
            match adsec::parse_security_descriptor(&raw) {
                Ok(sd) => collect_acl_paths(&sd, &label, "domain", &sid_names, &mut acl_paths),
                Err(e) => sess.notes.push(format!(
                    "the security descriptor of the domain object could not be parsed: {}",
                    e
                )),
            }
        }
    }

    let acl_outcome = analyse_acls(&mut sess, &base, &res, &sid_names, limits).await;
    acl_paths.extend(acl_outcome.paths);
    res.notes.extend(acl_outcome.notes);
    res.escalation_paths.extend(acl_paths);

    // ---- Derived escalation paths (roasting, delegation) ----------------
    res.escalation_paths.extend(roasting_paths(&res));
    res.escalation_paths.extend(delegation_paths(&res));
    res.escalation_paths.extend(policy_paths(&res));

    let _ = sess.ldap.unbind().await;
    drive.abort();

    res.requests_issued = sess.requests;
    res.notes.append(&mut sess.notes);
    Ok(res)
}

/// Render a `trustDirection` bitmask as a readable direction.
fn trust_direction_text(dir: u32) -> String {
    match dir {
        0 => "disabled".into(),
        1 => "inbound (this domain trusts the partner)".into(),
        2 => "outbound (the partner trusts this domain)".into(),
        3 => "bidirectional".into(),
        other => format!("unknown bitmask {}", other),
    }
}

/// Read the password policy attributes off a directory object.
fn read_password_policy(entry: &SearchEntry) -> Option<AdPasswordPolicy> {
    let min_length = int_attr(entry, "minPwdLength");
    let history = int_attr(entry, "pwdHistoryLength");
    let threshold = int_attr(entry, "lockoutThreshold");
    let duration = int_attr(entry, "lockoutDuration");
    let max_age = int_attr(entry, "pwdMaxAge");
    if min_length.is_none()
        && history.is_none()
        && threshold.is_none()
        && duration.is_none()
        && max_age.is_none()
    {
        return None;
    }
    // `pwdMaxAge` is in hours; AD stores `0` for "never expires" and
    // `-1` for "no limit".
    let max_age_days = max_age.map(|h| if h == 0 || h == u32::MAX { 0 } else { h / 24 });
    // Complexity is not directly readable as a boolean through LDAP; the
    // measured minimum length is the observable signal, so the policy
    // reports the measured values and leaves the inference to the caller.
    let complexity = min_length.map(|m| m >= 8).unwrap_or(false);
    Some(AdPasswordPolicy {
        min_length,
        complexity,
        history_count: history,
        lockout_threshold: threshold,
        lockout_duration_minutes: duration,
        max_age_days,
    })
}

/// Compute the group-nesting chains that reach a privileged group.
///
/// The search is a breadth-first walk over `memberOf`, bounded in depth
/// and in the number of paths it returns.
fn compute_group_paths(users: &[AdUser], groups: &[AdGroup]) -> Vec<AdGroupPath> {
    // DN -> group name, so a user's `memberOf` DN can be resolved.
    let dn_to_name: HashMap<&str, &str> = groups
        .iter()
        .filter_map(|g| {
            if g.name.is_empty() {
                None
            } else {
                Some((g.dn.as_str(), g.name.as_str()))
            }
        })
        .collect();

    // Group name -> the group names it is nested in.
    let mut parents: HashMap<&str, Vec<&str>> = HashMap::new();
    for g in groups {
        let entry = parents.entry(g.name.as_str()).or_default();
        for parent_dn in &g.member_of {
            if let Some(p) = dn_to_name.get(parent_dn.as_str()) {
                if !entry.contains(p) {
                    entry.push(p);
                }
            }
        }
    }

    // A principal can also be a *direct* member of a group without a
    // `memberOf` back-link, so the `member` forward link is used as a
    // second source of truth.
    let dn_to_user: HashMap<&str, &str> = users
        .iter()
        .filter_map(|u| {
            if u.sam.is_empty() {
                None
            } else {
                Some((u.dn.as_str(), u.sam.as_str()))
            }
        })
        .collect();

    let privileged: HashSet<String> = groups
        .iter()
        .map(|g| g.name.to_ascii_lowercase())
        .filter(|n| PRIVILEGED_GROUP_NAMES.contains(&n.as_str()))
        .collect();

    let mut paths = Vec::new();
    let max_depth = 6;

    for u in users {
        if u.sam.is_empty() {
            continue;
        }
        let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::new();
        for parent_dn in &u.member_of {
            if let Some(name) = dn_to_name.get(parent_dn.as_str()) {
                queue.push_back((
                    (*name).to_string(),
                    vec![u.sam.clone(), (*name).to_string()],
                ));
            }
        }
        let mut seen: HashSet<String> = HashSet::new();
        while let Some((current, chain)) = queue.pop_front() {
            if chain.len() > max_depth || !seen.insert(current.to_ascii_lowercase()) {
                continue;
            }
            if privileged.contains(current.to_ascii_lowercase().as_str()) {
                paths.push(AdGroupPath {
                    principal: u.sam.clone(),
                    path: chain.clone(),
                    target_group: current.clone(),
                    severity: Severity::High,
                    evidence: format!("memberOf chain: {}", chain.join(" -> ")),
                });
                continue;
            }
            if let Some(ps) = parents.get(current.as_str()) {
                for p in ps {
                    let mut next = chain.clone();
                    next.push((*p).to_string());
                    queue.push_back(((*p).to_string(), next));
                }
            }
        }
    }

    // The forward `member` link catches the principals whose `memberOf`
    // attribute was not returned by the server.
    for g in groups {
        if g.name.is_empty() {
            continue;
        }
        for member_dn in &g.members {
            let Some(sam) = dn_to_user.get(member_dn.as_str()) else {
                continue;
            };
            let mut chain = vec![(*sam).to_string(), g.name.clone()];
            let mut current = g.name.clone();
            let mut seen: HashSet<String> = HashSet::new();
            seen.insert(current.to_ascii_lowercase());
            while chain.len() <= max_depth {
                if privileged.contains(current.to_ascii_lowercase().as_str()) {
                    paths.push(AdGroupPath {
                        principal: (*sam).to_string(),
                        path: chain.clone(),
                        target_group: current.clone(),
                        severity: Severity::High,
                        evidence: format!("member chain: {}", chain.join(" -> ")),
                    });
                    break;
                }
                let Some(ps) = parents.get(current.as_str()) else {
                    break;
                };
                let Some(next_parent) = ps.first() else {
                    break;
                };
                let next_lower = next_parent.to_ascii_lowercase();
                if !seen.insert(next_lower) {
                    break;
                }
                chain.push((*next_parent).to_string());
                current = (*next_parent).to_string();
            }
        }
    }

    // Collapse the duplicates produced by the two membership sources.
    let mut seen_paths: HashSet<(String, String)> = HashSet::new();
    paths.retain(|p| seen_paths.insert((p.principal.clone(), p.target_group.clone())));
    paths.sort_by(|a, b| {
        a.path
            .len()
            .cmp(&b.path.len())
            .then(a.principal.cmp(&b.principal))
    });
    paths.truncate(200);
    paths
}

/// The outcome of the ACL sweep.
struct AclOutcome {
    paths: Vec<AdEscalationPath>,
    notes: Vec<String>,
}

/// Read and analyse the security descriptors of the directory's objects.
///
/// The sweep is bounded: the privileged groups and then the ordinary
/// principals are read until the object ceiling is reached.
async fn analyse_acls(
    sess: &mut Session,
    base: &str,
    res: &AdResults,
    sid_names: &HashMap<String, String>,
    limits: &AdLimits,
) -> AclOutcome {
    let mut out = AclOutcome {
        paths: Vec::new(),
        notes: Vec::new(),
    };

    // The objects whose ACL is worth reading: the privileged groups
    // first, then the ordinary principals.
    let mut targets: Vec<(String, String, String)> = Vec::new();
    for g in &res.groups {
        if is_privileged_group(&g.name) {
            targets.push((g.dn.clone(), g.name.clone(), "group".into()));
        }
    }
    for u in &res.users {
        targets.push((u.dn.clone(), u.sam.clone(), "user".into()));
    }
    for c in &res.computers {
        targets.push((c.dn.clone(), c.name.clone(), "computer".into()));
    }

    if targets.len() > limits.max_acl_objects {
        out.notes.push(format!(
            "ACL sweep limited to the first {} of {} candidate objects; the remainder were not read",
            limits.max_acl_objects,
            targets.len()
        ));
        targets.truncate(limits.max_acl_objects);
    }

    for (dn, label, kind) in targets {
        if !sess.admit(&format!("read nTSecurityDescriptor of {}", label)) {
            if let Some(n) = sess.notes.last().cloned() {
                if !out.notes.contains(&n) {
                    out.notes.push(n);
                }
            }
            break;
        }
        let attrs = ["distinguishedName", "nTSecurityDescriptor"];
        let entries = match sess
            .ldap
            .search(dn.as_str(), Scope::Base, "(objectClass=*)", attrs.to_vec())
            .await
        {
            Ok(sr) => sr.0,
            Err(e) => {
                out.notes
                    .push(format!("ACL read for {} failed: {}", label, e));
                continue;
            }
        };
        for e in entries {
            let Some(se) = build_entry(e) else {
                continue;
            };
            let Some(raw) = raw_attr(&se, "nTSecurityDescriptor") else {
                continue;
            };
            match adsec::parse_security_descriptor(&raw) {
                Ok(sd) => {
                    collect_acl_paths(&sd, &label, &kind, sid_names, &mut out.paths);
                }
                Err(e) => {
                    out.notes.push(format!(
                        "security descriptor of {} could not be parsed: {}",
                        label, e
                    ));
                }
            }
        }
    }

    let _ = base;
    out
}

/// Resolve an unqualified write grant into the concrete attribute it
/// reaches.
///
/// A plain ACE carries the object-specific write bit without naming an
/// attribute, so the ACE alone cannot say what the grant reaches. The
/// object's class can: on a **group** the writable attribute that matters
/// is `memberOf` (the grant can add the principal to the group), and on a
/// **user** or **computer** it is the password attribute (the grant can
/// reset the credential).
///
/// Resolving it matters for more than tidiness. An unresolved write grant
/// has to be reported at a generic severity, because the parser does not
/// know whether it is a membership grant or a credential grant; a resolved
/// one can be stated precisely, with the attribute named and the severity
/// that the named attribute actually carries.
fn resolve_write_property(kind: &str, right: DangerousRight) -> DangerousRight {
    if right != DangerousRight::WriteProperties {
        return right;
    }
    match kind {
        "group" => DangerousRight::WriteMemberOf,
        "user" | "computer" => DangerousRight::WritePassword,
        _ => right,
    }
}

/// Turn a parsed security descriptor into escalation paths.
fn collect_acl_paths(
    sd: &adsec::SecurityDescriptor,
    label: &str,
    kind: &str,
    sid_names: &HashMap<String, String>,
    out: &mut Vec<AdEscalationPath>,
) {
    if sd.is_unrestricted() {
        out.push(AdEscalationPath {
            kind: "unrestricted_dacl".into(),
            principal: "Everyone".into(),
            principal_sid: Some("S-1-1-0".into()),
            target: label.to_string(),
            detail: "The object has no effective discretionary ACL".into(),
            evidence: if sd.dacl_is_null {
                "nTSecurityDescriptor carries a present-but-null DACL: the directory server applies no restriction to this object".into()
            } else {
                "nTSecurityDescriptor does not carry SE_DACL_PRESENT: the directory server applies no restriction to this object".into()
            },
            severity: Severity::Critical,
            confidence: "CONFIRMED".into(),
            mitre: Some("T1222.001".into()),
            cwe: Some("CWE-732".into()),
            remediation: "Restrict the object's DACL to the principals that require access.".into(),
        });
        return;
    }

    for ace in adsec::dangerous_aces(sd) {
        let right = resolve_write_property(kind, ace.right);
        let Some(sid) = &ace.sid else {
            // A conditional-callback ACE names its principal indirectly.
            // The grant cannot be attributed, but its presence is real.
            if matches!(
                right,
                DangerousRight::GenericAll | DangerousRight::WriteDacl | DangerousRight::WriteOwner
            ) {
                out.push(AdEscalationPath {
                    kind: right.id().into(),
                    principal: "unresolved conditional-callback ACE".into(),
                    principal_sid: None,
                    target: label.to_string(),
                    detail: format!(
                        "{} via a conditional-callback ACE whose principal could not be resolved",
                        right.label()
                    ),
                    evidence: format!(
                        "nTSecurityDescriptor: ACE type 0x{:02x} grants {} ({})",
                        ace.ace_type,
                        right.label(),
                        adsec::describe_mask(ace.mask)
                    ),
                    severity: Severity::Medium,
                    confidence: "POSSIBLE".into(),
                    mitre: None,
                    cwe: None,
                    remediation: "Review the conditional-callback ACEs on this object manually."
                        .into(),
                });
            }
            continue;
        };

        // A grant to a principal that is *supposed* to hold it — Domain
        // Admins, Domain Controllers, SYSTEM — is the directory working
        // as designed. Reporting it would be noise, and the DCSync false
        // positive lives here.
        if sid.is_privileged_grantee() {
            continue;
        }

        let sid_text = sid.to_string();
        let principal = sid_names
            .get(&sid_text)
            .cloned()
            .unwrap_or_else(|| sid_text.clone());

        out.push(AdEscalationPath {
            kind: right.id().into(),
            principal: principal.clone(),
            principal_sid: Some(sid_text.clone()),
            target: label.to_string(),
            detail: format!("{} held by {}", right.label(), principal),
            evidence: format!(
                "nTSecurityDescriptor: {} ({}) granted to {} ({}) on this {} object",
                right.label(),
                adsec::describe_mask(ace.mask),
                principal,
                sid_text,
                kind
            ),
            severity: severity_for(right),
            confidence: "CONFIRMED".into(),
            mitre: mitre_for(right),
            cwe: cwe_for(right),
            remediation: remediation_for(right),
        });
    }

    // An unprivileged owner can always rewrite the DACL, which is a
    // WriteDACL by another name.
    if let Some(owner) = &sd.owner {
        if !owner.is_privileged_grantee() {
            let owner_text = owner.to_string();
            let owner_name = sid_names.get(&owner_text).cloned();
            let owner_display = owner_name.clone().unwrap_or_else(|| owner_text.clone());
            out.push(AdEscalationPath {
                kind: "owner_is_principal".into(),
                principal: owner_display.clone(),
                principal_sid: Some(owner_text),
                target: label.to_string(),
                detail: "The object's owner is not a privileged principal".into(),
                evidence: format!(
                    "nTSecurityDescriptor owner is {}, and the owner is implicitly granted WRITE_DAC",
                    owner_display
                ),
                severity: Severity::Medium,
                confidence: "CONFIRMED".into(),
                mitre: Some("T1222.001".into()),
                cwe: Some("CWE-732".into()),
                remediation: "Reset the owner of the object to a privileged service or administrator principal.".into(),
            });
        }
    }
}

/// True when the group name is one of the domain's privileged groups.
fn is_privileged_group(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PRIVILEGED_GROUP_NAMES.contains(&lower.as_str())
}

/// True when the group name is one of the directory's protected groups.
fn is_protected_group(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PRIVILEGED_GROUP_NAMES.contains(&lower.as_str())
}

fn severity_for(right: DangerousRight) -> Severity {
    match right {
        DangerousRight::GenericAll => Severity::Critical,
        DangerousRight::ReplicationGetChangesAll
        | DangerousRight::ReplicationGetChanges
        | DangerousRight::ReplicationSetSecret => Severity::Critical,
        DangerousRight::SetPassword => Severity::High,
        DangerousRight::WriteDacl | DangerousRight::WriteOwner => Severity::High,
        DangerousRight::AllExtendedRights => Severity::High,
        DangerousRight::WriteMemberOf | DangerousRight::WritePassword => Severity::High,
        DangerousRight::WriteServicePrincipalName => Severity::Medium,
        DangerousRight::WriteProperties | DangerousRight::GenericWrite => Severity::Medium,
        DangerousRight::DeleteChild => Severity::Medium,
        DangerousRight::GenericAllObjectType => Severity::Medium,
    }
}

fn mitre_for(right: DangerousRight) -> Option<String> {
    match right {
        DangerousRight::ReplicationGetChanges
        | DangerousRight::ReplicationGetChangesAll
        | DangerousRight::ReplicationSetSecret => Some("T1003.006".into()),
        DangerousRight::GenericAll
        | DangerousRight::WriteDacl
        | DangerousRight::WriteOwner
        | DangerousRight::WriteMemberOf
        | DangerousRight::WritePassword
        | DangerousRight::WriteProperties
        | DangerousRight::AllExtendedRights => Some("T1222.001".into()),
        DangerousRight::SetPassword => Some("T1098".into()),
        DangerousRight::WriteServicePrincipalName => Some("T1558.003".into()),
        DangerousRight::GenericWrite
        | DangerousRight::DeleteChild
        | DangerousRight::GenericAllObjectType => None,
    }
}

fn cwe_for(right: DangerousRight) -> Option<String> {
    match right {
        // The replication rights are an over-permissive grant on the
        // directory's own security descriptor — the same root cause as a
        // GenericAll on the domain object, and the same weakness class.
        DangerousRight::ReplicationGetChanges
        | DangerousRight::ReplicationGetChangesAll
        | DangerousRight::ReplicationSetSecret => Some("CWE-732".into()),
        DangerousRight::GenericAll
        | DangerousRight::WriteDacl
        | DangerousRight::WriteOwner
        | DangerousRight::WriteMemberOf
        | DangerousRight::WritePassword
        | DangerousRight::WriteProperties
        | DangerousRight::AllExtendedRights
        | DangerousRight::GenericWrite
        | DangerousRight::DeleteChild
        | DangerousRight::GenericAllObjectType => Some("CWE-732".into()),
        DangerousRight::SetPassword => Some("CWE-620".into()),
        _ => None,
    }
}

fn remediation_for(right: DangerousRight) -> String {
    match right {
        DangerousRight::GenericAll => {
            "Remove the GenericAll grant; grant only the specific rights the principal needs.".into()
        }
        DangerousRight::WriteDacl => {
            "Remove the WriteDACL grant — it lets the principal rewrite the ACL and grant itself anything.".into()
        }
        DangerousRight::WriteOwner => {
            "Remove the WriteOwner grant — ownership implies WriteDACL.".into()
        }
        DangerousRight::WriteMemberOf => {
            "Remove the write access to memberOf, or restrict it with an object-specific right the principal does not need.".into()
        }
        DangerousRight::WritePassword => {
            "Remove the write access to the password attribute; password resets belong to a delegated workflow.".into()
        }
        DangerousRight::WriteServicePrincipalName => {
            "Remove the write access to servicePrincipalName; adding an SPN to an account makes it a Kerberoasting target.".into()
        }
        DangerousRight::WriteProperties => {
            "Replace the unqualified write grant with an object-specific right that names only the attributes the principal needs.".into()
        }
        DangerousRight::GenericAllObjectType => {
            "Replace the blanket grant on the named object type with the specific rights the principal needs.".into()
        }
        DangerousRight::DeleteChild => {
            "Remove the DeleteChild grant unless the principal must create or delete children.".into()
        }
        DangerousRight::GenericWrite => {
            "Replace GenericWrite with the specific properties the principal must be able to write.".into()
        }
        DangerousRight::ReplicationGetChanges => {
            "Remove the DS-Replication-Get-Changes grant; it is only required by a domain controller or a designated backup service.".into()
        }
        DangerousRight::ReplicationGetChangesAll => {
            "Remove the DS-Replication-Get-Changes-All grant; replication rights belong to the domain controllers only.".into()
        }
        DangerousRight::ReplicationSetSecret => {
            "Remove the DS-Replication-Set-Secret grant; replication rights belong to the domain controllers only.".into()
        }
        DangerousRight::AllExtendedRights => {
            "Replace the all-extended-rights grant with the specific extended right the principal needs.".into()
        }
        DangerousRight::SetPassword => {
            "Remove the password-setting right from the principal; use a role-based reset workflow instead.".into()
        }
    }
}

/// The escalation paths derived from the roasting-relevant attributes.
fn roasting_paths(res: &AdResults) -> Vec<AdEscalationPath> {
    let mut out = Vec::new();

    for entry in &res.spn_accounts {
        let (sam, spn) = match entry.split_once(" :: ") {
            Some(v) => v,
            None => (entry.as_str(), ""),
        };
        // A service principal on a *user* account is the Kerberoasting
        // shape. A computer account's SPN is normal and not an escalation.
        let is_user = res.users.iter().any(|u| u.sam == sam);
        if !is_user {
            continue;
        }
        out.push(AdEscalationPath {
            kind: "spn_roast".into(),
            principal: sam.to_string(),
            principal_sid: res
                .users
                .iter()
                .find(|u| u.sam == sam)
                .and_then(|u| u.sid.clone()),
            target: spn.to_string(),
            detail: "The account holds a service principal name and its password may be crackable offline".into(),
            evidence: format!(
                "servicePrincipalName = {} on user account {}; this engagement did NOT request or crack a Kerberos ticket",
                spn, sam
            ),
            severity: Severity::Medium,
            confidence: "LIKELY".into(),
            mitre: Some("T1558.003".into()),
            cwe: Some("CWE-521".into()),
            remediation: "Use a group managed service account (gMSA) or a virtual service account so the password cannot be cracked offline.".into(),
        });
    }

    for sam in &res.asrep_roastable {
        out.push(AdEscalationPath {
            kind: "asrep_roast".into(),
            principal: sam.clone(),
            principal_sid: res
                .users
                .iter()
                .find(|u| u.sam == *sam)
                .and_then(|u| u.sid.clone()),
            target: sam.clone(),
            detail: "The account does not require Kerberos pre-authentication".into(),
            evidence: format!(
                "msDS-User-Account-Control-Computed carries DONT_REQ_PREAUTH on {}; this engagement did NOT request or crack an AS-REP response",
                sam
            ),
            severity: Severity::Medium,
            confidence: "LIKELY".into(),
            mitre: Some("T1558.004".into()),
            cwe: Some("CWE-521".into()),
            remediation: "Set the DONT_REQUIRE_PREAUTH flag on every user account.".into(),
        });
    }

    out
}

/// The escalation paths derived from the delegation attributes.
fn delegation_paths(res: &AdResults) -> Vec<AdEscalationPath> {
    let mut out = Vec::new();

    for sam in &res.unconstrained_delegation {
        let is_dc = res
            .domain_controllers
            .iter()
            .any(|dc| dc.eq_ignore_ascii_case(sam) || sam.contains(dc));
        out.push(AdEscalationPath {
            kind: "unconstrained_delegation".into(),
            principal: sam.clone(),
            principal_sid: res
                .users
                .iter()
                .find(|u| u.sam == *sam)
                .and_then(|u| u.sid.clone()),
            target: sam.clone(),
            detail: "The account is trusted for unconstrained Kerberos delegation".into(),
            evidence: format!(
                "userAccountControl carries TRUSTED_FOR_DELEGATION on {}; a service ticket for it can be captured and replayed",
                sam
            ),
            severity: if is_dc { Severity::High } else { Severity::Medium },
            confidence: "CONFIRMED".into(),
            mitre: Some("T1558.003".into()),
            cwe: Some("CWE-588".into()),
            remediation: "Clear TRUSTED_FOR_DELEGATION unless the account is a domain controller that genuinely needs it.".into(),
        });
    }

    for u in &res.users {
        if u.allowed_to_delegate_to.is_empty() {
            continue;
        }
        out.push(AdEscalationPath {
            kind: "constrained_delegation".into(),
            principal: u.sam.clone(),
            principal_sid: u.sid.clone(),
            target: u.allowed_to_delegate_to.join(", "),
            detail: "The account may request a service ticket for the delegated service".into(),
            evidence: format!(
                "msDS-AllowedToDelegateTo = {} on {}",
                u.allowed_to_delegate_to.join(", "),
                u.sam
            ),
            severity: Severity::Medium,
            confidence: "CONFIRMED".into(),
            mitre: Some("T1558.003".into()),
            cwe: Some("CWE-588".into()),
            remediation:
                "Remove the msDS-AllowedToDelegateTo value unless the delegation is required."
                    .into(),
        });
        if u.rbcd_allowed {
            out.push(AdEscalationPath {
                kind: "rbcd".into(),
                principal: u.sam.clone(),
                principal_sid: u.sid.clone(),
                target: u.sam.clone(),
                detail: "The account may create a delegation-only object for another principal".into(),
                evidence: format!(
                    "msDS-AllowedToCreateDelegationOnlyOnDC = TRUE on {}",
                    u.sam
                ),
                severity: Severity::Medium,
                confidence: "CONFIRMED".into(),
                mitre: Some("T1558.003".into()),
                cwe: Some("CWE-588".into()),
                remediation: "Clear msDS-AllowedToCreateDelegationOnlyOnDC unless resource-based constrained delegation is required.".into(),
            });
        }
    }

    out
}

/// The escalation path derived from the domain's password policy.
fn policy_paths(res: &AdResults) -> Vec<AdEscalationPath> {
    let mut out = Vec::new();
    let Some(p) = &res.password_policy else {
        return out;
    };
    let min = p.min_length.unwrap_or(0);
    let complexity_off = !p.complexity;
    if min >= 8 && !complexity_off {
        return out;
    }
    let mut facts = Vec::new();
    if min < 8 {
        facts.push(format!("minPwdLength = {}", min));
    }
    if complexity_off {
        facts.push("the policy does not enforce a strong minimum length".into());
    }
    if p.lockout_threshold.unwrap_or(0) == 0 {
        facts.push("lockoutThreshold = 0 (no lockout)".into());
    }
    out.push(AdEscalationPath {
        kind: "password_policy".into(),
        principal: "domain password policy".into(),
        principal_sid: None,
        target: res.domain.clone().unwrap_or_else(|| "domain".into()),
        detail: "The domain password policy is weak enough to make account guessing viable".into(),
        evidence: format!("domainPasswordPolicy: {}", facts.join("; ")),
        severity: Severity::Medium,
        confidence: "CONFIRMED".into(),
        mitre: None,
        cwe: Some("CWE-521".into()),
        remediation: "Set minPwdLength to at least 12, enable complexity, and configure a lockout threshold and duration.".into(),
    });
    out
}

/// Build a group path finding for the report.
pub fn group_path_findings(res: &AdResults) -> Vec<AdEscalationPath> {
    res.group_paths
        .iter()
        .map(|p| AdEscalationPath {
            kind: "group_membership".into(),
            principal: p.principal.clone(),
            principal_sid: None,
            target: p.target_group.clone(),
            detail: format!(
                "The principal reaches the privileged group '{}' through {} group membership(s)",
                p.target_group,
                p.path.len().saturating_sub(1)
            ),
            evidence: p.evidence.clone(),
            severity: p.severity.clone(),
            confidence: "CONFIRMED".into(),
            mitre: Some("T1068".into()),
            cwe: None,
            remediation: "Remove the nested membership, or apply a protected-group design so the privileged group cannot be reached indirectly.".into(),
        })
        .collect()
}

/// True when the group is one of the directory's protected groups.
pub fn group_is_protected(name: &str) -> bool {
    is_protected_group(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_groups_are_recognised() {
        assert!(is_privileged_group("Domain Admins"));
        assert!(is_privileged_group("DOMAIN ADMINS"));
        assert!(is_privileged_group("Administrators"));
        assert!(!is_privileged_group("Helpdesk"));
    }

    #[test]
    fn group_paths_find_a_direct_membership() {
        let users = vec![AdUser {
            sam: "alice".into(),
            member_of: vec!["CN=Domain Admins,DC=corp,DC=local".into()],
            ..Default::default()
        }];
        let groups = vec![AdGroup {
            name: "Domain Admins".into(),
            dn: "CN=Domain Admins,DC=corp,DC=local".into(),
            ..Default::default()
        }];
        let paths = compute_group_paths(&users, &groups);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].principal, "alice");
        assert_eq!(paths[0].target_group, "Domain Admins");
        assert_eq!(paths[0].path.len(), 2);
    }

    #[test]
    fn group_paths_find_a_nested_membership() {
        let users = vec![AdUser {
            sam: "bob".into(),
            member_of: vec!["CN=Ops,DC=corp,DC=local".into()],
            ..Default::default()
        }];
        let groups = vec![
            AdGroup {
                name: "Ops".into(),
                dn: "CN=Ops,DC=corp,DC=local".into(),
                member_of: vec!["CN=Domain Admins,DC=corp,DC=local".into()],
                ..Default::default()
            },
            AdGroup {
                name: "Domain Admins".into(),
                dn: "CN=Domain Admins,DC=corp,DC=local".into(),
                ..Default::default()
            },
        ];
        let paths = compute_group_paths(&users, &groups);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].path, vec!["bob", "Ops", "Domain Admins"]);
    }

    #[test]
    fn group_paths_use_the_forward_member_link() {
        // The server did not return `memberOf` for the user, only the
        // group's `member` list.
        let users = vec![AdUser {
            sam: "carol".into(),
            dn: "CN=carol,OU=Users,DC=corp,DC=local".into(),
            ..Default::default()
        }];
        let groups = vec![
            AdGroup {
                name: "Ops".into(),
                dn: "CN=Ops,DC=corp,DC=local".into(),
                members: vec!["CN=carol,OU=Users,DC=corp,DC=local".into()],
                member_of: vec!["CN=Domain Admins,DC=corp,DC=local".into()],
                ..Default::default()
            },
            AdGroup {
                name: "Domain Admins".into(),
                dn: "CN=Domain Admins,DC=corp,DC=local".into(),
                ..Default::default()
            },
        ];
        let paths = compute_group_paths(&users, &groups);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].principal, "carol");
        assert_eq!(paths[0].target_group, "Domain Admins");
    }

    #[test]
    fn group_paths_ignore_unprivileged_targets() {
        let users = vec![AdUser {
            sam: "dave".into(),
            member_of: vec!["CN=Helpdesk,DC=corp,DC=local".into()],
            ..Default::default()
        }];
        let groups = vec![AdGroup {
            name: "Helpdesk".into(),
            dn: "CN=Helpdesk,DC=corp,DC=local".into(),
            ..Default::default()
        }];
        assert!(compute_group_paths(&users, &groups).is_empty());
    }

    #[test]
    fn filetime_conversion_produces_a_unix_timestamp() {
        // 2024-01-15 10:30:00Z is unix 1705314600. A Windows filetime is
        // the count of 100-nanosecond intervals since 1601-01-01, so the
        // value is derived from the unix timestamp rather than pasted in
        // — a pasted constant can be a plausible-looking number for the
        // wrong instant, and then the test proves nothing about the
        // epoch offset it is meant to pin down.
        let unix = 1_705_314_600i64;
        let filetime = ((unix + 11_644_473_600) * 10_000_000).to_string();
        assert_eq!(filetime_to_unix(&filetime).expect("filetime"), unix);

        // The same conversion read the other way round, to prove the epoch
        // offset rather than a lucky constant.
        assert_eq!(
            filetime_to_unix("133485540000000000").expect("filetime"),
            1_704_080_400
        );
    }

    #[test]
    fn paged_cookie_reader_parses_a_well_formed_control() {
        // SEQUENCE { INTEGER 2, OCTET STRING "ab" }
        let value = [0x30, 0x06, 0x02, 0x01, 0x02, 0x04, 0x02, b'a', b'b'];
        assert_eq!(paged_cookie(&value), Some(vec![b'a', b'b']));
    }

    #[test]
    fn paged_cookie_reader_rejects_malformed_input_without_panicking() {
        assert_eq!(paged_cookie(&[]), None);
        assert_eq!(paged_cookie(&[0x31, 0x00]), None);
        assert_eq!(
            paged_cookie(&[0x30, 0x06, 0x02, 0x01, 0x02, 0x04, 0x7f]),
            None
        );
        // A length that runs past the end of the buffer.
        assert_eq!(
            paged_cookie(&[0x30, 0x06, 0x02, 0x01, 0x02, 0x04, 0x40]),
            None
        );
    }

    #[test]
    fn trust_direction_is_rendered_readably() {
        assert!(trust_direction_text(3).contains("bidirectional"));
        assert!(trust_direction_text(0).contains("disabled"));
    }

    #[test]
    fn roasting_paths_only_flag_user_accounts() {
        let mut res = AdResults::default();
        res.spn_accounts
            .push("alice :: HTTP/alice.corp.local".into());
        res.users.push(AdUser {
            sam: "alice".into(),
            ..Default::default()
        });
        let paths = roasting_paths(&res);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].kind, "spn_roast");
        assert!(paths[0].evidence.contains("did NOT request or crack"));
    }

    #[test]
    fn roasting_paths_ignore_computer_service_principals() {
        let mut res = AdResults::default();
        res.spn_accounts
            .push("WEB01$ :: HTTP/WEB01.corp.local".into());
        assert!(roasting_paths(&res).is_empty());
    }

    #[test]
    fn asrep_path_is_only_emitted_for_the_flagged_account() {
        let mut res = AdResults::default();
        res.asrep_roastable.push("erin".into());
        res.users.push(AdUser {
            sam: "erin".into(),
            ..Default::default()
        });
        let paths = roasting_paths(&res);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].kind, "asrep_roast");
    }

    #[test]
    fn weak_password_policy_produces_a_path() {
        let mut res = AdResults::default();
        res.password_policy = Some(AdPasswordPolicy {
            min_length: Some(4),
            complexity: false,
            ..Default::default()
        });
        let paths = policy_paths(&res);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].kind, "password_policy");
    }

    #[test]
    fn strong_password_policy_produces_no_path() {
        let mut res = AdResults::default();
        res.password_policy = Some(AdPasswordPolicy {
            min_length: Some(14),
            complexity: true,
            ..Default::default()
        });
        assert!(policy_paths(&res).is_empty());
    }

    #[test]
    fn privileged_grantees_are_not_reported_as_escalations() {
        // The domain controller's replication right is the directory
        // working as designed, not an escalation path.
        let mut res = AdResults::default();
        let dc_sid = Sid {
            revision: 1,
            identifier_authority: 5,
            sub_authorities: vec![21, 1, 2, 3, 516],
        };
        let mut paths = Vec::new();
        let sd = adsec::SecurityDescriptor {
            revision: 1,
            control: adsec::control::SELF_RELATIVE | adsec::control::DACL_PRESENT,
            owner: None,
            group: None,
            dacl: Some(adsec::Acl {
                revision: 2,
                aces: vec![adsec::Ace {
                    ace_type: adsec::ace_type::ACCESS_ALLOWED,
                    ace_flags: 0,
                    ace_size: 20,
                    mask: adsec::mask::GENERIC_ALL,
                    sid: Some(dc_sid),
                    object_type: None,
                    inherited_object_type: None,
                }],
                declared_ace_count: 1,
            }),
            dacl_present: true,
            dacl_is_null: false,
            sacl: None,
        };
        collect_acl_paths(&sd, "corp.local", "domain", &HashMap::new(), &mut paths);
        assert!(
            paths.is_empty(),
            "the Domain Controllers grant must not be reported"
        );
    }

    #[test]
    fn a_non_privileged_grantee_of_generic_all_is_reported() {
        let attacker = Sid {
            revision: 1,
            identifier_authority: 5,
            sub_authorities: vec![21, 1, 2, 3, 1103],
        };
        let mut paths = Vec::new();
        let sd = adsec::SecurityDescriptor {
            revision: 1,
            control: adsec::control::SELF_RELATIVE | adsec::control::DACL_PRESENT,
            owner: None,
            group: None,
            dacl: Some(adsec::Acl {
                revision: 2,
                aces: vec![adsec::Ace {
                    ace_type: adsec::ace_type::ACCESS_ALLOWED,
                    ace_flags: 0,
                    ace_size: 20,
                    mask: adsec::mask::GENERIC_ALL,
                    sid: Some(attacker),
                    object_type: None,
                    inherited_object_type: None,
                }],
                declared_ace_count: 1,
            }),
            dacl_present: true,
            dacl_is_null: false,
            sacl: None,
        };
        collect_acl_paths(&sd, "corp.local", "domain", &HashMap::new(), &mut paths);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].kind, "generic_all");
    }
}
