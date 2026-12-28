//! Dial-time scope gate.
//!
//! Ported from ARTEX's `intercept/target_gate.go`, `target_dial.go` and
//! `target_redirect.go`. ARTEX enforces the authorised scope **at dial time**:
//! every request the platform makes to a target passes through a gate that
//! decides whether the destination is inside the task's declared scope, and
//! every redirect hop is re-checked against the same gate so an in-scope host
//! cannot bounce the scanner to an unrelated third party.
//!
//! Night Crawler has the same exposure: the red-team suites follow
//! `Location:` headers, links found in page bodies and API responses. Without
//! a gate, one redirect is enough to leave the authorised perimeter.
//!
//! The gate is deliberately *host-based* rather than path-based: the doctrine
//! authorises "the target, its subdomains and its own registrable domain", and
//! nothing finer-grained is meaningful for a scanner that probes paths.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::{Arc, Mutex};

/// Why an authorised root is present. A discovered host is not a grant: only
/// the operator's target and an operator-approved pivot can widen egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeGrantBasis {
    Target,
    OperatorPivot,
    OperatorAdditional,
}

/// One operator-authorised egress root and why it exists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeGrant {
    pub host: String,
    pub basis: ScopeGrantBasis,
}

/// Why a URL was refused by the scope gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeViolation {
    /// The URL could not be parsed as an absolute URL.
    UnparsableUrl { url: String },
    /// The URL's host is not inside the authorised scope.
    OutOfScopeUrl { url: String, reason: String },
    /// A redirect pointed outside the authorised scope and was not followed.
    OutOfScopeRedirect { from: String, to: String },
}

impl fmt::Display for ScopeViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScopeViolation::UnparsableUrl { url } => {
                write!(f, "scope: cannot parse URL {url}")
            }
            ScopeViolation::OutOfScopeUrl { url, reason } => {
                write!(f, "scope: refusing {url} — {reason}")
            }
            ScopeViolation::OutOfScopeRedirect { from, to } => {
                write!(f, "scope: refusing redirect {from} -> {to} (out of scope)")
            }
        }
    }
}

impl std::error::Error for ScopeViolation {}

/// The authorised scope of an engagement.
///
/// `roots` holds the authorised hosts: the registrable domain for a domain
/// target, or the literal IP for an IP target. A host is in scope when it
/// equals a root or is a subdomain of a domain root.
#[derive(Debug, Clone)]
pub struct ScopePolicy {
    /// The operator-supplied target, verbatim (for reporting).
    pub target_input: String,
    /// `ip` or `domain`.
    pub target_kind: String,
    /// Authorised hosts: registrable domain(s) and/or IP literal(s).
    pub roots: Vec<String>,
    /// Why those roots are authorised. Discovery never adds to this list.
    grants: Vec<ScopeGrant>,
    /// When false, hosts that are *not* the target's own registrable domain
    /// are refused even when they were discovered during recon.
    pub allow_pivot: bool,
    /// Denials observed so far, for the report's "scope enforcement" evidence.
    denials: Arc<Mutex<Vec<String>>>,
}

impl ScopePolicy {
    /// Build the policy for a target.
    ///
    /// * A domain target authorises its registrable domain — every
    ///   subdomain of it, and nothing else.
    /// * An IP target authorises that IP literal. When `allow_pivot` is set,
    ///   the IP's reverse-DNS / inferred domain is added as a domain root so
    ///   the engine may work on the host's own name (doctrine §1).
    pub fn for_target(input: &str, input_kind: &str, allow_pivot: bool) -> Self {
        let input = input
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        let input = input.trim_end_matches('/');
        // The scope root is the **host**, never `host:port`. A URL parser
        // hands back the bare host, so a root of `127.0.0.1:8766` would
        // never match the host `127.0.0.1` — every request would be
        // refused, including the ones against the operator's own target.
        let (host, _port) = crate::util::split_host_port(input);
        // An IPv6 literal may arrive bracketed (`[2001:db8::1]`). The
        // brackets are URL syntax — the scope root must be the bare address
        // so it matches the host a URL parser hands back.
        let input = host.trim_start_matches('[').trim_end_matches(']');
        let mut roots: Vec<String> = Vec::new();

        if input_kind == "ip" || input.parse::<std::net::IpAddr>().is_ok() {
            roots.push(input.to_ascii_lowercase());
        } else {
            let reg = crate::util::registrable_domain(input);
            if !reg.is_empty() {
                roots.push(reg);
            }
        }

        Self {
            target_input: input.to_string(),
            target_kind: input_kind.to_string(),
            grants: roots
                .iter()
                .map(|host| ScopeGrant {
                    host: host.clone(),
                    basis: ScopeGrantBasis::Target,
                })
                .collect(),
            roots,
            allow_pivot,
            denials: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Build a policy from a resolved [`crate::types::TargetInfo`].
    ///
    /// For a domain target this is exactly [`ScopePolicy::for_target`]. For
    /// an IP target whose hostname or inferred domain was resolved, that
    /// name is authorised as an *additional* root so the engine may work on
    /// the host's own name (doctrine §1: breadth first, map the surfaces).
    /// It never widens to an unrelated registrable domain: only the exact
    /// resolved hostname (or the already-registrable inferred domain) is
    /// added.
    pub fn for_target_info(target: &crate::types::TargetInfo, allow_pivot: bool) -> Self {
        let mut p = Self::for_target(&target.input, &target.input_kind, allow_pivot);
        if allow_pivot {
            if let Some(h) = &target.hostname {
                p.approve_host_pivot(h);
            }
            if let Some(d) = &target.inferred_domain {
                p.approve_host_pivot(d);
            }
        }
        p
    }

    /// Add a host approved by the operator's pivot decision. This is the
    /// only path that may widen the initial target's egress.
    fn approve_host_pivot(&mut self, host: &str) {
        let h = host
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if h.is_empty() {
            return;
        }
        let reg = crate::util::registrable_domain(&h);
        let candidate = if h == reg { reg } else { h.clone() };
        if !self.roots.contains(&candidate) {
            self.roots.push(candidate.clone());
            self.grants.push(ScopeGrant {
                host: candidate,
                basis: ScopeGrantBasis::OperatorPivot,
            });
        }
    }

    /// Explicitly add a host on an operator's instruction. Agent-observed
    /// hosts must go through `request_discovered_host`, which never calls
    /// this method and therefore cannot mint an egress grant.
    #[allow(dead_code)]
    pub fn approve_host_by_operator(&mut self, host: &str) {
        let before = self.roots.len();
        self.approve_host_pivot(host);
        if self.roots.len() > before {
            if let Some(grant) = self.grants.last_mut() {
                grant.basis = ScopeGrantBasis::OperatorAdditional;
            }
        }
    }

    /// Check a host discovered during recon. Discovery is evidence, not
    /// authorisation: an unapproved host is refused and no root is added.
    pub fn request_discovered_host(&self, host: &str) -> Result<(), ScopeViolation> {
        if self.allows_host(host) {
            return Ok(());
        }
        let v = ScopeViolation::OutOfScopeUrl {
            url: host.to_string(),
            reason: format!(
                "host '{}' was discovered during recon but has no operator-approved egress grant",
                host
            ),
        };
        self.record_denial(v.to_string());
        Err(v)
    }

    /// The authorised roots, for the report.
    pub fn roots(&self) -> &[String] {
        &self.roots
    }

    /// Why every authorised root exists.
    pub fn grants(&self) -> &[ScopeGrant] {
        &self.grants
    }

    /// Denials recorded so far.
    pub fn denials(&self) -> Vec<String> {
        self.denials.lock().map(|d| d.clone()).unwrap_or_default()
    }

    fn record_denial(&self, msg: String) {
        if let Ok(mut d) = self.denials.lock() {
            if !d.contains(&msg) {
                d.push(msg);
            }
        }
    }

    /// Is this host inside the authorised scope?
    pub fn allows_host(&self, host: &str) -> bool {
        let h = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if h.is_empty() {
            return false;
        }
        let h = h.to_ascii_lowercase();
        // An IPv4/IPv6 literal is only in scope when it was the target (or an
        // explicitly allowed host).
        if h.parse::<std::net::IpAddr>().is_ok() {
            return self.roots.iter().any(|r| r == &h);
        }
        self.roots.iter().any(|root| {
            if root.parse::<std::net::IpAddr>().is_ok() {
                false
            } else {
                h == *root || h.ends_with(&format!(".{}", root))
            }
        })
    }

    /// Is this absolute URL inside the authorised scope?
    pub fn allows_url(&self, url: &str) -> bool {
        match reqwest::Url::parse(url) {
            Ok(u) => self.allows_host(u.host_str().unwrap_or("")),
            Err(_) => false,
        }
    }

    /// Check a URL, recording a denial when it is out of scope.
    pub fn check_url(&self, url: &str) -> Result<(), ScopeViolation> {
        let parsed = match reqwest::Url::parse(url) {
            Ok(u) => u,
            Err(_) => {
                let v = ScopeViolation::UnparsableUrl {
                    url: url.to_string(),
                };
                self.record_denial(v.to_string());
                return Err(v);
            }
        };
        let host = parsed.host_str().unwrap_or("").to_string();
        if self.allows_host(&host) {
            return Ok(());
        }
        let reason = if self.roots.is_empty() {
            "no authorised scope was established for this target".to_string()
        } else {
            format!(
                "host '{host}' is not the target or a subdomain of {}",
                self.roots.join(", ")
            )
        };
        let v = ScopeViolation::OutOfScopeUrl {
            url: url.to_string(),
            reason: reason.clone(),
        };
        self.record_denial(v.to_string());
        Err(v)
    }

    /// Re-check a redirect hop. A redirect that leaves the scope is refused
    /// and recorded — the scan continues, it does not follow the redirect.
    pub fn check_redirect(&self, from: &str, to: &str) -> Result<(), ScopeViolation> {
        if self.allows_url(to) {
            return Ok(());
        }
        let v = ScopeViolation::OutOfScopeRedirect {
            from: from.to_string(),
            to: to.to_string(),
        };
        self.record_denial(v.to_string());
        Err(v)
    }

    /// The maximum number of redirect hops that are followed.
    ///
    /// `reqwest`'s custom policy does **not** apply the default loop
    /// protection, so the hop count is enforced here explicitly.
    pub const MAX_REDIRECT_HOPS: usize = 3;

    /// A `reqwest` redirect policy that re-checks every hop against this
    /// scope. Out-of-scope hops are *stopped*, not followed.
    ///
    /// The hop limit is enforced here as well, because a custom policy
    /// replaces — rather than extends — `reqwest`'s default loop
    /// protection.
    pub fn redirect_policy(self: &Arc<Self>) -> reqwest::redirect::Policy {
        let scope = Arc::clone(self);
        reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= Self::MAX_REDIRECT_HOPS {
                return attempt.stop();
            }
            let target = attempt.url();
            match scope.check_redirect("", target.as_str()) {
                Ok(()) => attempt.follow(),
                Err(_) => attempt.stop(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_target_authorises_subdomains() {
        let s = ScopePolicy::for_target("www.example.com", "domain", false);
        assert!(s.allows_host("example.com"));
        assert!(s.allows_host("api.example.com"));
        assert!(s.allows_host("www.example.com"));
        assert!(!s.allows_host("evil.com"));
        assert!(!s.allows_host("example.com.evil.com"));
        assert!(!s.allows_host("notexample.com"));
    }

    #[test]
    fn ip_target_authorises_only_that_ip() {
        let s = ScopePolicy::for_target("192.0.2.10", "ip", false);
        assert!(s.allows_host("192.0.2.10"));
        assert!(!s.allows_host("192.0.2.11"));
        assert!(!s.allows_host("example.com"));
    }

    #[test]
    fn out_of_scope_url_is_refused_and_recorded() {
        let s = ScopePolicy::for_target("example.com", "domain", false);
        let e = s.check_url("https://elsewhere.test/x").unwrap_err();
        assert!(matches!(e, ScopeViolation::OutOfScopeUrl { .. }));
        assert_eq!(s.denials().len(), 1);
    }

    #[test]
    fn in_scope_url_passes() {
        let s = ScopePolicy::for_target("example.com", "domain", false);
        assert!(s.check_url("https://api.example.com/v1/x?y=1").is_ok());
        assert!(s.denials().is_empty());
    }

    #[test]
    fn redirect_out_of_scope_is_refused() {
        let s = ScopePolicy::for_target("example.com", "domain", false);
        let e = s
            .check_redirect("https://example.com/", "https://tracker.evil.test/pixel")
            .unwrap_err();
        assert!(matches!(e, ScopeViolation::OutOfScopeRedirect { .. }));
    }

    #[test]
    fn redirect_inside_scope_is_followed() {
        let s = ScopePolicy::for_target("example.com", "domain", false);
        assert!(s
            .check_redirect("https://example.com/", "https://www.example.com/home")
            .is_ok());
    }

    #[test]
    fn ip_target_with_resolved_hostname_authorises_only_that_host() {
        let t = crate::types::TargetInfo {
            input_kind: "ip".into(),
            input: "192.0.2.10".into(),
            ip: Some("192.0.2.10".parse().unwrap()),
            hostname: Some("host.example.com".into()),
            reverse_dns: None,
            inferred_domain: Some("example.com".into()),
            alive: true,
            liveness_method: "tcp".into(),
            rtt_ms: None,
            ptr_domains: vec![],
            cert_domains: vec![],
            ttl_guess_os: None,
            ttl_value: None,
            traceroute: vec![],
            geo: None,
            open_ports: vec![],
            mac_address: None,
        };
        let s = ScopePolicy::for_target_info(&t, true);
        assert!(s.allows_host("192.0.2.10"));
        assert!(s.allows_host("host.example.com"));
        assert!(s.allows_host("example.com"));
        assert!(!s.allows_host("evil.com"));
    }

    #[test]
    fn unparsable_url_is_refused() {
        let s = ScopePolicy::for_target("example.com", "domain", false);
        let e = s.check_url("not a url").unwrap_err();
        assert!(matches!(e, ScopeViolation::UnparsableUrl { .. }));
    }
}

#[cfg(test)]
mod operator_grant_tests {
    use super::*;

    #[test]
    fn discovery_cannot_widen_egress() {
        let mut policy = ScopePolicy::for_target("192.0.2.10", "ip", false);
        let before = policy.roots().to_vec();
        let error = policy
            .request_discovered_host("attacker.example")
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("no operator-approved egress grant"));
        assert_eq!(policy.roots(), &before);
        assert_eq!(policy.grants().len(), 1);
        assert_eq!(policy.grants()[0].basis, ScopeGrantBasis::Target);
    }

    #[test]
    fn an_operator_pivot_is_recorded_as_an_operator_grant() {
        let target = crate::types::TargetInfo {
            input_kind: "ip".into(),
            input: "192.0.2.10".into(),
            ip: Some("192.0.2.10".parse().unwrap()),
            hostname: Some("host.example".into()),
            reverse_dns: None,
            inferred_domain: None,
            alive: true,
            liveness_method: "tcp".into(),
            rtt_ms: None,
            ptr_domains: vec![],
            cert_domains: vec![],
            ttl_guess_os: None,
            ttl_value: None,
            traceroute: vec![],
            geo: None,
            open_ports: vec![],
            mac_address: None,
        };
        let policy = ScopePolicy::for_target_info(&target, true);
        assert!(policy.allows_host("host.example"));
        assert!(policy.grants().iter().any(|grant| {
            grant.host == "host.example" && grant.basis == ScopeGrantBasis::OperatorPivot
        }));
    }
}
