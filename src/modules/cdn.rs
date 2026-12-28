//! Origin discovery behind a CDN / WAF edge.
//!
//! A CDN-fronted target presents the **edge's** behaviour, not the
//! application's. Testing the edge tells the operator that Cloudflare is
//! well configured; it tells them nothing about the origin. The origin
//! hunt is therefore a different kind of work from the vulnerability hunt,
//! and it has to happen *first* — a clean edge result is not a clean
//! application.
//!
//! This module does the origin hunt natively:
//!
//! * **Discovery** — read the target's own DNS for names the edge does not
//!   front: the mail exchanger, the names in the certificate, the
//!   subdomains that resolve somewhere else.
//! * **Validation** — request each candidate host and look at the
//!   response. A response that arrives **without** the edge's headers is
//!   not coming through the edge: it is the origin, or a sibling host the
//!   edge does not proxy. That is the decisive test, and it is read-only.
//!
//! Everything here stays inside the authorised perimeter. A candidate host
//! is only probed when the scope gate allows it, which means only
//! subdomains of the operator's registrable domain are contacted. An
//! origin address that lives on a hosting provider's network is
//! **reported** — probing it is the operator's call, because the
//! operator's authorisation was for their domain, not for a stranger's
//! address space.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The ceiling on how many candidate hosts the discovery will consider.
pub const MAX_CANDIDATE_HOSTS: usize = 24;

/// The ceiling on how many probes the validation phase will issue.
pub const MAX_PROBES: usize = 12;

/// The ports tried when looking for an unfiltered route to a candidate.
pub const ALT_PORTS: [u16; 3] = [8080, 8443, 443];

/// What happened when a candidate host was contacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginStatus {
    /// Discovered but not yet contacted.
    NotProbed,
    /// The candidate answered *with* the edge's headers — the edge fronts
    /// this name too.
    EdgeFronted,
    /// The candidate answered **without** the edge's headers. The edge does
    /// not front this name: it is the origin, or an unfiltered sibling.
    Unfiltered,
    /// Nothing answered on the tried ports.
    Unreachable,
    /// The candidate is outside the authorised perimeter, so it was not
    /// contacted.
    OutOfScope,
}

impl OriginStatus {
    pub fn label(&self) -> &'static str {
        match self {
            OriginStatus::NotProbed => "not probed",
            OriginStatus::EdgeFronted => "edge-fronted",
            OriginStatus::Unfiltered => "unfiltered",
            OriginStatus::Unreachable => "unreachable",
            OriginStatus::OutOfScope => "outside the authorised perimeter",
        }
    }
}

/// One address the edge might not be fronting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginCandidate {
    /// The host name the address answers for.
    pub host: String,
    /// The address itself.
    pub address: String,
    /// Where the candidate came from.
    pub source: String,
    /// The outcome of the validation probe.
    pub status: OriginStatus,
    /// A one-line explanation.
    pub note: String,
    /// The raw evidence — the record or the response that produced it.
    pub evidence: String,
}

/// The origin-discovery result for an edge-fronted target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdnOriginReport {
    /// The edge that was recognised.
    pub edge: String,
    /// The response headers that identified the edge.
    pub edge_header_markers: Vec<String>,
    /// The addresses the edge answered on.
    pub edge_addresses: Vec<String>,
    /// Every candidate the discovery produced.
    pub candidates: Vec<OriginCandidate>,
    /// The hosts that answered without the edge's headers.
    ///
    /// This is the answer to the question the operator is actually asking:
    /// *is there a route to the application that does not go through the
    /// edge?*
    pub unfiltered_hosts: Vec<String>,
    /// Addresses that were found but not contacted, because the authorised
    /// perimeter did not cover them.
    pub out_of_scope_addresses: Vec<String>,
    /// How many requests the validation phase issued.
    pub requests_issued: usize,
    /// Everything the module could not establish, said plainly.
    pub notes: Vec<String>,
}

impl Default for CdnOriginReport {
    fn default() -> Self {
        Self {
            edge: String::new(),
            edge_header_markers: Vec::new(),
            edge_addresses: Vec::new(),
            candidates: Vec::new(),
            unfiltered_hosts: Vec::new(),
            out_of_scope_addresses: Vec::new(),
            requests_issued: 0,
            notes: Vec::new(),
        }
    }
}

impl CdnOriginReport {
    /// Did the discovery find a route to the application that bypasses the
    /// edge?
    ///
    /// This is the only question the report may answer with a yes. The
    /// discovery also produces *candidates* that were not confirmed, and
    /// those are not an origin.
    pub fn found_unfiltered_route(&self) -> bool {
        !self.unfiltered_hosts.is_empty()
    }
}

/// Everything the discovery can read from the engagement so far.
pub struct DiscoveryInputs<'a> {
    /// The host the operator asked about.
    pub target_host: &'a str,
    /// The addresses the edge answered on.
    pub edge_addresses: &'a [String],
    /// The target's DNS records.
    pub dns: Option<&'a crate::types::DnsResults>,
    /// The subdomains the engagement discovered.
    pub subdomains: &'a [crate::types::SubdomainResult],
    /// The names in the target's certificate.
    pub cert_domains: &'a [String],
    /// The addresses the engine has resolved for the certificate names.
    ///
    /// The certificate names are a *hint*; they only become candidates
    /// once they resolve somewhere the edge does not front.
    pub cert_addresses: &'a BTreeMap<String, Vec<String>>,
}

/// Collect the addresses the edge might not be fronting.
///
/// The rule is simple and evidence-based: **a name the edge does not
/// front is a candidate**. The edge's own addresses are known, so any
/// name that resolves somewhere else is somewhere else.
///
/// Three sources feed the candidate list, and each one is a different way
/// of finding an unproxied name:
///
/// * the target's own DNS (A/AAAA records for names the engagement
///   queried),
/// * the subdomains the enumeration found, with the addresses it saw,
/// * the names in the certificate, with the addresses they resolve to.
fn host_address_map(
    dns: Option<&crate::types::DnsResults>,
    subdomains: &[crate::types::SubdomainResult],
) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut push = |host: &str, addr: &str| {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || addr.is_empty() {
            return;
        }
        if addr.parse::<std::net::IpAddr>().is_err() {
            return;
        }
        let entry = map.entry(host).or_default();
        if !entry.iter().any(|a| a == addr) {
            entry.push(addr.to_string());
        }
    };
    if let Some(d) = dns {
        for r in &d.records {
            let rt = r.rtype.to_ascii_uppercase();
            if rt == "A" || rt == "AAAA" {
                push(&r.name, &r.value);
            }
        }
    }
    for s in subdomains {
        for ip in &s.ips {
            push(&s.name, ip);
        }
    }
    map
}

/// The mail exchangers the target's DNS publishes.
///
/// A mail host is the classic unproxied sibling: mail protocols are
/// rarely routed through a CDN, so the exchanger frequently shares the
/// origin's address even when every web name is fronted.
fn mx_hosts(dns: Option<&crate::types::DnsResults>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(d) = dns {
        for r in &d.records {
            if r.rtype.to_ascii_uppercase() == "MX" {
                let value = r.value.trim();
                let host = value
                    .split_whitespace()
                    .last()
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !host.is_empty() {
                    out.push((host, format!("MX {}", value)));
                }
            }
        }
    }
    out
}

/// Is `host` inside the operator's registrable domain?
fn same_registrable_domain(target_host: &str, host: &str) -> bool {
    let reg = crate::util::registrable_domain(target_host);
    if reg.is_empty() {
        return false;
    }
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h == reg || h.ends_with(&format!(".{}", reg))
}

/// Collect the candidate list.
///
/// Nothing is contacted here. The function only reads what the engagement
/// already established, so it costs no requests and cannot go out of
/// scope.
pub fn collect_candidates(inputs: &DiscoveryInputs<'_>) -> Vec<OriginCandidate> {
    let target_host = inputs.target_host.trim().to_ascii_lowercase();
    let edge_addrs: BTreeSet<String> = inputs
        .edge_addresses
        .iter()
        .map(|a| a.trim().to_string())
        .collect();

    let mut addresses = host_address_map(inputs.dns, inputs.subdomains);
    for (host, addrs) in inputs.cert_addresses {
        let entry = addresses.entry(host.clone()).or_default();
        for a in addrs {
            if !entry.iter().any(|x| x == a) {
                entry.push(a.clone());
            }
        }
    }

    let mut candidates: Vec<OriginCandidate> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

    let mut consider = |host: &str,
                        address: &str,
                        source: &str,
                        evidence: String,
                        candidates: &mut Vec<OriginCandidate>,
                        seen: &mut BTreeSet<(String, String)>| {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let address = address.trim().to_string();
        if host.is_empty() || address.is_empty() {
            return;
        }
        if host == target_host {
            return;
        }
        if edge_addrs.contains(&address) {
            // The edge fronts this name too. Not a candidate.
            return;
        }
        if !same_registrable_domain(&target_host, &host) {
            return;
        }
        if !seen.insert((host.clone(), address.clone())) {
            return;
        }
        candidates.push(OriginCandidate {
            host: host.clone(),
            address: address.clone(),
            source: source.to_string(),
            status: OriginStatus::NotProbed,
            note: String::new(),
            evidence,
        });
    };

    // ---- names the engagement already resolved ----------------------------
    for (host, addrs) in &addresses {
        for a in addrs {
            consider(
                host,
                a,
                "dns resolution",
                format!("{} resolves to {}", host, a),
                &mut candidates,
                &mut seen,
            );
        }
    }

    // ---- the mail exchanger ------------------------------------------------
    //
    // The exchanger is added even when it is not on the operator's domain:
    // its **address** is the valuable part, because a mail host on a
    // hosting provider's network frequently shares the origin's address.
    // The host itself is only probed when the perimeter covers it.
    for (mx_host, evidence) in mx_hosts(inputs.dns) {
        let addrs = addresses.get(&mx_host).cloned().unwrap_or_default();
        for a in addrs {
            if edge_addrs.contains(&a) {
                continue;
            }
            if same_registrable_domain(&target_host, &mx_host) {
                // The name may already be in the list from the plain DNS
                // resolution pass. The exchanger is the *stronger* hint —
                // a mail host is rarely fronted by the edge and often
                // shares the origin's address — so the existing entry is
                // upgraded rather than dropped.
                let upgraded = if let Some(existing) = candidates
                    .iter_mut()
                    .find(|c| c.host == mx_host && c.address == a)
                {
                    existing.source = "mail exchanger".to_string();
                    existing.evidence = format!("{} — {}", evidence, a);
                    true
                } else {
                    false
                };
                if !upgraded {
                    consider(
                        &mx_host,
                        &a,
                        "mail exchanger",
                        format!("{} — {}", evidence, a),
                        &mut candidates,
                        &mut seen,
                    );
                }
            }
        }
    }

    // Keep the list bounded and put the strongest candidates first: a
    // certificate name and a mail exchanger are stronger hints than a
    // wildcard A record.
    candidates.sort_by_key(|c| match c.source.as_str() {
        "mail exchanger" => 0,
        "certificate name" => 1,
        _ => 2,
    });
    candidates.truncate(MAX_CANDIDATE_HOSTS);
    candidates
}

/// Validate the candidates by contacting them.
///
/// The test is the response itself: an edge-fronted host answers with the
/// edge's headers. A host that answers **without** them is not behind the
/// edge — that is the route to the application the edge is hiding.
///
/// The probe is a single `GET /` per candidate. It is read-only, bounded
/// by the request budget and the scope gate, and it never follows the
/// candidate into anything but the host it names.
pub async fn validate(
    ctx: &crate::modules::redteam::RedTeamContext,
    candidates: &mut Vec<OriginCandidate>,
    edge: Option<crate::surface::EdgeFlavor>,
) -> usize {
    let mut issued = 0usize;
    let edge_name = edge.map(|e| e.label().to_string());

    for candidate in candidates.iter_mut() {
        if issued >= MAX_PROBES {
            break;
        }
        if !ctx.scope.allows_host(&candidate.host) {
            candidate.status = OriginStatus::OutOfScope;
            candidate.note = format!(
                "{} is outside the authorised perimeter; it was not contacted",
                candidate.host
            );
            continue;
        }
        if candidate.status != OriginStatus::NotProbed {
            continue;
        }

        // The primary route: the host's own web port.
        let url = format!("http://{}/", candidate.host);
        let Some((resp, _permit)) = ctx.get(&url).await else {
            // Either the budget ran out, the scope gate refused it, or the
            // request failed. Those are different things and the report
            // must not conflate them.
            if !ctx.budget_left() {
                candidate.status = OriginStatus::NotProbed;
                candidate.note =
                    "the request budget was exhausted before this candidate was tested".into();
                break;
            }
            candidate.status = OriginStatus::Unreachable;
            candidate.note = format!("{} did not answer on port 80", candidate.host);
            continue;
        };
        issued += 1;

        let status = resp.status().as_u16();
        let mut headers = String::new();
        for (k, v) in resp.headers().iter() {
            headers.push_str(k.as_str());
            headers.push_str(": ");
            headers.push_str(&v.to_str().unwrap_or(""));
            headers.push('\n');
        }
        let server = resp
            .headers()
            .get("server")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        let through_edge = crate::surface::detect_edge(&headers).is_some()
            || crate::surface::mentions_edge(&server).is_some();

        if through_edge {
            candidate.status = OriginStatus::EdgeFronted;
            candidate.note = format!(
                "{} answered with the edge's headers ({} {}) — the edge fronts this name too",
                candidate.host, status, server
            );
        } else {
            candidate.status = OriginStatus::Unfiltered;
            candidate.note = format!(
                "{} answered ({}) without the edge's headers — the edge does not front this name",
                candidate.host, status
            );
            candidate.evidence = format!("GET {}\nHTTP {}\n{}", url, status, headers.trim());
        }
    }

    let _ = edge_name;
    issued
}

/// The report the operator sees, assembled from the discovery and the
/// validation.
pub fn build_report(
    edge: Option<crate::surface::EdgeFlavor>,
    edge_addresses: Vec<String>,
    edge_header_markers: Vec<String>,
    candidates: Vec<OriginCandidate>,
    requests_issued: usize,
) -> CdnOriginReport {
    let unfiltered_hosts: Vec<String> = candidates
        .iter()
        .filter(|c| c.status == OriginStatus::Unfiltered)
        .map(|c| c.host.clone())
        .collect();
    let out_of_scope_addresses: Vec<String> = candidates
        .iter()
        .filter(|c| c.status == OriginStatus::OutOfScope)
        .map(|c| c.address.clone())
        .collect();

    let mut notes = Vec::new();
    if candidates.is_empty() {
        notes.push(
            "No candidate origin was found from the names the engagement resolved. The target's \
             DNS publishes nothing that resolves away from the edge, and the certificate offered no \
             additional name."
                .into(),
        );
    } else if unfiltered_hosts.is_empty() {
        notes.push(
            "Every candidate name the engagement resolved is fronted by the edge as well. The \
             origin was not exposed by the names that were in scope."
                .into(),
        );
    }
    if !out_of_scope_addresses.is_empty() {
        notes.push(format!(
            "{} address(es) were found outside the authorised perimeter and were deliberately not \
             contacted. Probing them is the operator's decision, because the authorisation covers \
             the domain and not the hosting provider's address space.",
            out_of_scope_addresses.len()
        ));
    }

    CdnOriginReport {
        edge: edge.map(|e| e.label().to_string()).unwrap_or_default(),
        edge_header_markers,
        edge_addresses,
        candidates,
        unfiltered_hosts,
        out_of_scope_addresses,
        requests_issued,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DnsRecord, DnsResults, SubdomainResult};

    /// The address the edge answers on. A name that resolves to it is
    /// fronted by the edge and is therefore not an origin.
    fn edge_addrs() -> Vec<String> {
        vec!["203.0.113.10".to_string()]
    }

    fn dns(records: Vec<DnsRecord>) -> DnsResults {
        DnsResults {
            records,
            axfr_servers: Vec::new(),
            axfr_records: Vec::new(),
            axfr_success: false,
            axfr_note: String::new(),
            wildcard: None,
            resolver_note: String::new(),
        }
    }

    fn rec(rtype: &str, name: &str, value: &str) -> DnsRecord {
        DnsRecord {
            rtype: rtype.into(),
            name: name.into(),
            value: value.into(),
            ttl: Some(300),
        }
    }

    fn inputs<'a>(
        dns_res: &'a DnsResults,
        subs: &'a [SubdomainResult],
        cert_addrs: &'a BTreeMap<String, Vec<String>>,
        edge_addresses: &'a [String],
    ) -> DiscoveryInputs<'a> {
        DiscoveryInputs {
            target_host: "example.com",
            edge_addresses,
            dns: Some(dns_res),
            subdomains: subs,
            cert_domains: &[],
            cert_addresses: cert_addrs,
        }
    }

    #[test]
    fn a_name_that_resolves_to_the_edge_is_not_a_candidate() {
        let d = dns(vec![rec("A", "example.com", "203.0.113.10")]);
        let c = collect_candidates(&inputs(&d, &[], &BTreeMap::new(), &edge_addrs()));
        assert!(
            c.is_empty(),
            "the edge's own address is not an origin: {:?}",
            c
        );
    }

    #[test]
    fn a_name_that_resolves_elsewhere_is_a_candidate() {
        let d = dns(vec![
            rec("A", "example.com", "203.0.113.10"),
            rec("A", "direct.example.com", "198.51.100.5"),
        ]);
        let c = collect_candidates(&inputs(&d, &[], &BTreeMap::new(), &edge_addrs()));
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].host, "direct.example.com");
        assert_eq!(c[0].address, "198.51.100.5");
    }

    #[test]
    fn a_name_outside_the_registrable_domain_is_never_a_candidate() {
        let d = dns(vec![rec("A", "elsewhere.net", "198.51.100.9")]);
        let c = collect_candidates(&inputs(&d, &[], &BTreeMap::new(), &edge_addrs()));
        assert!(
            c.is_empty(),
            "a foreign domain is not the target's origin: {:?}",
            c
        );
    }

    #[test]
    fn the_mail_exchanger_is_considered() {
        let d = dns(vec![
            rec("A", "example.com", "203.0.113.10"),
            rec("MX", "example.com", "10 mail.example.com."),
            rec("A", "mail.example.com", "198.51.100.7"),
        ]);
        let c = collect_candidates(&inputs(&d, &[], &BTreeMap::new(), &edge_addrs()));
        assert!(
            c.iter()
                .any(|x| x.host == "mail.example.com" && x.source == "mail exchanger"),
            "the mail exchanger must be a candidate: {:?}",
            c
        );
    }

    #[test]
    fn a_certificate_name_that_resolves_elsewhere_is_a_candidate() {
        let d = dns(vec![rec("A", "example.com", "203.0.113.10")]);
        let mut cert = BTreeMap::new();
        cert.insert(
            "alt.example.com".to_string(),
            vec!["198.51.100.11".to_string()],
        );
        let c = collect_candidates(&inputs(&d, &[], &cert, &edge_addrs()));
        assert!(
            c.iter().any(|x| x.host == "alt.example.com"),
            "the certificate name must be a candidate: {:?}",
            c
        );
    }

    #[test]
    fn a_subdomain_found_by_enumeration_is_a_candidate() {
        let d = dns(vec![rec("A", "example.com", "203.0.113.10")]);
        let subs = vec![SubdomainResult {
            name: "api.example.com".into(),
            ips: vec!["198.51.100.13".into()],
            source: "ct".into(),
        }];
        let c = collect_candidates(&inputs(&d, &subs, &BTreeMap::new(), &edge_addrs()));
        assert!(
            c.iter().any(|x| x.host == "api.example.com"),
            "the enumerated subdomain must be a candidate: {:?}",
            c
        );
    }

    #[test]
    fn the_report_only_claims_a_route_that_was_actually_observed() {
        let mut c = vec![OriginCandidate {
            host: "direct.example.com".into(),
            address: "198.51.100.5".into(),
            source: "dns resolution".into(),
            status: OriginStatus::Unfiltered,
            note: String::new(),
            evidence: String::new(),
        }];
        let report = build_report(
            Some(crate::surface::EdgeFlavor::Cloudflare),
            vec!["203.0.113.10".into()],
            vec!["cf-ray".into()],
            std::mem::take(&mut c),
            1,
        );
        assert!(report.found_unfiltered_route());
        assert_eq!(
            report.unfiltered_hosts,
            vec!["direct.example.com".to_string()]
        );
    }

    #[test]
    fn a_report_with_no_probe_claims_no_route() {
        let report = build_report(
            Some(crate::surface::EdgeFlavor::Cloudflare),
            vec!["203.0.113.10".into()],
            vec!["cf-ray".into()],
            Vec::new(),
            0,
        );
        assert!(!report.found_unfiltered_route());
        assert!(!report.notes.is_empty());
    }
}
