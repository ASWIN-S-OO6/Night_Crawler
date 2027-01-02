use crate::agent::{self, FollowUpAction};
use crate::ai::NvClient;
use crate::config::{parse_ports, Config, ScanCfg};
use crate::graph::GraphBuilder;
use crate::modules;
use crate::modules::api_discovery::ApiDiscoveryResult;
use crate::state::{PhaseStatus, SharedState};
use crate::types::*;
use crate::util::strip_domain;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How many observed surfaces the native protocol probes may touch in
/// the fixed-phase pipeline.
///
/// The probes are one bounded read-only exchange per service, so the
/// cost per surface is small — but an unbounded sweep of a host that
/// presents forty ports would still be a long conversation with a
/// target the operator did not ask us to interrogate forty times. The
/// agent path has its own per-surface budget; this is the pipeline's
/// equivalent.
const PROBE_SURFACE_BUDGET: usize = 12;

/// Fully autonomous scan options. Everything here is a *hint*; the AI
/// decides the actual strategy at each phase when connected.
#[derive(Clone)]
pub struct Opts {
    /// None = NightCrawler decides the port strategy (or "top" without a model).
    pub ports_spec: Option<String>,
    pub wordlist_subs: Option<Vec<String>>,
    pub wordlist_dirs: Option<Vec<String>>,
    pub snmp_communities: Option<Vec<String>>,
    pub enable_ai: bool,
    pub allow_pivot: bool,
    pub output_dir: std::path::PathBuf,
    /// Red-team operation suites to execute (`sqli`, `xss`,
    /// `access_control`, `enumeration`, `injection`, `full`).
    /// Empty = the autonomous agent decides whether to run them.
    pub modules: Vec<String>,
    /// The Active Directory bind DN. `None` = anonymous bind only.
    pub ad_bind_dn: Option<String>,
    /// The Active Directory bind password.
    pub ad_password: Option<String>,
    /// Skip TLS certificate verification on an LDAPS bind. Internal CAs
    /// frequently use certificates the system store does not trust.
    pub ad_insecure_tls: bool,
    /// Explicit LDAP port for the Active Directory phase.
    ///
    /// `None` = use the port the scan actually found open (LDAPS is
    /// preferred over plain LDAP). An explicit value overrides discovery,
    /// because directories are routinely published on a non-standard port
    /// and a scan of a firewalled perimeter may never see 389 at all.
    pub ad_port: Option<u16>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            ports_spec: None,
            wordlist_subs: None,
            wordlist_dirs: None,
            snmp_communities: None,
            enable_ai: true,
            allow_pivot: true,
            output_dir: std::path::PathBuf::from("./reports"),
            modules: Vec::new(),
            ad_bind_dn: None,
            ad_password: None,
            ad_insecure_tls: false,
            ad_port: None,
        }
    }
}

/// A compact snapshot builder reused by every NightCrawler decision point.
fn slim_results_json(results: &ReconResults) -> Value {
    let mut slim = serde_json::to_value(results).unwrap_or_default();
    if let Some(obj) = slim.as_object_mut() {
        // drop bulky fields
        if let Some(snmp) = obj.get_mut("snmp") {
            if let Some(so) = snmp.as_object_mut() {
                so.insert("objects".into(), serde_json::json!([]));
            }
        }
        if let Some(whois) = obj.get_mut("whois") {
            if let Some(wo) = whois.as_object_mut() {
                wo.insert("raw".into(), serde_json::json!("(omitted)"));
            }
        }
        if let Some(netbios) = obj.get_mut("netbios") {
            if let Some(n) = netbios.as_object_mut() {
                n.insert("group".into(), serde_json::json!([]));
            }
        }
        if let Some(smb) = obj.get_mut("smb") {
            if let Some(s) = smb.as_object_mut() {
                s.insert("tools_available".into(), serde_json::json!([]));
            }
        }
        obj.insert(
            "subdirs".into(),
            serde_json::json!(results.subdirs.iter().take(80).collect::<Vec<_>>()),
        );
        // decisions shouldn't feed themselves
        obj.insert("ai_decisions".into(), serde_json::json!([]));
        obj.insert(
            "ai_report".into(),
            serde_json::json!(results.ai_report.is_some()),
        );
    }
    slim
}

fn evidence_snapshot(results: &ReconResults) -> Value {
    let subdomain_names: Vec<String> = results.subdomains.iter().map(|s| s.name.clone()).collect();
    let web_roots: Vec<String> = results
        .http
        .iter()
        .map(|h| h.url.trim_end_matches('/').to_string())
        .collect();
    serde_json::json!({
        "target": {
            "input": results.target.input,
            "kind": results.target.input_kind,
            "ip": results.target.ip.map(|i| i.to_string()),
            "hostname": results.target.hostname,
            "ptr": results.target.reverse_dns,
            "inferred_domain": results.target.inferred_domain,
            "cert_domains": results.target.cert_domains,
        },
        "alive": results.target.alive,
        "open_ports": results.ports.iter().map(|p| serde_json::json!({
            "port": p.port, "service": p.service,
            "product": p.product, "version": p.version,
        })).collect::<Vec<_>>(),
        "vulns": results.vulns.iter().map(|v| serde_json::json!({
            "title": v.title, "severity": v.severity, "affected": v.affected,
        })).collect::<Vec<_>>(),
        "dns": results.dns.as_ref().map(|d| serde_json::json!({
            "record_count": d.records.len(),
            "records": d.records.iter().take(60).collect::<Vec<_>>(),
            "axfr_success": d.axfr_success,
            "wildcard": d.wildcard.is_some(),
        })),
        "subdomains": subdomain_names,
        "web_roots": web_roots,
        "discovered_paths": results.subdirs.iter().map(|d| d.url.clone()).take(80).collect::<Vec<_>>(),
        "snmp": results.snmp.as_ref().map(|s| serde_json::json!({
            "community": s.community, "sysdescr": s.sysdescr,
            "sysname": s.sysname, "varbinds": s.varbind_count,
        })),
        "ldap": results.ldap.as_ref().map(|l| serde_json::json!({
            "anonymous": l.anonymous_bind, "users": l.users.len(),
            "groups": l.groups.len(), "computers": l.computers.len(),
            "context": l.naming_context,
        })),
        "netbios": results.netbios.as_ref().map(|n| serde_json::json!({
            "names": n.names, "mac": n.mac_address,
        })),
        "whois": results.whois.as_ref().map(|w| serde_json::json!({
            "registrar": w.registrar, "org": w.org, "created": w.created,
        })),
        "dork_hits": results.dorks.iter().map(|d| serde_json::json!({
            "query": d.query, "results": d.results.len(),
        })).collect::<Vec<_>>(),
        "host": {
            "os_fingerprint": results.target.ttl_guess_os,
            "ttl": results.target.ttl_value,
            "geo": results.target.geo,
            "traceroute_hops": results.target.traceroute.iter().map(|h| h.ip.clone()).collect::<Vec<_>>(),
            "open_ports": results.target.open_ports,
        },
        "zap_alerts": results.webscan.iter().map(|s| serde_json::json!({
            "url": s.url,
            "alerts": s.alerts.iter().map(|a| serde_json::json!({
                "plugin": a.plugin, "risk": a.risk, "detail": a.detail,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

pub async fn run_scan(
    target_str: &str,
    opts: &Opts,
    cfg: &Config,
    shared: Arc<SharedState>,
    nv: Option<NvClient>,
) -> Result<ReconResults> {
    // clone before the first await so the borrowed parameters are not held
    // across await points (keeps the spawned future Send)
    let target = target_str.to_string();
    let o = opts.clone();
    let c = cfg.clone();
    run_scan_inner(target, o, c, shared, nv).await
}

async fn run_scan_inner(
    target_str: String,
    opts: Opts,
    cfg: Config,
    shared: Arc<SharedState>,
    nv: Option<NvClient>,
) -> Result<ReconResults> {
    let opts = &opts;
    let cfg = &cfg;
    let target_str = &target_str;
    let started = Instant::now();
    let scan_cfg: &ScanCfg = &cfg.scan;
    let mut g = GraphBuilder::new();
    let mut ai_decisions: Vec<AiDecision> = Vec::new();

    // Show the connected model in the UI from the very start, and verify
    // the key can actually run a chat completion (not just list models).
    if let Some(nv) = nv.as_ref() {
        shared.with(|s| {
            s.ai_note = Some(format!("🤖 {}", nv.model));
        });
        shared.log(format!("verifying chat access for model {}…", nv.model));
        match tokio::time::timeout(Duration::from_secs(60), nv.ping(&nv.model)).await {
            Ok(Ok(())) => shared.log("chat verified — NightCrawler agent online"),
            Ok(Err(e)) => {
                shared.signal(
                    Severity::Medium,
                    "nc",
                    &format!("Model chat check failed — agent degraded: {}", e),
                );
                shared.log(format!(
                    "chat ping failed: {} — scan continues with evidence-based defaults",
                    e
                ));
            }
            Err(_) => shared.log("chat ping timed out — agent may be slow"),
        }
    }

    // ------------------------------------------------------------------
    // Phase 1: Resolve target
    // ------------------------------------------------------------------
    shared.running("Resolve Target");
    let resolver = modules::dnsrecon::make_resolver()?;
    let target_str_clean = target_str
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string();

    // Split the operator's target into host and explicit port. `127.0.0.1:8766`
    // is an **IP target with a port**, not a domain: the naive
    // `parse::<IpAddr>()` check rejected it, the engine fell through to DNS
    // resolution and then skipped the whole IP-target workflow.
    let (host_part, explicit_port) = crate::util::split_host_port(&target_str_clean);

    let as_ip: Option<IpAddr> = host_part.parse().ok();

    let mut target = if let Some(ip) = as_ip {
        TargetInfo {
            input_kind: "ip".into(),
            input: target_str_clean.clone(),
            ip: Some(ip),
            hostname: None,
            reverse_dns: None,
            inferred_domain: None,
            alive: false,
            liveness_method: String::new(),
            rtt_ms: None,
            ptr_domains: Vec::new(),
            cert_domains: Vec::new(),
            ttl_guess_os: None,
            ttl_value: None,
            traceroute: Vec::new(),
            geo: None,
            open_ports: Vec::new(),
            mac_address: None,
        }
    } else {
        let ips = modules::dnsrecon::resolve_a(&resolver, &host_part).await;
        if ips.is_empty() {
            shared.failed("Resolve Target", "domain does not resolve");
            return Err(anyhow!("could not resolve domain: {}", host_part));
        }
        let ip = ips
            .iter()
            .find(|i| matches!(i, IpAddr::V4(_)))
            .copied()
            .or_else(|| ips.first().copied());
        TargetInfo {
            input_kind: "domain".into(),
            input: target_str_clean.clone(),
            ip,
            hostname: Some(strip_domain(&host_part)),
            reverse_dns: None,
            inferred_domain: None,
            alive: false,
            liveness_method: String::new(),
            rtt_ms: None,
            ptr_domains: Vec::new(),
            cert_domains: Vec::new(),
            ttl_guess_os: None,
            ttl_value: None,
            traceroute: Vec::new(),
            geo: None,
            open_ports: Vec::new(),
            mac_address: None,
        }
    };

    // IP -> domain discovery: PTR + TLS SANs
    if target.input_kind == "ip" {
        let ip = target.ip.unwrap();
        if let Some(ptr) = modules::dnsrecon::ptr_lookup(&resolver, ip).await {
            shared.log(format!("PTR: {}", ptr));
            target.reverse_dns = Some(ptr.clone());
            target.ptr_domains.push(ptr.clone());
            let parts: Vec<&str> = ptr.split('.').collect();
            if parts.len() >= 2 {
                let inferred = parts[parts.len() - 2..].join(".");
                target.inferred_domain = Some(inferred.clone());
            }
        }
        for port in [443u16, 8443] {
            if let Some((_subj, _issuer, sans, _until)) =
                modules::tls_capture::tls_identity(ip, port).await
            {
                for san in sans.iter().filter(|s| s.contains('.')) {
                    if !target.cert_domains.contains(san) {
                        target.cert_domains.push(san.clone());
                    }
                }
                if !sans.is_empty() {
                    break;
                }
            }
        }
    }

    let ip = match target.ip {
        Some(ip) => ip,
        None => {
            shared.failed("Resolve Target", "no A/AAAA record");
            return Err(anyhow!("target has no usable IP address"));
        }
    };

    let host_header = target.hostname.clone().unwrap_or_else(|| ip.to_string());
    g.relate("ip", &ip.to_string(), "resolves-to", "domain", &host_header);

    shared.done("Resolve Target", &format!("{} -> {}", target.input, ip));
    shared.log(format!("target resolved: {} ({})", target.input, ip));

    // ------------------------------------------------------------------
    // Phase 2: Liveness
    // ------------------------------------------------------------------
    shared.running("Host Liveness");
    let (alive, rtt, method) = modules::ping::check_alive(&target.input, &[80, 443, 22, 445])
        .await
        .unwrap_or((false, None, "none".into()));
    target.alive = alive;
    target.rtt_ms = rtt;
    target.liveness_method = method.clone();
    // Host identification enrichment: OS fingerprint, traceroute, geo/ASN
    let _ = modules::hostinfo::enrich_target(&mut target, &[], modules::ping::last_ttl()).await;
    if let Some(os) = &target.ttl_guess_os {
        shared.log(format!(
            "host fingerprint: {} (TTL {})",
            os,
            target.ttl_value.unwrap_or(0)
        ));
    }
    if alive {
        let rtt_s = rtt.map(|r| format!(" rtt {:.1}ms", r)).unwrap_or_default();
        shared.signal(
            Severity::Info,
            "host",
            &format!("Host is up ({}){}", method, rtt_s),
        );
        if let Some(os) = &target.ttl_guess_os {
            shared.signal(Severity::Info, "host", &format!("OS fingerprint: {}", os));
        }
        shared.done("Host Liveness", &format!("up ({}){}", method, rtt_s));
    } else {
        shared.signal(
            Severity::Medium,
            "host",
            "Host did not respond to ICMP or TCP ping — scan may still find filtered services",
        );
        shared.done("Host Liveness", "no ping reply (continuing)");
    }

    // ------------------------------------------------------------------
    // Phase 3: Geo IP Location & Mapping (NEW)
    // ------------------------------------------------------------------
    shared.running("Geo IP Location & Mapping");
    match modules::geo::geo_lookup(ip).await {
        Ok(geo) => {
            target.geo = Some(geo.clone());
            shared.set_geo(geo.clone());
            shared.log(format!(
                "geo: {} · {} · isp {} · asn {}",
                geo.city.clone().unwrap_or_default(),
                geo.country.clone().unwrap_or_default(),
                geo.isp.clone().unwrap_or_default(),
                geo.asn.clone().unwrap_or_default()
            ));
            shared.signal(
                Severity::Info,
                "host",
                &format!(
                    "host located: {} · {} · {} ({})",
                    geo.city.clone().unwrap_or_default(),
                    geo.country.clone().unwrap_or_default(),
                    geo.org.clone().unwrap_or_default(),
                    geo.asn.clone().unwrap_or_default()
                ),
            );
            shared.done(
                "Geo IP Location & Mapping",
                &format!(
                    "{} · {}",
                    geo.city.unwrap_or_default(),
                    geo.country.unwrap_or_default()
                ),
            );
        }
        Err(e) => {
            shared.log(format!("geo lookup failed: {}", e));
            shared.skipped("Geo IP Location & Mapping", "all providers failed");
        }
    }

    // full host enrichment (OS, traceroute) — now that geo is done
    let _ = modules::hostinfo::enrich_target(&mut target, &[], modules::ping::last_ttl()).await;

    // ------------------------------------------------------------------
    // Phase 4: NightCrawler Port Strategy (the model chooses)
    // ------------------------------------------------------------------
    let mut ports_spec = opts.ports_spec.clone();
    match (&nv, opts.enable_ai, &ports_spec) {
        (Some(client), true, None) => {
            shared.running("NightCrawler Port Strategy");
            shared.thinking(true);
            let snap = serde_json::json!({
                "input": target.input,
                "kind": target.input_kind,
                "ip": ip.to_string(),
                "hostname": target.hostname,
                "ptr": target.reverse_dns,
                "inferred_domain": target.inferred_domain,
                "cert_domains": target.cert_domains,
                "alive": target.alive,
            });
            let decision = tokio::time::timeout(
                Duration::from_secs(240),
                agent::decide_port_strategy(client, &snap),
            )
            .await;
            shared.thinking(false);
            match decision {
                Ok(Ok(ps)) => {
                    ports_spec = Some(ps.ports.clone());
                    shared.agent_reason(&format!(
                        "Port strategy → {} · because: {}",
                        ps.ports, ps.reason
                    ));
                    shared.signal(
                        Severity::Info,
                        "nc",
                        &format!("Port strategy: {} — {}", ps.ports, ps.reason),
                    );
                    shared.done("NightCrawler Port Strategy", &format!("ports={}", ps.ports));
                    ai_decisions.push(AiDecision {
                        stage: "port-strategy".into(),
                        decision: format!("ports={}", ps.ports),
                        rationale: ps.reason,
                    });
                }
                Ok(Err(e)) => {
                    ports_spec = Some("top".into());
                    shared.skipped("NightCrawler Port Strategy", &format!("model error: {}", e));
                }
                Err(_) => {
                    ports_spec = Some("top".into());
                    shared.skipped("NightCrawler Port Strategy", "model timeout");
                }
            }
        }
        (_, _, Some(spec)) => {
            shared.done(
                "NightCrawler Port Strategy",
                &format!("fixed by CLI ({})", spec),
            );
        }
        _ => {
            shared.skipped("NightCrawler Port Strategy", "no model — using top ports");
            ports_spec = Some("top".into());
        }
    }

    // ------------------------------------------------------------------
    // Phase 4: Port scan
    // ------------------------------------------------------------------
    shared.running("Port Scan");
    let mut ports = parse_ports(ports_spec.as_deref().unwrap_or("top"))?;
    // A port the operator named in the target string (`host:8766`) is a
    // port the operator asked for: it is probed even when it is not in the
    // default top-1000 list. Without this, the engine scans past the
    // service the operator pointed at and concludes the host has no web
    // surface at all.
    let explicit = explicit_port.filter(|p| !ports.contains(p));
    if let Some(p) = explicit {
        ports.push(p);
        ports.sort_unstable();
    }
    let ports_total = ports.len() as u64;
    let progress = Arc::new(AtomicU64::new(0));
    {
        let progress = progress.clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            loop {
                let cur = progress.load(Ordering::Relaxed);
                shared.progress("TCP connect scan", cur, ports_total);
                if cur >= ports_total {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            shared.clear_progress();
        });
    }
    // ------------------------------------------------------------------
    // nmap-first port scan with NSE scripts (falls back to built-in)
    // ------------------------------------------------------------------
    let mut nmap_used = false;
    let open_ports: Vec<u16>;
    let mut port_results: Vec<PortResult> = Vec::new();
    if modules::nmap::nmap_available() {
        // With an explicitly named port the port list is authoritative:
        // nmap must be given that exact list, not its own "top500"
        // shorthand, which would drop the named port again.
        let spec = if explicit.is_some() {
            ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",")
        } else {
            match ports.len() {
                0..=500 => "top500".to_string(), // let nmap pick its own top set
                n if n >= 60000 => "1-65535".to_string(),
                _ => ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            }
        };
        shared.log(format!(
            "nmap available: running nmap -sV -O with NSE scripts (ports: {})…",
            spec
        ));
        match modules::nmap::nmap_scan(ip, &host_header, &spec, 4).await {
            Ok(results) => {
                open_ports = results.iter().filter(|p| p.open).map(|p| p.port).collect();
                nmap_used = true;
                // nmap already did version detection — use its results directly
                let _ = &results;
                port_results = results;
                for pr in &port_results {
                    shared.signal(
                        Severity::Info,
                        "port",
                        &format!(
                            "{}/{} {} — {} {} [nmap+NSE]",
                            pr.port,
                            pr.proto,
                            pr.service,
                            pr.product.clone().unwrap_or_default(),
                            pr.version.clone().unwrap_or_default()
                        ),
                    );
                    g.relate(
                        "ip",
                        &ip.to_string(),
                        "exposes",
                        "service",
                        &format!("{}:{}", pr.port, pr.service),
                    );
                }
            }
            Err(e) => {
                shared.log(format!(
                    "nmap failed ({}), falling back to built-in scanner",
                    e
                ));
                open_ports = modules::portscan::scan_tcp(
                    ip,
                    &ports,
                    scan_cfg.max_concurrency,
                    scan_cfg.timeout_ms,
                    Some(progress.clone()),
                )
                .await?;
            }
        }
    } else {
        open_ports = modules::portscan::scan_tcp(
            ip,
            &ports,
            scan_cfg.max_concurrency,
            scan_cfg.timeout_ms,
            Some(progress.clone()),
        )
        .await?;
    }
    shared.clear_progress();
    shared.stat("open_ports", open_ports.len() as u64);
    shared.done(
        "Port Scan",
        &format!(
            "{} open / {} scanned{}",
            open_ports.len(),
            ports.len(),
            if nmap_used { " [nmap+NSE]" } else { "" }
        ),
    );
    if !nmap_used {
        shared.log(format!("open ports: {:?}", open_ports));
        for p in &open_ports {
            shared.signal(
                Severity::Info,
                "port",
                &format!("{}/tcp open — {}", p, crate::config::service_for_port(*p)),
            );
            g.relate(
                "ip",
                &ip.to_string(),
                "exposes",
                "service",
                &format!("{}:{}", p, crate::config::service_for_port(*p)),
            );
        }
    }
    shared.log(format!("open ports: {:?}", open_ports));
    for p in &open_ports {
        shared.signal(
            Severity::Info,
            "port",
            &format!("{}/tcp open — {}", p, crate::config::service_for_port(*p)),
        );
        g.relate(
            "ip",
            &ip.to_string(),
            "exposes",
            "service",
            &format!("{}:{}", p, crate::config::service_for_port(*p)),
        );
    }

    // ------------------------------------------------------------------
    // Phase 5: Service & version detection
    // ------------------------------------------------------------------
    if nmap_used {
        shared.done("Service & Version Detection", "nmap -sV + NSE (accurate)");
    } else {
        shared.running("Service & Version Detection");
        port_results = modules::banner::detect_services(
            ip,
            &host_header,
            &open_ports,
            scan_cfg.http_timeout_ms,
        )
        .await?;
        for pr in &port_results {
            let ver = pr
                .version
                .as_deref()
                .map(|v| format!(" v{}", v))
                .unwrap_or_default();
            shared.signal(
                Severity::Info,
                "service",
                &format!(
                    "{}/{} {} — {}{}",
                    pr.port,
                    pr.proto,
                    pr.service,
                    pr.product.clone().unwrap_or_else(|| "?".into()),
                    ver
                ),
            );
        }
        shared.done(
            "Service & Version Detection",
            &format!("{} services fingerprinted", port_results.len()),
        );
    } // end !nmap_used

    // HTTP probing for web ports (rich HttpInfo)
    let mut http_infos: Vec<HttpInfo> = Vec::new();
    let web_ports: Vec<u16> = port_results
        .iter()
        .filter(|p| p.http.is_some())
        .map(|p| p.port)
        .collect();
    for pr in &port_results {
        if let Some(mut h) = pr.http.clone() {
            if let Ok(mut full) = modules::banner::probe_http_url(
                &h.url,
                ip,
                pr.port,
                h.url.starts_with("https"),
                scan_cfg.http_timeout_ms,
            )
            .await
            {
                if full.title.is_none() {
                    full.title = h.title.clone();
                }
                h = full;
            }
            if h.url.starts_with("https") && h.tls_subject.is_none() {
                modules::tls_capture::enrich_http_tls(&mut h, ip, pr.port, true).await;
            }
            http_infos.push(h);
        }
    }
    for h in &http_infos {
        if let Some(server) = &h.server {
            shared.log(format!("web {}: {} — {}", h.url, h.status, server));
        }
        for san in &h.tls_san {
            if san.contains('.') && !san.is_empty() {
                g.relate("url", &h.url, "cert-san", "domain", san);
                if !target.cert_domains.contains(san) {
                    target.cert_domains.push(san.clone());
                }
            }
        }
    }

    if target.input_kind == "ip" && target.inferred_domain.is_none() {
        if let Some(first) = target.cert_domains.first() {
            let parts: Vec<&str> = first.split('.').collect();
            if parts.len() >= 2 {
                target.inferred_domain = Some(parts[parts.len() - 2..].join("."));
            }
        }
    }

    let mut results_cves: Vec<CveEntry> = Vec::new();
    let mut webscan_results: Vec<WebScanResult> = Vec::new();

    // ------------------------------------------------------------------
    // Phase 6: Vulnerability fingerprinting
    // ------------------------------------------------------------------
    shared.running("Vulnerability Fingerprinting");
    let mut vulns = modules::vulns::fingerprint(&port_results, ip);
    for v in &vulns {
        shared.finding(v.severity, "vuln", &format!("{} — {}", v.title, v.affected));
    }
    shared.done(
        "Vulnerability Fingerprinting",
        &format!("{} potential issues", vulns.len()),
    );

    // ------------------------------------------------------------------
    // Phase 6a: Observed-surface probes and NSE script families
    // ------------------------------------------------------------------
    //
    // The fixed-phase pipeline is the operator's opt-out from the OODA
    // agent, but it must not be a *narrower* assessment. The agent
    // reaches every observed service through the surface model; this
    // phase gives the pipeline the same reach.
    //
    // Two mechanisms, both read-only:
    //
    // * the **native protocol probes** speak the service's own protocol
    //   in Rust — no external binary, no shell-out, one bounded
    //   exchange per service;
    // * the **NSE families** let nmap's own script database decide
    //   which checks apply to the surface, after the engine's safety
    //   deny-list has removed the intrusive, exploit, dos, broadcast
    //   and auth (brute-force) categories.
    //
    // Both are bounded per surface, and both promote what they
    // establish into the same findings register the rest of the
    // pipeline writes to.
    let mut service_probes: Option<ServiceProbeResults> = None;
    let mut nse_results: Option<crate::modules::nse::NseRunResults> = None;
    {
        let surfaces = crate::surface::build_surfaces(&target.input, &port_results);
        if surfaces.is_empty() {
            shared.skipped("Surface Probes", "no service was fingerprinted");
            shared.skipped("NSE Script Families", "no service was fingerprinted");
        } else {
            // ---- native protocol probes ------------------------------
            shared.running("Surface Probes");
            let mut probe_results = ServiceProbeResults::default();
            let mut probe_count = 0usize;
            for surface in &surfaces {
                let Some(mode) = surface.class.probe_mode() else {
                    continue;
                };
                if probe_count >= PROBE_SURFACE_BUDGET {
                    break;
                }
                probe_count += 1;
                let probe =
                    modules::service_probe::probe(ip, surface.port, surface.class, mode).await;
                for w in &probe.weaknesses {
                    shared.finding(
                        Severity::from_label(&w.severity),
                        "probe",
                        &format!("{} — {}", w.title, surface.host),
                    );
                }
                probe_results.probes.push(probe);
            }
            if !probe_results
                .tools_available
                .iter()
                .any(|t| t == "native-rust-protocol-probe")
            {
                probe_results
                    .tools_available
                    .push("native-rust-protocol-probe".into());
            }
            for f in probe_results.to_vuln_findings() {
                if vulns
                    .iter()
                    .any(|v| v.root_cause_key() == f.root_cause_key())
                {
                    continue;
                }
                vulns.push(f);
            }
            shared.done(
                "Surface Probes",
                &format!("{} service(s) probed natively", probe_results.probes.len()),
            );
            service_probes = Some(probe_results);

            // ---- NSE script families ---------------------------------
            shared.running("NSE Script Families");
            if !modules::nse::nse_available() {
                shared.skipped("NSE Script Families", "nmap is not installed");
            } else {
                let mut nse = crate::modules::nse::NseRunResults::default();
                nse.tools_available
                    .push(format!("nmap-nse ({})", modules::nse::nmap_version()));
                let mut runs = 0usize;
                for surface in &surfaces {
                    if runs >= crate::modules::nse::NseBudget::default().max_surfaces {
                        break;
                    }
                    let Some(category) = crate::modules::nse::NseCategory::for_class(surface.class)
                    else {
                        continue;
                    };
                    runs += 1;
                    let req = crate::modules::nse::NseRequest {
                        ip,
                        host: target.input.clone(),
                        port: surface.port,
                        proto: surface.proto.clone(),
                        category,
                        budget: crate::modules::nse::NseBudget::default(),
                    };
                    let run = crate::modules::nse::run_nse(&req).await;
                    let one = crate::modules::nse::NseRunResults {
                        runs: vec![run.clone()],
                        ..Default::default()
                    };
                    for f in one.to_vuln_findings() {
                        if vulns
                            .iter()
                            .any(|v| v.root_cause_key() == f.root_cause_key())
                        {
                            continue;
                        }
                        shared.finding(f.severity.clone(), "nse", &f.title);
                        vulns.push(f);
                    }
                    nse.runs.push(run);
                }
                if !nse.runs.is_empty() {
                    shared.done(
                        "NSE Script Families",
                        &format!(
                            "{} surface(s) scripted, {} script(s) refused by the safety policy",
                            nse.runs.len(),
                            nse.runs
                                .iter()
                                .map(|r| r.scripts_denied.len())
                                .sum::<usize>()
                        ),
                    );
                } else {
                    shared.done(
                        "NSE Script Families",
                        "no script family applies to the observed surfaces",
                    );
                }
                nse_results = Some(nse);
            }
        }
    }

    // ------------------------------------------------------------------
    // Phase 6b: CVE mapping — NVD (the engine OpenVAS/Greenbone matches
    // against) + Google CSE exploit references
    // ------------------------------------------------------------------
    let mut cve_refs: Vec<DorkResult> = Vec::new();
    {
        let mut products: Vec<(String, Option<String>)> = port_results
            .iter()
            .filter(|p| p.product.is_some())
            .map(|p| (p.product.clone().unwrap_or_default(), p.version.clone()))
            .collect();
        // A CVE *identifier* is not a product. The old code pushed the
        // identifier into the product list, which sent it to the NVD
        // keyword endpoint — an unverified fuzzy search whose hits could
        // never be tied to the target. The local fingerprint already
        // reports that CVE; the keyword search only added noise.
        products.truncate(10);

        if products.is_empty() {
            shared.skipped("CVE Mapping (NVD + CSE)", "no products fingerprinted");
        } else {
            shared.running("CVE Mapping (NVD + CSE)");
            shared.log("querying the NVD CVE database (OpenVAS-style product/version matching)…");
            let nvd = modules::cve::map_cves(&products, Duration::from_secs(20)).await;
            let nvd_count = nvd.len();
            for e in nvd.iter().take(20) {
                if e.id == "NVD-UNAVAILABLE" {
                    shared.log(format!("CVE engine: {}", e.description));
                    continue;
                }
                let sev = if e.score >= 9.0 {
                    Severity::Critical
                } else if e.score >= 7.0 {
                    Severity::High
                } else if e.score >= 4.0 {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                shared.signal(
                    sev,
                    "cve",
                    &format!(
                        "{} [{}] CVSS {:.1} — {} (NVD match for {})",
                        e.id,
                        e.severity,
                        e.score,
                        crate::util::truncate_chars(&e.description, 70),
                        e.product
                    ),
                );
                g.relate("service", &e.product, "affected-by", "cve", &e.id);
            }
            results_cves = nvd;

            // Promote NVD product/version matches into the primary findings
            // set so the report's findings table, severity counts, risk score
            // and heatmaps all include the CVEs we actually matched.
            //
            // Only a **version-verified** match may become a finding: a CPE
            // range that covered the product *and* version actually observed
            // on the target. A keyword-search hit — the NVD fuzzy keyword
            // endpoint answers with unrelated products, and a mirror search
            // answers with whatever it felt like — is not a version match at
            // all. Promoting those produced phantom findings such as
            // "Cloudflare WARP CVE" on a target that never ran Cloudflare
            // WARP, with an empty product field and a blank evidence string.
            //
            // The unverified hits stay in `results_cves` and are rendered as
            // *candidate references*, not findings.
            for e in results_cves
                .iter()
                .filter(|e| e.id != "NVD-UNAVAILABLE")
                .take(20)
            {
                if !e.is_version_verified() {
                    shared.log(format!(
                        "CVE {} — keyword/mirror match with no observed product+version; kept as a candidate reference, not a finding",
                        e.id
                    ));
                    continue;
                }
                if vulns
                    .iter()
                    .any(|v| v.cve.as_deref() == Some(e.id.as_str()))
                {
                    continue; // already reported by local fingerprint matching
                }
                let sev = if e.score >= 9.0 {
                    Severity::Critical
                } else if e.score >= 7.0 {
                    Severity::High
                } else if e.score >= 4.0 {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let prio = match sev {
                    Severity::Critical => 10u8,
                    Severity::High => 8,
                    Severity::Medium => 5,
                    _ => 3,
                };
                let version_label = e.version.clone().unwrap_or_else(|| "unknown".into());
                vulns.push(VulnFinding {
                    title: format!(
                        "{} — {}",
                        e.id,
                        crate::util::truncate_chars(&e.description, 110)
                    ),
                    severity: sev,
                    confidence: "LIKELY".to_string(),
                    cve: Some(e.id.clone()),
                    affected: format!("{} ({})", target.input, e.product),
                    evidence: format!(
                        "NVD product/version match: {} {} — CVSS {:.1} ({})",
                        e.product, version_label, e.score, e.severity
                    ),
                    description: e.description.clone(),
                    reference: Some(e.url.clone()),
                    exploit_available: Some(e.exploit_available),
                    exploit_sources: e.exploit_sources.clone(),
                    remediation_priority: Some(prio),
                    next_steps: vec![
                        format!(
                            "Review and patch/upgrade {} {} on the affected service",
                            e.product, version_label
                        ),
                        format!(
                            "Validate exploitability of {} against a staging replica before production changes",
                            e.id
                        ),
                    ],
                });
            }

            // Google CSE exploit references on top (when a key exists)
            if crate::config::resolve_cse_key(cfg).is_some() {
                let refs = modules::dork::run_cve_search(&products, cfg, 6).await;
                let mut hits = 0usize;
                for r in &refs {
                    hits += r.results.len();
                    if let Some(e) = &r.error {
                        shared.log(format!("cse exploit search '{}': {}", r.query, e));
                    }
                }
                shared.log(format!("CSE exploit references: {} URLs", hits));
                cve_refs = refs;
            }
            shared.agent_reason(&format!(
                "NVD CVE database matched {} CVEs for the fingerprinted products",
                nvd_count
            ));
            shared.done(
                "CVE Mapping (NVD + CSE)",
                &format!("{} NVD CVEs matched", nvd_count),
            );
        }
    }

    // full host enrichment now that ports are known
    {
        let mut t = target.clone();
        let _ =
            modules::hostinfo::enrich_target(&mut t, &open_ports, modules::ping::last_ttl()).await;
        target = t;
    }
    if let Some(geo) = &target.geo {
        shared.log(format!(
            "geo: {} · {} · isp {} · {}",
            geo.city.clone().unwrap_or_default(),
            geo.country.clone().unwrap_or_default(),
            geo.isp.clone().unwrap_or_default(),
            geo.asn.clone().unwrap_or_default()
        ));
        shared.signal(
            Severity::Info,
            "host",
            &format!(
                "host located: {} · {} · {} ({})",
                geo.city.clone().unwrap_or_default(),
                geo.country.clone().unwrap_or_default(),
                geo.org.clone().unwrap_or_default(),
                geo.asn.clone().unwrap_or_default()
            ),
        );
    }
    if !target.traceroute.is_empty() {
        shared.log(format!(
            "traceroute: {} hops — {}",
            target.traceroute.len(),
            target
                .traceroute
                .iter()
                .map(|h| h.ip.clone())
                .collect::<Vec<_>>()
                .join(" → ")
        ));
    }

    // Working domain for domain-based phases
    let working_domain: Option<String> = if target.input_kind == "domain" {
        target.hostname.clone()
    } else if opts.allow_pivot {
        target.inferred_domain.clone()
    } else {
        None
    };

    // ------------------------------------------------------------------
    // Phase 7: NightCrawler Planning (the model picks the next modules)
    // ------------------------------------------------------------------
    let mut ai_plan: Option<AiPlan> = None;
    let mut selected_modules: Vec<String> = Vec::new();

    let has_web = !web_ports.is_empty() || !http_infos.is_empty();
    let has_ldap = open_ports.contains(&389)
        || open_ports.contains(&636)
        || open_ports.contains(&3268)
        || opts.ad_port.is_some();
    let has_smb =
        open_ports.contains(&445) || open_ports.contains(&139) || open_ports.contains(&137);
    let likely_snmp = true; // UDP probe is harmless; attempt when not opted out

    if likely_snmp {
        selected_modules.push("snmp".into());
    }
    if has_ldap {
        selected_modules.push("ldap".into());
        // The native AD enumeration is the directory-level follow-up to
        // the generic LDAP probe: it reads the DACLs and the group
        // nesting, which is what turns "there is an LDAP server" into
        // "here is the path to Domain Admin".
        selected_modules.push("ad".into());
    }
    if has_smb {
        selected_modules.push("netbios_smb".into());
    }
    // The local privilege-escalation surface is cheap, read-only and
    // answers the operator's "where do I go from this shell" question.
    selected_modules.push("privesc".into());
    if has_web {
        selected_modules.push("subdirs".into());
    }
    if working_domain.is_some() {
        selected_modules.push("deep_subdomain".into());
        selected_modules.push("dorking".into());
    }

    match nv.as_ref() {
        Some(client) if opts.enable_ai => {
            shared.running("NightCrawler Planning");
            shared.thinking(true);
            let snap = evidence_snapshot(&ReconResults {
                meta: Meta {
                    schema_version: crate::types::RESULTS_SCHEMA_VERSION,
                    tool: "Night Crawler".into(),
                    version: env!("CARGO_PKG_VERSION").into(),
                    target_input: target.input.clone(),
                    started_at: String::new(),
                    finished_at: String::new(),
                    duration_secs: 0,
                },
                target: target.clone(),
                ports: port_results.clone(),
                vulns: vulns.clone(),
                dns: None,
                subdomains: vec![],
                subdirs: vec![],
                http: http_infos.clone(),
                webscan: vec![],
                snmp: None,
                ldap: None,
                netbios: None,
                smb: None,
                whois: None,
                dorks: vec![],
                graph: GraphData::default(),
                ai_plan: None,
                ai_report: None,
                ai_model: None,
                ai_decisions: vec![],
                pivots: vec![],
                cve_refs: vec![],
                cves: vec![],
                module_log: vec![],
                phases: vec![],
                api_endpoints: vec![],
                attack_paths: vec![],
                exploitation_recommendations: vec![],
                redteam: Default::default(),
                hypotheses: Vec::new(),
                ad: None,
                privesc: None,
                service_probes: service_probes.clone(),
                nse: nse_results.clone(),
                cdn: None,
                coverage: Vec::new(),
                scope_denials: Vec::new(),
                egress_profile: String::new(),
                egress_hosts: Vec::new(),
                plan: None,
                subagents: Vec::new(),
                adjudication: None,
                rejected_findings: Vec::new(),
                coverage_gaps: Vec::new(),
                completion_reason: String::new(),
                evidence: Default::default(),
                discovery_artifacts: Vec::new(),
            });
            let decision =
                tokio::time::timeout(Duration::from_secs(300), agent::plan_modules(client, &snap))
                    .await;
            shared.thinking(false);
            match decision {
                Ok(Ok(plan)) => {
                    let applicable = selected_modules.clone();
                    let ai_selected: Vec<String> = plan
                        .modules
                        .iter()
                        .filter(|m| applicable.contains(m))
                        .cloned()
                        .collect();
                    if !ai_selected.is_empty() {
                        selected_modules = ai_selected;
                    }
                    let plan = AiPlan {
                        modules: plan.modules,
                        rationale: plan.rationale,
                        priorities: plan.priorities,
                        model: client.model.clone(),
                    };
                    shared.signal(
                        Severity::Info,
                        "nc",
                        &format!(
                            "Module plan: [{}] — {}",
                            selected_modules.join(", "),
                            plan.rationale
                        ),
                    );
                    shared.agent_reason(&format!(
                        "Running [{}] · because: {}",
                        selected_modules.join(", "),
                        plan.rationale
                    ));
                    let tasks: Vec<(String, String)> = selected_modules
                        .iter()
                        .map(|m| (m.clone(), String::new()))
                        .chain(
                            plan.priorities
                                .iter()
                                .map(|p| (p.clone(), "priority".into())),
                        )
                        .collect();
                    shared.agent_tasks(tasks);
                    for p in &plan.priorities {
                        shared.log(format!("NightCrawler priority: {}", p));
                    }
                    shared.done(
                        "NightCrawler Planning",
                        &format!("chose {} modules", selected_modules.len()),
                    );
                    ai_decisions.push(AiDecision {
                        stage: "module-plan".into(),
                        decision: format!("[{}]", selected_modules.join(", ")),
                        rationale: plan.rationale.clone(),
                    });
                    ai_plan = Some(plan);
                }
                Ok(Err(e)) => {
                    shared.skipped("NightCrawler Planning", &format!("model error: {}", e));
                    shared.log(format!(
                        "NightCrawler planning failed: {} — evidence-based selection",
                        e
                    ));
                }
                Err(_) => {
                    shared.skipped(
                        "NightCrawler Planning",
                        "model timeout — evidence-based selection",
                    );
                }
            }
        }
        _ => {
            shared.skipped(
                "NightCrawler Planning",
                if !opts.enable_ai {
                    "agent disabled"
                } else {
                    "no model"
                },
            );
        }
    }

    let want = |m: &str| selected_modules.iter().any(|s| s == m);

    // ------------------------------------------------------------------
    // Phases 8-9: DNS recon + AXFR
    // ------------------------------------------------------------------
    let mut dns_results: Option<DnsResults> = None;
    if let Some(domain) = working_domain.clone() {
        shared.running("DNS Recon");
        let dr = modules::dnsrecon::dns_recon(&resolver, &domain).await?;
        for r in &dr.records {
            shared.log(format!(
                "{} {} -> {} ({})",
                r.rtype, r.name, r.value, domain
            ));
            match r.rtype.as_str() {
                "A" | "AAAA" => g.relate("domain", &r.name, "resolves-to", "ip", &r.value),
                "MX" => {
                    let ex = r.value.split(' ').last().unwrap_or(&r.value);
                    g.relate("domain", &r.name, "mail-server", "domain", ex);
                }
                "NS" => g.relate("domain", &r.name, "nameserver", "domain", &r.value),
                "TXT" => {
                    if r.value.contains('@') {
                        g.relate("domain", &r.name, "txt-email", "email", &r.value);
                    }
                }
                _ => {}
            }
        }
        shared.done(
            "DNS Recon",
            &format!("{} records for {}", dr.records.len(), domain),
        );

        shared.running("Zone Transfer (AXFR)");
        if dr.axfr_success {
            shared.finding(
                Severity::Critical,
                "dns",
                &format!(
                    "Zone transfer SUCCESS against {} — {} records leaked",
                    dr.axfr_servers.join(", "),
                    dr.axfr_records.len()
                ),
            );
            // Promote the zone transfer into the findings register. Without
            // this the live feed showed a Critical AXFR success while the
            // report — the operator's actual deliverable — omitted it
            // entirely: a Critical finding that existed only in the
            // terminal scrollback.
            if let Some(v) = axfr_vuln(&domain, &dr) {
                if !vulns
                    .iter()
                    .any(|e| e.title == v.title && e.affected == v.affected)
                {
                    vulns.push(v);
                }
            }
            for rec in dr.axfr_records.iter().take(50) {
                if rec.rtype == "A" {
                    g.relate("domain", &rec.name, "axfr->", "ip", &rec.value);
                }
            }
            shared.done(
                "Zone Transfer (AXFR)",
                &format!("{} records leaked", dr.axfr_records.len()),
            );
        } else {
            shared.done("Zone Transfer (AXFR)", "refused on all NS (good)");
        }
        if let Some(w) = &dr.wildcard {
            // A wildcard is an observation about how the zone behaves — it
            // tells the operator that brute-force results are unreliable.
            // It is not a vulnerability, so it must not be counted as one.
            shared.signal(
                Severity::Info,
                "dns",
                &format!("DNS wildcard detected ({}) — brute results filtered", w),
            );
        }
        dns_results = Some(dr);
    } else {
        shared.skipped("DNS Recon", "no domain");
        shared.skipped("Zone Transfer (AXFR)", "no domain");
    }

    // ------------------------------------------------------------------
    // Phase 10: Subdomain enumeration
    // ------------------------------------------------------------------
    let mut subdomains: Vec<SubdomainResult> = Vec::new();
    if let Some(domain) = working_domain.clone() {
        shared.agent_task_status("deep_subdomain", PhaseStatus::Running);
        shared.running("Subdomain Enumeration");
        match modules::subdomain::enumerate(
            &resolver,
            &domain,
            opts.wordlist_subs.clone(),
            scan_cfg.max_subdomains,
        )
        .await
        {
            Ok(subs) => {
                for s in &subs {
                    shared.signal(
                        Severity::Info,
                        "subdomain",
                        &format!("{} [{}] {}", s.name, s.source, s.ips.join(",")),
                    );
                    g.relate("domain", &domain, "parent-of", "subdomain", &s.name);
                    if let Some(first_ip) = s.ips.first() {
                        g.relate("subdomain", &s.name, "resolves-to", "ip", first_ip);
                    }
                }
                subdomains = subs;
                shared.done(
                    "Subdomain Enumeration",
                    &format!("{} found (crt.sh + brute)", subdomains.len()),
                );
            }
            Err(e) => shared.failed("Subdomain Enumeration", &format!("{}", e)),
        }
    } else {
        shared.skipped("Subdomain Enumeration", "no domain");
    }

    // ------------------------------------------------------------------
    // Phase 11: Web & directory discovery
    // ------------------------------------------------------------------
    let mut subdirs: Vec<DirResult> = Vec::new();
    let mut web_bases: Vec<String> = Vec::new();
    if has_web {
        shared.agent_task_status("subdirs", PhaseStatus::Running);
        shared.running("Web & Directory Discovery");
        let mut bases = modules::subdir::web_bases(&host_header, &open_ports);
        // Services that actually answered an HTTP request are authoritative:
        // they cover web servers published on non-standard ports, which no
        // fixed port list can enumerate. Without this the red-team suites
        // silently ran against http://<ip>:80 on a target whose only web
        // service lived on :8766.
        for h in &http_infos {
            let root = h.url.trim_end_matches('/').to_string();
            if !root.is_empty() && !bases.contains(&root) {
                bases.push(root);
            }
        }
        web_bases = if bases.is_empty() {
            vec![format!("http://{}", ip), format!("https://{}", ip)]
        } else {
            bases
        };
        shared.log(format!("probing bases: {:?}", web_bases));
        match modules::subdir::discover(
            &web_bases,
            opts.wordlist_dirs.clone(),
            scan_cfg.max_subdirs,
            24,
        )
        .await
        {
            Ok(dirs) => {
                let mut graph_urls = 0usize;
                for d in &dirs {
                    let sev = if d.status == 200
                        && (d.url.contains("admin")
                            || d.url.contains("backup")
                            || d.url.contains(".git"))
                    {
                        Severity::Medium
                    } else {
                        Severity::Info
                    };
                    shared.signal(
                        sev,
                        "web-path",
                        &format!("{} ({} {})", d.url, d.status, d.note),
                    );
                    // keep the graph meaningful: only notable paths become entities
                    let notable = d.status == 200
                        && (d.url.contains("admin")
                            || d.url.contains("backup")
                            || d.url.contains(".git")
                            || d.url.contains("config")
                            || d.url.ends_with("index.html"));
                    if notable && graph_urls < 12 {
                        if let Some(b) = web_bases.first() {
                            g.relate("url", &d.url, "discovered-under", "url", b);
                            graph_urls += 1;
                        }
                    }
                }
                subdirs = dirs;
                shared.done(
                    "Web & Directory Discovery",
                    &format!("{} paths found", subdirs.len()),
                );
            }
            Err(e) => shared.failed("Web & Directory Discovery", &format!("{}", e)),
        }
    } else {
        shared.skipped("Web & Directory Discovery", "no web service");
    }

    // ------------------------------------------------------------------
    // Phase 11b: ZAP-style web application scan
    // ------------------------------------------------------------------
    if !http_infos.is_empty() {
        shared.running("ZAP Web Scan");
        shared.log("running OWASP-ZAP-style passive + active web checks…");
        let roots: Vec<(String, HttpInfo)> = http_infos
            .iter()
            .map(|h| (h.url.trim_end_matches('/').to_string(), h.clone()))
            .collect();
        match modules::webscan::scan_all(roots, Duration::from_secs(8)).await {
            Ok(scans) => {
                let mut hi = 0usize;
                let mut med = 0usize;
                for sc in &scans {
                    for a in &sc.alerts {
                        let sev = match a.risk.as_str() {
                            "High" => {
                                hi += 1;
                                Severity::High
                            }
                            "Medium" => {
                                med += 1;
                                Severity::Medium
                            }
                            "Low" => Severity::Low,
                            _ => Severity::Info,
                        };
                        shared.signal(
                            sev,
                            "zap",
                            &format!("[{}] {} — {}", a.risk, a.plugin, a.url),
                        );
                        g.relate("url", &sc.url, "zap-alert", "zap", &a.plugin);
                    }
                }
                webscan_results = scans;
                shared.done(
                    "ZAP Web Scan",
                    &format!(
                        "{} alerts ({} high / {} medium)",
                        webscan_results
                            .iter()
                            .map(|s| s.alerts.len())
                            .sum::<usize>(),
                        hi,
                        med
                    ),
                );
            }
            Err(e) => shared.failed("ZAP Web Scan", &format!("{}", e)),
        }
    } else {
        shared.skipped("ZAP Web Scan", "no web service");
    }

    // ------------------------------------------------------------------
    // Phase 13 (NEW): API Endpoint Discovery
    // ------------------------------------------------------------------
    let mut api_discovery_results: Option<ApiDiscoveryResult> = None;
    if has_web {
        shared.running("API Endpoint Discovery");
        shared.log("discovering API endpoints (OpenAPI, GraphQL, WebSocket, REST)...");
        match modules::api_discovery::discover_apis(
            &web_bases,
            &port_results,
            &http_infos,
            Duration::from_secs(scan_cfg.http_timeout_ms),
        )
        .await
        {
            Ok(api_result) => {
                shared.log(format!(
                    "API discovery: {} endpoints, {} specs, {} GraphQL, {} WebSocket",
                    api_result.endpoints.len(),
                    api_result.spec_urls.len(),
                    api_result.graphql_endpoints.len(),
                    api_result.websocket_endpoints.len()
                ));
                for ep in &api_result.endpoints {
                    let sev = if ep.auth_required {
                        Severity::Medium
                    } else {
                        Severity::Info
                    };
                    shared.signal(
                        sev,
                        "api",
                        &format!("{} {} [{:?}]", ep.method, ep.path, ep.api_type),
                    );
                    g.relate("url", &ep.url, "api-endpoint", "api", &ep.method);
                }
                shared.done(
                    "API Endpoint Discovery",
                    &format!("{} endpoints found", api_result.endpoints.len()),
                );
                api_discovery_results = Some(api_result);
            }
            Err(e) => {
                shared.log(format!("API discovery failed: {}", e));
                shared.skipped("API Endpoint Discovery", "error during discovery");
            }
        }
    } else {
        shared.skipped("API Endpoint Discovery", "no web service");
    }

    // ------------------------------------------------------------------
    // Phase 13b: Red Team Operations
    //
    // Real, evidence-driven validation against the discovered web surface:
    // SQL injection, cross-site scripting, broken access control / IDOR,
    // enumeration and server-side injection (SSTI / SSRF / command
    // injection / CRLF / open redirect).
    //
    // Safety rails (doctrine §1/§7): every probe is read-only, bounded by
    // a global request budget and an inter-request delay, and no destructive
    // SQL, credential spraying or external SSRF pivoting is performed.
    // ------------------------------------------------------------------
    let mut redteam_results = RedTeamResults::default();
    let requested_suites: Vec<modules::redteam::Suite> = if opts.modules.is_empty() {
        // No explicit selection: run the full red-team operation set.
        vec![modules::redteam::Suite::Full]
    } else {
        opts.modules
            .iter()
            .filter_map(|m| modules::redteam::Suite::parse(m))
            .collect()
    };

    if !has_web {
        shared.skipped("Red Team Operations", "no web service");
    } else if requested_suites.is_empty() {
        shared.skipped("Red Team Operations", "no valid module selected");
    } else {
        // Build the probe surface from everything recon discovered.
        let mut rt_bases: Vec<String> = web_bases.clone();
        for h in &http_infos {
            let root = h.url.trim_end_matches('/').to_string();
            if !rt_bases.contains(&root) {
                rt_bases.push(root);
            }
        }
        let mut rt_urls: Vec<String> = subdirs.iter().map(|d| d.url.clone()).collect();
        if let Some(api) = &api_discovery_results {
            for ep in &api.endpoints {
                rt_urls.push(ep.url.clone());
            }
        }
        rt_urls.retain(|u| !rt_bases.contains(u));

        let rt_api_endpoints = api_discovery_results
            .as_ref()
            .map(|r| r.endpoints.clone())
            .unwrap_or_default();

        for suite in requested_suites {
            let phase = format!("Red Team Operations — {}", suite.name());
            shared.running(&phase);
            shared.log(format!(
                "executing red-team suite '{}' against {} endpoint(s)…",
                suite.name(),
                rt_bases.len() + rt_urls.len()
            ));

            let rt_opts = match suite {
                modules::redteam::Suite::Sqli => modules::redteam::RedTeamOptions::sqli_only(),
                modules::redteam::Suite::Xss => modules::redteam::RedTeamOptions::xss_only(),
                modules::redteam::Suite::AccessControl => {
                    modules::redteam::RedTeamOptions::access_control_only()
                }
                modules::redteam::Suite::Enumeration => {
                    modules::redteam::RedTeamOptions::enumeration_only()
                }
                _ => modules::redteam::RedTeamOptions::default(),
            };

            // The scope gate is built from the *operator's* target, never
            // from the hosts that recon happened to discover: a discovered
            // host must not be able to widen the authorised perimeter.
            let scope = std::sync::Arc::new(crate::scope::ScopePolicy::for_target_info(
                &target,
                opts.allow_pivot,
            ));

            let ctx = match modules::redteam::RedTeamContext::new(
                rt_bases.clone(),
                rt_urls.clone(),
                rt_api_endpoints.clone(),
                http_infos.clone(),
                rt_opts,
                scope,
            ) {
                Ok(c) => c,
                Err(e) => {
                    shared.failed(&phase, &e.to_string());
                    continue;
                }
            };

            let suite_results = modules::redteam::run_suite(&ctx, suite).await;

            // Promote every red-team test into the primary findings list
            // and the live finding feed. Hardening notes are observations,
            // not vulnerabilities (doctrine §13.6): they are recorded in
            // the red-team results and shown in their own report section,
            // but they never enter the findings register.
            for t in suite_results.all() {
                if t.is_hardening_note() {
                    continue;
                }
                let v = t.to_vuln();
                shared.finding(
                    t.severity,
                    &t.category.to_ascii_lowercase().replace(' ', "_"),
                    &format!("{} — {}", t.technique, t.target_url),
                );
                if !vulns
                    .iter()
                    .any(|existing| existing.title == v.title && existing.affected == v.affected)
                {
                    vulns.push(v);
                }
            }

            // Accumulate into the run-level red-team results.
            modules::redteam::merge_into_vulns(&suite_results, &mut vulns);
            merge_redteam_results(&mut redteam_results, suite_results);

            shared.done(
                &phase,
                &format!(
                    "{} finding(s) — {} endpoints / {} parameters probed, {} requests",
                    redteam_results.count(),
                    redteam_results.endpoints_tested,
                    redteam_results.parameters_tested,
                    redteam_results.requests_issued
                ),
            );
        }
    }

    // ------------------------------------------------------------------
    // Phase 14: SNMP
    // ------------------------------------------------------------------
    let mut snmp_res: Option<SnmpResults> = None;
    if want("snmp") {
        shared.agent_task_status("snmp", PhaseStatus::Running);
        shared.running("SNMP Enumeration");
        shared.log("probing UDP/161 with common community strings…");
        match modules::snmp::snmp_enum(ip, 161, opts.snmp_communities.clone()).await {
            Ok(s) => {
                shared.signal(
                    Severity::High,
                    "snmp",
                    &format!(
                        "SNMP accessible with community '{}' ({})",
                        s.community,
                        s.vendor_guess
                            .clone()
                            .unwrap_or_else(|| "unknown vendor".into())
                    ),
                );
                if let Some(d) = &s.sysdescr {
                    shared.log(format!("sysDescr: {}", d));
                }
                shared.done(
                    "SNMP Enumeration",
                    &format!("community='{}', {} varbinds", s.community, s.varbind_count),
                );
                if let Some(name) = &s.sysname {
                    g.relate("ip", &ip.to_string(), "snmp-name", "host", name);
                }
                shared.agent_task_status("snmp", PhaseStatus::Done);
                snmp_res = Some(s);
            }
            Err(_) => {
                shared.agent_task_status("snmp", PhaseStatus::Skipped("no response".into()));
                shared.skipped("SNMP Enumeration", "no community accepted")
            }
        }
    } else {
        shared.skipped("SNMP Enumeration", "not selected");
    }

    // ------------------------------------------------------------------
    // Phase 13: LDAP
    // ------------------------------------------------------------------
    let mut ldap_res: Option<LdapResults> = None;
    if want("ldap") && has_ldap {
        shared.agent_task_status("ldap", PhaseStatus::Running);
        shared.running("LDAP Enumeration");
        // An explicit `--ad-port` overrides the standard port for both the
        // generic probe and the native enumeration — they must talk to the
        // same directory.
        let ldap_port = opts
            .ad_port
            .unwrap_or(if open_ports.contains(&636) { 636 } else { 389 });
        match modules::ldap::ldap_enum(ip, ldap_port).await {
            Ok(l) => {
                if l.anonymous_bind {
                    shared.signal(Severity::High, "ldap", "LDAP anonymous bind allowed");
                }
                shared.done(
                    "LDAP Enumeration",
                    &format!(
                        "users:{} groups:{} computers:{}",
                        l.users.len(),
                        l.groups.len(),
                        l.computers.len()
                    ),
                );
                for u in l.users.iter().take(30) {
                    g.relate("ip", &ip.to_string(), "ldap-user", "user", u);
                }
                shared.agent_task_status("ldap", PhaseStatus::Done);
                ldap_res = Some(l);
            }
            Err(e) => shared.failed("LDAP Enumeration", &format!("{}", e)),
        }
    } else {
        shared.skipped("LDAP Enumeration", "no LDAP service");
    }

    // ------------------------------------------------------------------
    // Phase 13b: Native Active Directory enumeration
    //
    // The generic LDAP module above answers "is there an LDAP service and
    // does it allow anonymous binds". This phase answers the directory
    // questions an attacker actually asks: who is in the domain, who can
    // be delegated to, which objects carry a dangerous DACL, and which
    // account reaches a privileged group. It reads the directory's own
    // `nTSecurityDescriptor` and parses it, so the escalation paths are
    // derived from the ACL rather than guessed from a group name.
    // ------------------------------------------------------------------
    let mut ad_res: Option<AdResults> = None;
    // Use the directory port that was actually found open. LDAPS is
    // preferred over plain LDAP; the Global Catalog port is a fallback
    // that still answers the directory questions this phase asks. An
    // explicit `--ad-port` overrides discovery, because a perimeter
    // firewall may hide 389 entirely while the directory listens on a
    // non-standard port.
    let ad_port = opts.ad_port.or_else(|| {
        if open_ports.contains(&636) {
            Some(636)
        } else if open_ports.contains(&389) {
            Some(389)
        } else if open_ports.contains(&3268) {
            Some(3268)
        } else {
            None
        }
    });
    if want("ad") && ad_port.is_some() {
        let ad_port = ad_port.expect("ad port checked above");
        shared.agent_task_status("ad", PhaseStatus::Running);
        shared.running("Active Directory Enumeration");
        let creds = modules::ad::AdCredentials {
            bind_dn: opts.ad_bind_dn.clone(),
            password: opts.ad_password.clone(),
            insecure_tls: opts.ad_insecure_tls,
        };
        let limits = modules::ad::AdLimits::default();
        match modules::ad::ad_enum(ip, ad_port, &creds, &limits).await {
            Ok(a) => {
                shared.done(
                    "Active Directory Enumeration",
                    &format!(
                        "domain:{} users:{} groups:{} computers:{} escalation paths:{} ({} requests)",
                        a.domain.clone().unwrap_or_else(|| "unknown".into()),
                        a.users.len(),
                        a.groups.len(),
                        a.computers.len(),
                        a.escalation_paths.len(),
                        a.requests_issued
                    ),
                );
                if a.anonymous_bind {
                    shared.signal(
                        Severity::Medium,
                        "ad",
                        "the directory accepted an anonymous bind — the account list is readable without credentials",
                    );
                }

                // Promote the confirmed escalation paths into the findings
                // register. These are ACL facts the directory itself
                // returned (its own `nTSecurityDescriptor` was parsed), so
                // they carry real evidence and are defensible.
                let mut promoted = 0usize;
                for f in a.to_vuln_findings() {
                    if vulns
                        .iter()
                        .any(|v| v.root_cause_key() == f.root_cause_key())
                    {
                        continue;
                    }
                    shared.finding(f.severity.clone(), "ad", &f.title);
                    vulns.push(f);
                    promoted += 1;
                }

                for p in &a.escalation_paths {
                    g.relate(
                        "ip",
                        &ip.to_string(),
                        "ad-principal",
                        "principal",
                        &p.principal,
                    );
                }
                if promoted > 0 {
                    shared.signal(
                        Severity::High,
                        "ad",
                        &format!(
                            "{} Active Directory escalation path(s) promoted to the findings register",
                            promoted
                        ),
                    );
                }
                shared.agent_task_status("ad", PhaseStatus::Done);
                ad_res = Some(a);
            }
            Err(e) => shared.failed("Active Directory Enumeration", &format!("{}", e)),
        }
    } else {
        shared.skipped("Active Directory Enumeration", "no LDAP service");
    }

    // ------------------------------------------------------------------
    // Phase 13c: Local privilege-escalation surface
    //
    // A LinPEAS-style read of the host the agent is running on: the
    // concrete, evidence-backed paths from the current identity to root.
    // This is the "where do I go next from here" answer for an operator
    // who has a foothold on a Linux box.
    // ------------------------------------------------------------------
    let mut privesc_res: Option<PrivEscResults> = None;
    if want("privesc") {
        shared.agent_task_status("privesc", PhaseStatus::Running);
        shared.running("Local Privilege Escalation Surface");
        let p = modules::privesc::privesc_enum().await;
        shared.done(
            "Local Privilege Escalation Surface",
            &format!(
                "{} check(s) ran, {} escalation path(s) found",
                p.checks_run.len(),
                p.findings.len()
            ),
        );
        for f in &p.findings {
            shared.signal(f.severity.clone(), "privesc", &f.title);
        }

        // Promote the local escalation opportunities into the findings
        // register. Every one of them names the exact file, permission or
        // configuration line it was read from, so the operator can verify
        // it by hand.
        let mut promoted = 0usize;
        for f in p.to_vuln_findings() {
            if vulns
                .iter()
                .any(|v| v.root_cause_key() == f.root_cause_key())
            {
                continue;
            }
            shared.finding(f.severity.clone(), "privesc", &f.title);
            vulns.push(f);
            promoted += 1;
        }
        if promoted > 0 {
            shared.signal(
                Severity::High,
                "privesc",
                &format!(
                    "{} local privilege-escalation path(s) promoted to the findings register",
                    promoted
                ),
            );
        }
        shared.agent_task_status("privesc", PhaseStatus::Done);
        privesc_res = Some(p);
    } else {
        shared.skipped("Local Privilege Escalation Surface", "not selected");
    }

    // ------------------------------------------------------------------
    // Phase 14: NetBIOS / SMB
    // ------------------------------------------------------------------
    let mut netbios_res: Option<NbnsResults> = None;
    let mut smb_res: Option<SmbResults> = None;
    if want("netbios_smb") && has_smb {
        shared.agent_task_status("netbios_smb", PhaseStatus::Running);
        shared.running("NetBIOS / SMB Enumeration");
        match modules::netbios::nbns_query(ip, 137).await {
            Ok(nb) => {
                shared.signal(
                    Severity::Medium,
                    "netbios",
                    &format!(
                        "NetBIOS names: {} (MAC {})",
                        nb.names
                            .iter()
                            .map(|(n, _)| n.clone())
                            .collect::<Vec<_>>()
                            .join(", "),
                        nb.mac_address
                    ),
                );
                for (name, _) in &nb.names {
                    g.relate("ip", &ip.to_string(), "netbios-name", "host", name);
                }
                netbios_res = Some(nb);
            }
            Err(_) => shared.log("no NBNS response on UDP/137"),
        }
        match modules::smb::smb_enum(ip).await {
            Ok(s) => {
                if !s.shares.is_empty() {
                    shared.signal(
                        Severity::Medium,
                        "smb",
                        &format!("{} SMB shares visible via null session", s.shares.len()),
                    );
                }
                shared.done(
                    "NetBIOS / SMB Enumeration",
                    &format!("shares:{} users:{}", s.shares.len(), s.users.len()),
                );
                shared.agent_task_status("netbios_smb", PhaseStatus::Done);
                smb_res = Some(s);
            }
            Err(e) => shared.failed("NetBIOS / SMB Enumeration", &format!("{}", e)),
        }
    } else {
        shared.skipped("NetBIOS / SMB Enumeration", "no SMB/NetBIOS service");
    }

    // ------------------------------------------------------------------
    // Phase 15: WHOIS
    // ------------------------------------------------------------------
    let mut whois_res: Option<WhoisResults> = None;
    if let Some(domain) = working_domain.clone() {
        shared.running("WHOIS");
        let base_domain = registrable(&domain);
        match modules::whois::whois_domain(&base_domain).await {
            Ok(w) => {
                shared.log(format!(
                    "whois: registrar={} created={}",
                    w.registrar.clone().unwrap_or("?".into()),
                    w.created.clone().unwrap_or("?".into())
                ));
                if let Some(org) = &w.org {
                    g.relate("domain", &base_domain, "owned-by", "org", org);
                }
                shared.done(
                    "WHOIS",
                    &format!("registrar: {}", w.registrar.clone().unwrap_or("?".into())),
                );
                whois_res = Some(w);
            }
            Err(e) => shared.failed("WHOIS", &format!("{}", e)),
        }
    } else if target.input_kind == "ip" {
        shared.running("WHOIS");
        match modules::whois::whois_ip(&ip.to_string()).await {
            Ok(w) => {
                if let Some(org) = &w.org {
                    g.relate("ip", &ip.to_string(), "allocated-to", "org", org);
                }
                shared.done(
                    "WHOIS",
                    &format!("netblock org: {}", w.org.clone().unwrap_or("?".into())),
                );
                whois_res = Some(w);
            }
            Err(e) => shared.failed("WHOIS", &format!("{}", e)),
        }
    } else {
        shared.skipped("WHOIS", "nothing to look up");
    }

    // ------------------------------------------------------------------
    // Phase 16: Dorking
    // ------------------------------------------------------------------
    let mut dorks: Vec<DorkResult> = Vec::new();
    if let Some(domain) = working_domain.clone() {
        if want("dorking") {
            shared.agent_task_status("dorking", PhaseStatus::Running);
            shared.running("OSINT Dorking");
            let base = registrable(&domain);
            match modules::dork::run_dorks(&base, cfg, 10).await {
                Ok(ds) => {
                    let mut hits = 0usize;
                    for d in &ds {
                        hits += d.results.len();
                        if !d.results.is_empty() {
                            shared.signal(
                                Severity::Low,
                                "osint",
                                &format!("dork '{}' -> {} results", d.query, d.results.len()),
                            );
                            for r in d.results.iter().take(3) {
                                g.relate("domain", &base, "osint-hit", "url", r);
                            }
                        }
                    }
                    shared.done("OSINT Dorking", &format!("{} result URLs", hits));
                    dorks = ds;
                }
                Err(e) => shared.failed("OSINT Dorking", &format!("{}", e)),
            }
        } else {
            shared.agent_task_status("dorking", PhaseStatus::Skipped("not selected".into()));
            shared.skipped("OSINT Dorking", "not selected by plan");
        }
    } else {
        shared.skipped("OSINT Dorking", "no domain");
    }

    // ------------------------------------------------------------------
    // Assemble intermediate results for follow-up decisions
    // ------------------------------------------------------------------
    // (results are assembled by `assemble_results` — see bottom of file)

    // ------------------------------------------------------------------
    // Phase 17: NightCrawler Follow-up (autonomous chaining)
    // ------------------------------------------------------------------
    let mut pivots: Vec<PivotData> = Vec::new();
    let mut final_decisions: Vec<AiDecision> = ai_decisions.clone();

    if nv.is_some() && opts.enable_ai {
        shared.running("NightCrawler Follow-up");
        shared.thinking(true);

        let mut rounds = 0;
        let mut rescan_done = false;
        'followup: loop {
            rounds += 1;
            let inter = assemble_results(
                &cve_refs,
                &results_cves,
                &webscan_results,
                &started,
                &shared,
                nv.as_ref().map(|c| c.model.clone()),
                &target,
                &port_results,
                &vulns,
                &dns_results,
                &subdomains,
                &subdirs,
                &http_infos,
                &snmp_res,
                &ldap_res,
                &netbios_res,
                &smb_res,
                &whois_res,
                &dorks,
                g.data(),
                ai_plan.clone(),
                final_decisions.clone(),
                pivots.clone(),
                &[],
                &[],
                &[],
                &ad_res,
                &privesc_res,
                &service_probes,
                &nse_results,
            );
            let mut snap = evidence_snapshot(&inter);
            if let Some(obj) = snap.as_object_mut() {
                obj.insert(
                    "pivot_candidates".into(),
                    serde_json::json!(pivot_candidates(&inter, &working_domain)),
                );
                obj.insert("round".into(), serde_json::json!(rounds));
                // coverage context: let the model see what already ran so it
                // doesn't repeat work (doctrine §3, §21-efficiency)
                obj.insert(
                    "coverage".into(),
                    serde_json::json!({
                        "initial_ports_scanned": ports.len(),
                        "full_range_rescans_done": if rescan_done { 1 } else { 0 },
                        "dirs_probed": subdirs.len(),
                        "open_ports_total": port_results.len(),
                    }),
                );
            }

            let client = nv.as_ref().unwrap();
            let decision = tokio::time::timeout(
                Duration::from_secs(300),
                agent::decide_followups(client, &snap),
            )
            .await;
            shared.thinking(false);

            let plan = match decision {
                Ok(Ok(p)) => p,
                Ok(Err(e)) => {
                    shared.log(format!("NightCrawler follow-up decision failed: {}", e));
                    break 'followup;
                }
                Err(_) => {
                    shared.log("NightCrawler follow-up decision timed out");
                    break 'followup;
                }
            };

            let action_names: Vec<String> = plan
                .actions
                .iter()
                .map(|a| match a {
                    FollowUpAction::ExtendDirs { .. } => "extend_dirs",
                    FollowUpAction::ProbeWebRoots { .. } => "probe_web_roots",
                    FollowUpAction::PivotDomains { .. } => "pivot_domains",
                    FollowUpAction::RescanPorts { .. } => "rescan_ports",
                    FollowUpAction::Finish => "finish",
                })
                .map(|s| s.to_string())
                .collect();
            shared.signal(
                Severity::Info,
                "nc",
                &format!(
                    "Follow-up plan: [{}] — {}",
                    action_names.join(", "),
                    plan.reason
                ),
            );
            shared.agent_reason(&format!(
                "Follow-ups → [{}] · because: {}",
                action_names.join(", "),
                plan.reason
            ));
            final_decisions.push(AiDecision {
                stage: format!("follow-up-{}", rounds),
                decision: format!("[{}]", action_names.join(", ")),
                rationale: plan.reason.clone(),
            });

            if plan.actions.is_empty()
                || plan
                    .actions
                    .iter()
                    .any(|a| matches!(a, FollowUpAction::Finish))
            {
                if !plan.actions.is_empty() {
                    shared.done("NightCrawler Follow-up", "model chose finish");
                }
                break 'followup;
            }

            shared.thinking(true);
            for action in &plan.actions {
                match action {
                    FollowUpAction::ExtendDirs { bases, words } => {
                        let valid_bases: Vec<String> = if bases.is_empty() {
                            web_bases.clone()
                        } else {
                            bases
                                .iter()
                                .filter(|b| web_bases.contains(b) || b.contains(&host_header))
                                .cloned()
                                .collect()
                        };
                        let valid_bases = if valid_bases.is_empty() {
                            web_bases.clone()
                        } else {
                            valid_bases
                        };
                        let words = sanitize_words(words);
                        if valid_bases.is_empty() || words.is_empty() {
                            shared.log("extend_dirs: nothing applicable");
                            continue;
                        }
                        shared.log(format!(
                            "extend_dirs: {:?} words on {:?}",
                            words.len(),
                            valid_bases
                        ));
                        if let Ok(mut found) =
                            modules::subdir::discover(&valid_bases, Some(words), 120, 12).await
                        {
                            for d in found.drain(..) {
                                if !subdirs.iter().any(|x| x.url == d.url) {
                                    shared.signal(
                                        Severity::Info,
                                        "web-path",
                                        &format!(
                                            "{} ({} {}) [AI follow-up]",
                                            d.url, d.status, d.note
                                        ),
                                    );
                                    subdirs.push(d);
                                }
                            }
                        }
                    }
                    FollowUpAction::ProbeWebRoots { hosts } => {
                        let known: Vec<String> =
                            subdomains.iter().map(|s| s.name.clone()).collect();
                        let valid: Vec<String> = hosts
                            .iter()
                            .filter(|h| known.contains(h) || **h == host_header)
                            .take(20)
                            .cloned()
                            .collect();
                        for h in &valid {
                            for scheme in ["http", "https"] {
                                let url = format!("{}://{}/", scheme, h);
                                if let Ok(info) = modules::banner::probe_http_url(
                                    &url,
                                    ip,
                                    if scheme == "https" { 443 } else { 80 },
                                    scheme == "https",
                                    scan_cfg.http_timeout_ms,
                                )
                                .await
                                {
                                    shared.signal(
                                        Severity::Info,
                                        "web-probe",
                                        &format!(
                                            "{} → {} ({})",
                                            url,
                                            info.status,
                                            info.title.clone().unwrap_or_else(|| info
                                                .server
                                                .clone()
                                                .unwrap_or_default())
                                        ),
                                    );
                                    g.relate("subdomain", h, "web-root", "url", &url);
                                    http_infos.push(info);
                                }
                            }
                        }
                    }
                    FollowUpAction::PivotDomains { domains } => {
                        let candidates = pivot_candidates(
                            &assemble_results(
                                &cve_refs,
                                &results_cves,
                                &webscan_results,
                                &started,
                                &shared,
                                nv.as_ref().map(|c| c.model.clone()),
                                &target,
                                &port_results,
                                &vulns,
                                &dns_results,
                                &subdomains,
                                &subdirs,
                                &http_infos,
                                &snmp_res,
                                &ldap_res,
                                &netbios_res,
                                &smb_res,
                                &whois_res,
                                &dorks,
                                g.data(),
                                ai_plan.clone(),
                                final_decisions.clone(),
                                pivots.clone(),
                                &[],
                                &[],
                                &[],
                                &ad_res,
                                &privesc_res,
                                &service_probes,
                                &nse_results,
                            ),
                            &working_domain,
                        );
                        let valid: Vec<String> = domains
                            .iter()
                            .filter(|d| candidates.contains(d))
                            .take(3)
                            .cloned()
                            .collect();
                        for d in valid {
                            shared.log(format!("pivot: deep recon on {}", d));
                            let mut pd = PivotData {
                                domain: d.clone(),
                                dns: None,
                                dorks: vec![],
                            };
                            if let Ok(dr) = modules::dnsrecon::dns_recon(&resolver, &d).await {
                                if dr.axfr_success {
                                    shared.finding(
                                        Severity::Critical,
                                        "dns",
                                        &format!(
                                            "AXFR success on pivot domain {} — {} records leaked",
                                            d,
                                            dr.axfr_records.len()
                                        ),
                                    );
                                    // Promote it into the register for the
                                    // same reason as the primary domain: a
                                    // Critical finding that exists only in
                                    // the feed is not a finding.
                                    if let Some(v) = axfr_vuln(&d, &dr) {
                                        if !vulns
                                            .iter()
                                            .any(|e| e.title == v.title && e.affected == v.affected)
                                        {
                                            vulns.push(v);
                                        }
                                    }
                                }
                                pd.dns = Some(dr);
                            }
                            if let Ok(ds) = modules::dork::run_dorks(&registrable(&d), cfg, 8).await
                            {
                                pd.dorks = ds;
                            }
                            g.relate("domain", &registrable(&d), "pivot-of", "domain", &d);
                            pivots.push(pd);
                        }
                    }
                    FollowUpAction::RescanPorts { spec } => {
                        if rescan_done {
                            shared.log("rescan_ports skipped: a port rescan already ran this scan (efficiency rule)");
                            continue;
                        }
                        if let Ok(extra) = parse_ports(spec) {
                            let existing: std::collections::HashSet<u16> =
                                open_ports.iter().copied().collect();
                            let fresh: Vec<u16> = extra
                                .iter()
                                .copied()
                                .filter(|p| !existing.contains(p))
                                .collect();
                            shared.log(format!("rescan_ports: {} new candidates", fresh.len()));
                            rescan_done = true;
                            if !fresh.is_empty() {
                                let found = modules::portscan::scan_tcp(
                                    ip,
                                    &fresh,
                                    scan_cfg.max_concurrency,
                                    scan_cfg.timeout_ms,
                                    None,
                                )
                                .await
                                .unwrap_or_default();
                                if !found.is_empty() {
                                    let more = modules::banner::detect_services(
                                        ip,
                                        &host_header,
                                        &found,
                                        scan_cfg.http_timeout_ms,
                                    )
                                    .await
                                    .unwrap_or_default();
                                    for pr in more {
                                        shared.signal(
                                            Severity::Info,
                                            "port",
                                            &format!(
                                                "NightCrawler rescan found {}/tcp {} — {}",
                                                pr.port,
                                                pr.service,
                                                pr.product.clone().unwrap_or_default()
                                            ),
                                        );
                                        port_results.push(pr);
                                    }
                                }
                            }
                        }
                    }
                    FollowUpAction::Finish => {}
                }
            }
            shared.thinking(false);

            if rounds >= 3 {
                shared.done("NightCrawler Follow-up", "round limit reached (3)");
                break 'followup;
            }
        }
        shared.thinking(false);
        if pivots.is_empty() {
            shared.skipped("Pivot Domains", "none selected by AI");
        } else {
            shared.done(
                "Pivot Domains",
                &format!("{} pivots analyzed", pivots.len()),
            );
        }
    } else {
        shared.skipped("NightCrawler Follow-up", "no model / agent offline");
        shared.skipped("Pivot Domains", "requires AI");
    }

    // ------------------------------------------------------------------
    // Phase 19: Link analysis
    // ------------------------------------------------------------------
    shared.running("Link Analysis");
    for p in &pivots {
        if let Some(dns) = &p.dns {
            for r in &dns.records {
                if r.rtype == "A" {
                    g.relate("domain", &r.name, "resolves-to", "ip", &r.value);
                }
            }
        }
        for d in &p.dorks {
            for r in d.results.iter().take(2) {
                g.relate("domain", &p.domain, "osint-hit", "url", r);
            }
        }
    }
    let graph = g.data();
    let hubs = g.hubs(10);
    for (kind, label, deg) in &hubs {
        shared.log(format!("hub: {} '{}' ({} links)", kind, label, deg));
    }
    shared.stat("graph_nodes", graph.nodes.len() as u64);
    shared.stat("graph_edges", graph.edges.len() as u64);
    shared.done(
        "Link Analysis",
        &format!("{} nodes / {} edges", graph.nodes.len(), graph.edges.len()),
    );

    // ------------------------------------------------------------------
    // De-duplicate the findings register by root cause.
    //
    // Every downstream consumer — the findings table, the severity
    // counts, the risk score, the ATT&CK heatmap, the remediation
    // tracker, the attack paths and the exploitation recommendations —
    // reads from this register. Five ports with the same permissive CORS
    // policy are one finding with five affected assets, not five
    // findings, and the report has to say so before those consumers
    // compute anything.
    {
        let before = vulns.len();
        crate::types::dedupe_findings(&mut vulns);
        if before != vulns.len() {
            shared.log(format!(
                "findings register de-duplicated: {} entries collapsed to {} root causes",
                before,
                vulns.len()
            ));
        }
    }

    // ------------------------------------------------------------------
    // Phase 20a: Finding adjudication (doctrine §13.5)
    //
    // The fixed-phase pipeline is not a narrower assessment than the
    // OODA agent, and the adversarial gate is a precondition for
    // *reporting* a finding. A pipeline whose findings were never
    // argued down produced a report that claimed more than the
    // evidence supported — so both execution paths run the same
    // exchange, and the report says which authority decided each
    // candidate.
    //
    // The exchange never fails. With no provider, with the operator's
    // AI turned off, with an exhausted budget or with a malformed
    // reply, the engine's deterministic gate decides and the verdict
    // records which authority did it.
    //
    // It runs **here** — after the register is de-duplicated and before
    // the attack paths are built — because every downstream consumer
    // reads the register. An attack path for a finding the judge threw
    // out would put a rejected vulnerability back into the report
    // through the side door.
    // ------------------------------------------------------------------
    let mut adjudication: Option<crate::adjudication::Adjudication> = None;
    let mut rejected_findings: Vec<crate::adjudication::RejectedFinding> = Vec::new();
    if !vulns.is_empty() {
        // A client is always needed — the exchange falls back to the
        // engine's evidence gate when the provider is absent, and it
        // says so in the report.
        let fallback = NvClient::new("", "", "");
        let client = nv.as_ref().unwrap_or(&fallback);
        // The fixed-phase pipeline has no specialist sub-agents, so
        // nothing is attributed to one.
        let attribution = |_f: &crate::types::VulnFinding| None::<String>;
        let shared_log = shared.clone();
        let log = move |msg: &str| shared_log.log(msg);
        let outcome =
            crate::adjudication::run_exchange(client, opts.enable_ai, &vulns, &attribution, &log)
                .await;
        vulns = outcome.register;
        adjudication = Some(outcome.adjudication);
        rejected_findings = outcome.rejected;
    }

    // ------------------------------------------------------------------
    // Phase 20 (NEW): Attack Path Generation
    // ------------------------------------------------------------------
    let mut attack_paths: Vec<AttackPath> = Vec::new();
    if nv.is_some() && opts.enable_ai {
        shared.running("Attack Path Generation");
        shared.thinking(true);
        let attack_snap = serde_json::json!({
            "target": target.input,
            "open_ports": port_results.iter().map(|p| serde_json::json!({
                "port": p.port, "service": p.service, "product": p.product, "version": p.version
            })).collect::<Vec<_>>(),
            "vulns": vulns.iter().map(|v| serde_json::json!({
                "title": v.title, "severity": v.severity, "confidence": v.confidence,
                "cve": v.cve, "affected": v.affected, "evidence": v.evidence
            })).collect::<Vec<_>>(),
            "api_endpoints": api_discovery_results.as_ref().map(|r| r.endpoints.iter().map(|e| serde_json::json!({
                "url": e.url, "method": e.method, "path": e.path, "type": e.api_type
            })).collect::<Vec<_>>()).unwrap_or_default(),
            "webscan_alerts": webscan_results.iter().flat_map(|s| s.alerts.iter().map(|a| serde_json::json!({
                "plugin": a.plugin, "risk": a.risk, "url": a.url
            }))).collect::<Vec<_>>(),
            "subdomains": subdomains.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
            "geo": target.geo,
            "cves": results_cves.iter().map(|c| serde_json::json!({
                "id": c.id, "product": c.product, "score": c.score, "exploit_available": c.exploit_available
            })).collect::<Vec<_>>(),
        });
        if let Some(client) = nv.as_ref() {
            if let Ok(Ok(paths)) = tokio::time::timeout(
                Duration::from_secs(300),
                crate::agent::generate_attack_paths(client, &attack_snap),
            )
            .await
            {
                attack_paths = paths;
                shared.log(format!("Generated {} attack paths", attack_paths.len()));
            }
        }
        // The doctrine requires attack paths as a core deliverable. When the
        // AI is unavailable (offline / unauthorized / no model) fall back to
        // the deterministic evidence-based generator so the report's
        // interactive attack-path graphs are never empty.
        if attack_paths.is_empty() {
            attack_paths = crate::agent::deterministic_attack_paths(
                &target,
                &port_results,
                &vulns,
                &web_bases,
            );
            shared.log(format!(
                "Generated {} deterministic evidence-based attack paths",
                attack_paths.len()
            ));
        }
        for path in &attack_paths {
            shared.signal(
                path.severity,
                "attack-path",
                &format!("{} — {}", path.name, path.description),
            );
        }
        shared.thinking(false);
        shared.done(
            "Attack Path Generation",
            &format!("{} paths", attack_paths.len()),
        );
    } else {
        // No model configured: still produce evidence-grounded intelligence.
        shared.running("Attack Path Generation");
        attack_paths =
            crate::agent::deterministic_attack_paths(&target, &port_results, &vulns, &web_bases);
        shared.log(format!(
            "Generated {} deterministic evidence-based attack paths (no model)",
            attack_paths.len()
        ));
        for path in &attack_paths {
            shared.signal(
                path.severity,
                "attack-path",
                &format!("{} — {}", path.name, path.description),
            );
        }
        shared.done(
            "Attack Path Generation",
            &format!("{} paths", attack_paths.len()),
        );
    }

    // ------------------------------------------------------------------
    // Every defensible finding gets an existence-proof chain.
    //
    // The AI's paths are **kept**, not replaced: they are usually
    // richer than the deterministic ones. A chain is synthesised only
    // for the findings no existing chain covers — so a model that
    // returned three chains for a register of eleven findings does not
    // silently delete the other eight.
    //
    // `ensure_finding_chains` is the single authority for this rule; the
    // live agent calls the same function, so the two execution modes
    // cannot disagree about which findings have a chain.
    //
    // This is the fix for the empty attack-path section: a live
    // engagement with four Critical findings produced zero paths,
    // because the planner never chose the attack-path action and the
    // report faithfully rendered nothing.
    {
        let mut defensible: Vec<crate::types::VulnFinding> = vulns
            .iter()
            .filter(|v| !crate::report_view::is_hardening_finding(v))
            .cloned()
            .collect();
        // Severity order first, so the cap keeps the chains that matter.
        defensible.sort_by_key(|v| v.remediation_priority.unwrap_or(u8::MAX));
        let before = attack_paths.len();
        let added = crate::agent::ensure_finding_chains(
            &mut attack_paths,
            &defensible,
            &target,
            &port_results,
        );
        if added > 0 {
            shared.log(format!(
                "existence-proof chains: {} finding(s) had no chain; {}/{} were \
                 generated from the register",
                added,
                added,
                defensible.len()
            ));
        }
        let _ = before;
    }

    // Exploitation recommendations are a doctrine deliverable too — derive
    // them from the collected evidence and the generated attack paths.
    let exploitation_recommendations = crate::agent::deterministic_exploitation_recs(
        &target,
        &port_results,
        &vulns,
        &attack_paths,
    );
    if !exploitation_recommendations.is_empty() {
        shared.done(
            "Exploitation Recommendations",
            &format!("{} recommendations", exploitation_recommendations.len()),
        );
    }

    let mut results = assemble_results(
        &cve_refs,
        &results_cves,
        &webscan_results,
        &started,
        &shared,
        nv.as_ref().map(|c| c.model.clone()),
        &target,
        &port_results,
        &vulns,
        &dns_results,
        &subdomains,
        &subdirs,
        &http_infos,
        &snmp_res,
        &ldap_res,
        &netbios_res,
        &smb_res,
        &whois_res,
        &dorks,
        graph.clone(),
        ai_plan.clone(),
        final_decisions,
        pivots,
        &api_discovery_results
            .as_ref()
            .map(|r| r.endpoints.clone())
            .unwrap_or_default(),
        &attack_paths,
        &exploitation_recommendations,
        &ad_res,
        &privesc_res,
        &service_probes,
        &nse_results,
    );
    results.graph = graph;
    results.attack_paths = attack_paths;
    results.exploitation_recommendations = exploitation_recommendations;
    results.redteam = redteam_results.clone();

    // The red-team suite is the source of the engagement's coverage
    // ledger and its egress accounting, but the report and the
    // persistent assessment state read those from the **top level** of
    // the results bundle.
    //
    // The fixed-phase path used to leave the top level empty while the
    // suite held both, so the report rendered an empty egress table and
    // no coverage ledger was written — for an engagement that had
    // actually recorded 21 requests and 19 coverage entries. The OODA
    // path has always mirrored these up; this makes the two paths
    // agree.
    results.coverage = redteam_results.coverage.clone();
    results.scope_denials = redteam_results.scope_denials.clone();
    results.egress_profile = redteam_results.egress_profile.clone();
    results.egress_hosts = redteam_results.egress_hosts.clone();

    results.adjudication = adjudication;
    results.rejected_findings = rejected_findings;

    // ------------------------------------------------------------------
    // Phase 21: NightCrawler analysis & report (doctrine §9 format)
    // ------------------------------------------------------------------
    match nv.as_ref() {
        Some(client) if opts.enable_ai => {
            shared.running("NightCrawler Analysis & Report");
            shared.log("writing the assessment — this can take a few minutes on the free tier");
            shared.thinking(true);
            let json = serde_json::to_string_pretty(&slim_results_json(&results))?;
            let decision = tokio::time::timeout(
                Duration::from_secs(700),
                crate::agent::analyze_report(client, &json, &results.target.input),
            );
            shared.thinking(false);
            match decision.await {
                Ok(Ok(md)) => {
                    results.ai_report = Some(md.clone());
                    shared.done("NightCrawler Analysis & Report", "assessment written");
                }
                Ok(Err(e)) => {
                    shared.skipped("NightCrawler Analysis & Report", &format!("{}", e));
                    shared.log(format!("NightCrawler report failed: {}", e));
                }
                Err(_) => {
                    shared.skipped("NightCrawler Analysis & Report", "model timeout");
                }
            }
        }
        _ => shared.skipped("NightCrawler Analysis & Report", "no model / agent offline"),
    }

    // ------------------------------------------------------------------
    // Phase 21: Final report
    // ------------------------------------------------------------------
    shared.running("Final Report");
    results.meta.finished_at = crate::util::now_string();

    // ------------------------------------------------------------------
    // Attack hypothesis engine (doctrine §27.3 / §27.4).
    //
    // The hypotheses are derived from the evidence gathered so far and
    // closed out against the red-team operation results. This must run
    // *before* the report is written so the report can render them.
    // ------------------------------------------------------------------
    results.hypotheses = crate::modules::hypotheses::generate(&results);
    if !results.hypotheses.is_empty() {
        let confirmed = results
            .hypotheses
            .iter()
            .filter(|h| h.status == crate::modules::hypotheses::STATUS_CONFIRMED)
            .count();
        let rejected = results
            .hypotheses
            .iter()
            .filter(|h| h.status == crate::modules::hypotheses::STATUS_REJECTED)
            .count();
        shared.log(format!(
            "Attack hypotheses: {} derived ({} confirmed, {} rejected, {} open/unverified)",
            results.hypotheses.len(),
            confirmed,
            rejected,
            results.hypotheses.len() - confirmed - rejected
        ));
    }

    match crate::report::write_reports(&results, &opts.output_dir, Some(&shared)) {
        Ok(path) => {
            shared.done("Final Report", &format!("saved to {}", path.display()));
        }
        Err(e) => {
            shared.failed("Final Report", &format!("{}", e));
        }
    }

    shared.with(|s| {
        s.done = true;
    });
    Ok(results)
}

/// Run the scan with a task-driven objective (skill-based exploitation)
pub async fn run_scan_with_task(
    target_str: &str,
    task: &str,
    opts: &Opts,
    cfg: &Config,
    shared: Arc<SharedState>,
    nv: Option<NvClient>,
) -> Result<ReconResults> {
    // First run standard scan to get the attack surface
    let mut results = run_scan(target_str, opts, cfg, shared.clone(), nv).await?;
    
    // If we have a task objective, run the skill-based exploitation
    if !task.trim().is_empty() {
        // Initialize skill manager
        let skill_manager = crate::skills::SkillManager::default();
        
        // Build the skill context from the results
        let ctx = crate::skills::types::SkillContext {
            target: target_str.to_string(),
            task: task.to_string(),
            http_client: reqwest::Client::new(),
            budget_remaining: 500,
            findings_so_far: Vec::new(),
            extracted_data: Vec::new(),
        };
        
        // Find skills matching the task
        let matching = skill_manager.find_for_task(task, &ctx);
        
        // Execute matching skills
        for skill in matching {
            let mut params = std::collections::HashMap::new();
            params.insert("target".to_string(), target_str.to_string());
            let fut: futures::future::BoxFuture<'_, crate::skills::types::SkillResult> = skill.execute(&params, &ctx);
            let result = fut.await;
            
            // Add exploit findings to results
            if result.success {
                // Convert skill evidence to exploit findings
                for ev in &result.evidence {
                    let test = crate::types::RedTeamTest {
                        category: "exploit".to_string(),
                        technique: skill.id().to_string(),
                        target_url: result.data.as_ref()
                            .and_then(|d| d.get("target"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        parameter: None,
                        payload: format!("skill:{}", skill.id()),
                        severity: crate::types::Severity::High,
                        confidence: "CONFIRMED".to_string(),
                        evidence: ev.clone(),
                        description: format!("Skill {} executed: {}", skill.id(), ev),
                        remediation: "Patch the underlying vulnerability and review access controls.".into(),
                        mitre: Some("T1190".into()),
                        cwe: Some("CWE-89".into()),
                        cvss: Some(8.1),
                    };
                    // Add to exploit findings
                    results.redteam.exploit.push(test);
                }
            }
        }
    }
    
    Ok(results)
}

/// Build a findings-register entry for a successful DNS zone transfer.
///
/// A zone transfer that succeeds is one of the most complete information
/// disclosures available: it hands the attacker the *entire* zone — every
/// host, every service record, every subdomain that exists, including the
/// internal ones that were never meant to be published. It is also one of
/// the easiest to verify: the records come back in the response, so the
/// confidence is CONFIRMED, never inferred.
///
/// Returns `None` when no transfer succeeded — a refused AXFR is a clean
/// surface, not a finding.
pub(crate) fn axfr_vuln(domain: &str, dr: &DnsResults) -> Option<VulnFinding> {
    if !dr.axfr_success {
        return None;
    }
    let sample: Vec<String> = dr
        .axfr_records
        .iter()
        .take(5)
        .map(|r| format!("{} {} {}", r.rtype, r.name, r.value))
        .collect();
    let servers = if dr.axfr_servers.is_empty() {
        "the authoritative nameserver".to_string()
    } else {
        dr.axfr_servers.join(", ")
    };
    Some(VulnFinding {
        title: format!(
            "DNS zone transfer (AXFR) permitted — {} record(s) exposed",
            dr.axfr_records.len()
        ),
        severity: Severity::Critical,
        confidence: "CONFIRMED".to_string(),
        cve: None,
        affected: domain.to_string(),
        evidence: format!(
            "AXFR accepted by {} — {} record(s) returned. {}",
            servers,
            dr.axfr_records.len(),
            if sample.is_empty() {
                String::new()
            } else {
                format!("Sample of the leaked zone: {}.", sample.join("; "))
            }
        ),
        description: format!(
            "The authoritative nameserver for {} answered an AXFR request with the complete \
             zone file. {} record(s) were returned, covering hostnames, mail and service \
             records — and any internal names that were never meant to be published. The \
             whole zone is now readable by anyone who can reach the nameserver on port 53.",
            domain,
            dr.axfr_records.len()
        ),
        reference: Some(
            "RFC 5936 §4.2 / RFC 1035 §4.2.2 — AXFR must be restricted to legitimate \
             secondary servers only"
                .to_string(),
        ),
        exploit_available: Some(true),
        exploit_sources: vec!["dig AXFR <domain> @<nameserver>".to_string()],
        remediation_priority: Some(10),
        next_steps: vec![
            "Restrict AXFR to the legitimate secondary nameservers via an allow-transfer ACL \
             (named.conf / BIND / PowerDNS)."
                .to_string(),
            "Ensure the nameserver refuses AXFR from the internet entirely.".to_string(),
            "Audit what the leaked zone revealed — internal hostnames become a reconnaissance \
             map for the next stage of the attack chain."
                .to_string(),
        ],
    })
}

/// Candidate domains the AI may pivot to: cert SANs + wildcard-level siblings
/// of the working domain, restricted to the same registrable domain.
fn pivot_candidates(results: &ReconResults, working_domain: &Option<String>) -> Vec<String> {
    let mut cands: Vec<String> = Vec::new();
    let main = match working_domain {
        Some(d) => registrable(d),
        None => return cands,
    };
    for san in &results.target.cert_domains {
        let d = san.trim_start_matches("*.").to_ascii_lowercase();
        if d.ends_with(&main) && d != main {
            cands.push(d);
        }
    }
    if let Some(dns) = &results.dns {
        for r in &dns.records {
            if r.rtype == "CNAME" || r.rtype == "MX" {
                let target = r.value.split(' ').last().unwrap_or(&r.value);
                let t = strip_domain(target)
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if t.ends_with(&main) && t != main {
                    cands.push(t);
                }
            }
        }
    }
    cands.sort();
    cands.dedup();
    cands.truncate(10);
    cands
}

fn sanitize_words(words: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in words {
        let w = w.trim().trim_matches('/');
        if w.is_empty() || w.len() > 40 {
            continue;
        }
        let ok = w
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.~".contains(c));
        if ok && !out.contains(&w.to_string()) {
            out.push(w.to_string());
        }
        if out.len() >= 60 {
            break;
        }
    }
    out
}

/// Best-effort "registrable domain": last two labels.
fn registrable(domain: &str) -> String {
    let d = strip_domain(domain);
    let parts: Vec<&str> = d.split('.').collect();
    if parts.len() >= 2 {
        let two_part = [
            "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "com.br",
            "com.cn", "com.tw", "co.in", "co.jp", "com.mx", "co.za",
        ];
        let last_two = parts[parts.len() - 2..].join(".");
        if two_part.contains(&last_two.as_str()) && parts.len() >= 3 {
            return parts[parts.len() - 3..].join(".");
        }
        return last_two;
    }
    d
}

/// True if the string is an IPv4 literal (used by CLI validation).
pub fn is_ip_literal(s: &str) -> bool {
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        let _ = v4;
        return true;
    }
    s.parse::<std::net::Ipv6Addr>().is_ok()
}

/// Merge a red-team suite result into the accumulated run-level results.
///
/// De-duplicates on `(technique, target_url, parameter)` so that running
/// two overlapping suites does not multiply the same finding.
fn merge_redteam_results(into: &mut RedTeamResults, from: RedTeamResults) {
    fn merge(dst: &mut Vec<RedTeamTest>, src: Vec<RedTeamTest>) {
        for t in src {
            let dup = dst.iter().any(|existing| {
                existing.technique == t.technique
                    && existing.target_url == t.target_url
                    && existing.parameter == t.parameter
            });
            if !dup {
                dst.push(t);
            }
        }
    }
    merge(&mut into.sqli, from.sqli);
    merge(&mut into.xss, from.xss);
    merge(&mut into.access_control, from.access_control);
    merge(&mut into.enumeration, from.enumeration);
    merge(&mut into.injection, from.injection);
    into.endpoints_tested = into.endpoints_tested.max(from.endpoints_tested);
    into.parameters_tested = into.parameters_tested.max(from.parameters_tested);
    into.requests_issued += from.requests_issued;
    into.duration_secs += from.duration_secs;
    if into.egress_profile.is_empty() {
        into.egress_profile = from.egress_profile.clone();
    }
    for d in from.scope_denials {
        if !into.scope_denials.contains(&d) {
            into.scope_denials.push(d);
        }
    }
    // The per-host egress counters are **summed**, not max'd.
    //
    // Every suite here runs against its own `RedTeamContext` with its own
    // `EgressGovernor`, so each table is the traffic *that context*
    // produced. Taking the max dropped the smaller suite's traffic while
    // `requests_issued` was summed — the two figures then disagreed, and
    // doctrine §16.3 makes their agreement an invariant.
    for (host, sent) in from.egress_hosts {
        match into.egress_hosts.iter_mut().find(|(h, _)| *h == host) {
            Some(slot) => slot.1 += sent,
            None => into.egress_hosts.push((host, sent)),
        }
    }
    // The coverage ledger is additive: every (surface, risk class) pair
    // recorded by one suite must survive the merge into the run-level
    // results.
    for e in from.coverage {
        let dup = into.coverage.iter().any(|existing| {
            existing.surface == e.surface
                && existing.risk_area == e.risk_area
                && existing.outcome == e.outcome
        });
        if !dup {
            into.coverage.push(e);
        }
    }
}

fn assemble_results(
    cve_refs: &[DorkResult],
    cves: &[CveEntry],
    webscan: &[WebScanResult],
    started: &Instant,
    shared: &SharedState,
    ai_model: Option<String>,
    target: &TargetInfo,
    port_results: &[PortResult],
    vulns: &[VulnFinding],
    dns_results: &Option<DnsResults>,
    subdomains: &[SubdomainResult],
    subdirs: &[DirResult],
    http_infos: &[HttpInfo],
    snmp: &Option<SnmpResults>,
    ldap: &Option<LdapResults>,
    netbios: &Option<NbnsResults>,
    smb: &Option<SmbResults>,
    whois: &Option<WhoisResults>,
    dorks: &[DorkResult],
    graph: GraphData,
    ai_plan: Option<AiPlan>,
    ai_decisions: Vec<AiDecision>,
    pivots: Vec<PivotData>,
    api_endpoints: &[crate::modules::api_discovery::ApiEndpoint],
    attack_paths: &[AttackPath],
    exploitation_recommendations: &[ExploitationRecommendation],
    ad: &Option<AdResults>,
    privesc: &Option<PrivEscResults>,
    service_probes: &Option<ServiceProbeResults>,
    nse: &Option<crate::modules::nse::NseRunResults>,
) -> ReconResults {
    let cve_refs = cve_refs.to_vec();
    let cves = cves.to_vec();
    let webscan = webscan.to_vec();
    let duration = started.elapsed().as_secs();
    ReconResults {
        meta: Meta {
            schema_version: crate::types::RESULTS_SCHEMA_VERSION,
            tool: "Night Crawler".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            target_input: target.input.clone(),
            started_at: crate::util::now_string(),
            finished_at: crate::util::now_string(),
            duration_secs: duration,
        },
        target: target.clone(),
        ports: port_results.to_vec(),
        vulns: vulns.to_vec(),
        dns: dns_results.clone(),
        subdomains: subdomains.to_vec(),
        subdirs: subdirs.to_vec(),
        http: http_infos.to_vec(),
        webscan: webscan.to_vec(),
        snmp: snmp.clone(),
        ldap: ldap.clone(),
        netbios: netbios.clone(),
        smb: smb.clone(),
        whois: whois.clone(),
        dorks: dorks.to_vec(),
        graph,
        ai_plan,
        ai_report: None,
        ai_model,
        ai_decisions,
        pivots,
        cve_refs,
        cves,
        module_log: vec![],
        phases: shared.with(|s| {
            s.phases
                .iter()
                .map(|p| {
                    (
                        p.name.clone(),
                        match &p.status {
                            PhaseStatus::Pending => "pending".to_string(),
                            PhaseStatus::Running => "running".to_string(),
                            PhaseStatus::Done => format!("done: {}", p.summary),
                            PhaseStatus::Skipped(r) => format!("skipped: {}", r),
                            PhaseStatus::Failed(r) => format!("failed: {}", r),
                        },
                    )
                })
                .collect()
        }),
        api_endpoints: api_endpoints.to_vec(),
        attack_paths: attack_paths.to_vec(),
        exploitation_recommendations: exploitation_recommendations.to_vec(),
        redteam: Default::default(),
        hypotheses: Vec::new(),
        ad: ad.clone(),
        privesc: privesc.clone(),
        service_probes: service_probes.clone(),
        nse: nse.clone(),
        // The fixed-phase pipeline does not run the origin hunt; the
        // field stays empty rather than absent so the renderer can rely
        // on it.
        cdn: None,
        coverage: Vec::new(),
        scope_denials: Vec::new(),
        egress_profile: String::new(),
        egress_hosts: Vec::new(),
        plan: None,
        subagents: Vec::new(),
        adjudication: None,
        rejected_findings: Vec::new(),
        // The fixed-phase pipeline has no OODA loop, so it has no agent
        // gap list and no terminal decision to report. The fields stay
        // empty rather than absent so the renderer can rely on them.
        coverage_gaps: Vec::new(),
        completion_reason: String::new(),
        evidence: Default::default(),
        discovery_artifacts: Vec::new(),
    }
}

pub async fn send_probe() -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod send_tests {
    #[test]
    fn run_scan_future_is_send() {
        fn assert_send<T: Send>(_: T) {}
        let opts = super::Opts::default();
        let cfg = crate::config::Config::default();
        let shared = crate::state::SharedState::new("t".into());
        assert_send(super::run_scan("t", &opts, &cfg, shared, None));
    }
}

#[cfg(test)]
mod axfr_tests {
    use crate::types::{DnsRecord, DnsResults, Severity};

    fn dns_with(axfr: bool) -> DnsResults {
        DnsResults {
            records: vec![DnsRecord {
                rtype: "A".into(),
                name: "www.example.com".into(),
                value: "203.0.113.10".into(),
                ttl: Some(300),
            }],
            axfr_servers: vec!["ns1.example.com".into()],
            axfr_records: if axfr {
                vec![
                    DnsRecord {
                        rtype: "A".into(),
                        name: "www.example.com".into(),
                        value: "203.0.113.10".into(),
                        ttl: Some(300),
                    },
                    DnsRecord {
                        rtype: "A".into(),
                        name: "internal-build.example.com".into(),
                        value: "10.0.0.7".into(),
                        ttl: Some(300),
                    },
                ]
            } else {
                vec![]
            },
            axfr_success: axfr,
            axfr_note: if axfr {
                "AXFR accepted".into()
            } else {
                "refused on all NS".into()
            },
            wildcard: Some("*.example.com".into()),
            resolver_note: String::new(),
        }
    }

    /// A successful zone transfer is a Critical, CONFIRMED finding.
    ///
    /// It used to live only in the live feed, so the operator's report — the
    /// actual deliverable — omitted the most complete information disclosure
    /// the engagement could have produced.
    #[test]
    fn a_successful_axfr_becomes_a_critical_confirmed_finding() {
        let v = super::axfr_vuln("example.com", &dns_with(true))
            .expect("a successful AXFR must produce a finding");
        assert_eq!(v.severity, Severity::Critical);
        assert_eq!(v.confidence, "CONFIRMED");
        assert_eq!(v.affected, "example.com");
        assert!(
            v.evidence.contains("ns1.example.com"),
            "evidence names the server"
        );
        assert!(
            v.evidence.contains("2 record(s) returned"),
            "evidence states the measured impact: {}",
            v.evidence
        );
        assert!(
            v.evidence.contains("internal-build.example.com"),
            "evidence quotes a leaked record: {}",
            v.evidence
        );
        assert_eq!(v.remediation_priority, Some(10));
        assert!(!v.next_steps.is_empty());
    }

    /// A refused zone transfer is a clean surface, not a finding.
    #[test]
    fn a_refused_axfr_produces_no_finding() {
        assert!(super::axfr_vuln("example.com", &dns_with(false)).is_none());
    }

    /// The finding must carry a reproduction command.
    #[test]
    fn the_axfr_finding_is_reproducible() {
        let v = super::axfr_vuln("example.com", &dns_with(true)).unwrap();
        assert!(
            v.exploit_sources.iter().any(|s| s.contains("dig AXFR")),
            "the finding must cite the exact command that proves it: {:?}",
            v.exploit_sources
        );
    }
}
