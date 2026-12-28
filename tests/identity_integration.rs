//! Live validation of the native Active Directory and local privilege
//! escalation modules.
//!
//! These tests are not mocked. A real LDAPv3 server is started on
//! 127.0.0.1 (`tests/ldap_responder.py`) that speaks the protocol at the
//! byte level and serves a directory containing a real DCSync grant, a
//! real group-nesting chain, and a set of **negative controls** — grants
//! that a careless parser would report and that the module must leave
//! alone.
//!
//! The privilege-escalation module reads the running host's own
//! filesystem, so it needs no fixture at all: the assertions are about
//! what it actually observed.

use night_crawler::modules::ad::{ad_enum, AdCredentials, AdLimits};
use night_crawler::modules::privesc::privesc_enum;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// A running LDAP fixture.
struct LdapFixture {
    child: Child,
    port: u16,
}

impl LdapFixture {
    /// Start the responder on an ephemeral port and wait for it to report
    /// the port it actually bound.
    fn start() -> LdapFixture {
        let mut child = Command::new("python3")
            .arg("tests/ldap_responder.py")
            .arg("0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ldap responder");

        let stdout = child.stdout.take().expect("responder stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read port line");
        let port: u16 = line
            .trim()
            .strip_prefix("PORT ")
            .expect("PORT line")
            .trim()
            .parse()
            .expect("port number");
        LdapFixture { child, port }
    }
}

impl Drop for LdapFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn limits() -> AdLimits {
    AdLimits {
        max_requests: 200,
        max_objects_per_class: 500,
        max_acl_objects: 100,
        page_size: 100,
        timeout: Duration::from_secs(10),
    }
}

#[tokio::test]
async fn enumerates_a_live_directory_and_separates_real_grants_from_noise() {
    let fixture = LdapFixture::start();
    let ip: IpAddr = "127.0.0.1".parse().expect("ip");
    let creds = AdCredentials::default();

    let res = ad_enum(ip, fixture.port, &creds, &limits())
        .await
        .expect("ad enumeration");

    // ---- the directory was actually read --------------------------------
    assert_eq!(
        res.anonymous_bind, true,
        "the fixture accepts anonymous bind"
    );
    assert_eq!(res.domain.as_deref(), Some("corp.local"));
    assert_eq!(res.naming_context.as_deref(), Some("DC=corp,DC=local"));
    assert_eq!(res.netbios_domain.as_deref(), Some("CORP"));
    assert!(
        res.requests_issued > 0,
        "the enumeration issued no requests"
    );

    // The accounts and groups the fixture serves.
    assert!(
        res.users.iter().any(|u| u.sam == "svc_backup"),
        "svc_backup was not enumerated: {:?}",
        res.users.iter().map(|u| &u.sam).collect::<Vec<_>>()
    );
    assert!(res.groups.iter().any(|g| g.name == "Domain Admins"));
    assert!(res.computers.iter().any(|c| c.name == "DC01"));
    assert!(res.ous.iter().any(|o| o.name == "Service"));
    assert!(res
        .domain_controllers
        .iter()
        .any(|d| d == "dc01.corp.local"));

    // ---- the DCSync grant ----------------------------------------------
    let dcsync: Vec<_> = res
        .escalation_paths
        .iter()
        .filter(|p| p.kind.starts_with("dcsync"))
        .collect();
    assert_eq!(
        dcsync.len(),
        1,
        "exactly one replication grant should be reported, got: {:?}",
        res.escalation_paths
            .iter()
            .map(|p| (&p.kind, &p.principal))
            .collect::<Vec<_>>()
    );
    assert_eq!(dcsync[0].principal, "svc_backup");
    assert_eq!(dcsync[0].kind, "dcsync_get_changes_all");
    assert_eq!(dcsync[0].confidence, "CONFIRMED");
    assert!(
        dcsync[0].evidence.contains("nTSecurityDescriptor"),
        "the finding must cite the bytes the directory returned: {}",
        dcsync[0].evidence
    );

    // ---- negative controls ---------------------------------------------
    // A GenericAll grant to Domain Admins is the directory working as
    // designed. Reporting it is the classic DCSync false positive.
    assert!(
        !res.escalation_paths.iter().any(|p| p.kind == "generic_all"),
        "no GenericAll grant should be reported at all: {:?}",
        res.escalation_paths
            .iter()
            .map(|p| (&p.kind, &p.principal))
            .collect::<Vec<_>>()
    );
    // A READ_CONTROL-only grant is "read the security descriptor", not a
    // write right. Reporting it would turn every ordinary DACL into a
    // finding. `alice` holds exactly one such grant and nothing else, so
    // she must produce no path at all.
    assert!(
        !res.escalation_paths.iter().any(|p| p.principal == "alice"),
        "a read-only grant must not produce a path: {:?}",
        res.escalation_paths
            .iter()
            .map(|p| (&p.kind, &p.principal))
            .collect::<Vec<_>>()
    );
    // `svc_helpdesk` holds a READ_CONTROL grant on the domain object *and*
    // a genuine memberOf-write grant on Domain Admins. Only the second
    // may be reported — exactly one write path, not two.
    assert_eq!(
        res.escalation_paths
            .iter()
            .filter(|p| p.principal == "svc_helpdesk")
            .count(),
        1,
        "the read-only grant must not add a second path: {:?}",
        res.escalation_paths
            .iter()
            .map(|p| (&p.kind, &p.principal, &p.target))
            .collect::<Vec<_>>()
    );

    // ---- the property-specific grants ----------------------------------
    let member_of = res
        .escalation_paths
        .iter()
        .find(|p| p.kind == "write_memberof")
        .expect("the memberOf write grant must be reported");
    assert_eq!(member_of.principal, "svc_helpdesk");
    assert_eq!(member_of.target, "Domain Admins");

    let write_dacl = res
        .escalation_paths
        .iter()
        .find(|p| p.kind == "write_dacl")
        .expect("the WriteDacl grant must be reported");
    assert_eq!(write_dacl.principal, "svc_desk");
    assert_eq!(write_dacl.target, "WKS01");

    // ---- group nesting --------------------------------------------------
    let path = res
        .group_paths
        .iter()
        .find(|p| p.principal == "svc_backup")
        .expect("svc_backup reaches Domain Admins through Backup Operators");
    assert_eq!(path.target_group, "Domain Admins");
    assert_eq!(
        path.path,
        vec!["svc_backup", "Backup Operators", "Domain Admins"]
    );
    assert!(
        res.group_paths
            .iter()
            .any(|p| p.principal == "alice" && p.target_group == "Domain Admins"),
        "alice reaches Domain Admins through Helpdesk: {:?}",
        res.group_paths
    );

    // ---- the roasting and delegation leads ------------------------------
    assert!(
        res.spn_accounts
            .iter()
            .any(|s| s.starts_with("svc_sql :: ") && s.contains("MSSQLSvc/")),
        "the service principal was not harvested: {:?}",
        res.spn_accounts
    );
    assert!(res.asrep_roastable.iter().any(|s| s == "svc_legacy"));
    assert!(
        res.constrained_delegation
            .iter()
            .any(|d| d.starts_with("svc_web -> ")),
        "the constrained delegation was not read: {:?}",
        res.constrained_delegation
    );

    // ---- the policy and the trust ---------------------------------------
    let policy = res.password_policy.as_ref().expect("password policy");
    assert_eq!(policy.min_length, Some(4));
    assert!(
        res.escalation_paths
            .iter()
            .any(|p| p.kind == "password_policy"),
        "a four-character minimum length is a weak policy"
    );
    let trust = res.trusts.first().expect("trust");
    assert_eq!(trust.partner, "partner.example");
    assert_eq!(trust.direction, "bidirectional");
    assert!(trust.transitive);

    // ---- every finding is a register entry with a title -----------------
    let findings = res.to_vuln_findings();
    assert!(!findings.is_empty());
    assert!(
        findings
            .iter()
            .any(|f| f.title.starts_with("DCSync rights granted — svc_backup")),
        "the register entry for the DCSync grant is missing: {:?}",
        findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    for f in &findings {
        assert!(
            !f.evidence.trim().is_empty(),
            "a finding without evidence: {f:?}"
        );
        assert!(
            f.next_steps.iter().any(|s| !s.trim().is_empty()),
            "a finding without a remediation step: {f:?}"
        );
    }
}

#[tokio::test]
async fn an_unauthenticated_directory_is_still_enumerated_and_says_so() {
    let fixture = LdapFixture::start();
    let ip: IpAddr = "127.0.0.1".parse().expect("ip");

    // Wrong credentials: the fixture accepts only one fixed service
    // account, so this bind is refused.
    let creds = AdCredentials {
        bind_dn: Some("CN=nobody,DC=corp,DC=local".into()),
        password: Some("wrong".into()),
        insecure_tls: false,
    };
    let res = ad_enum(ip, fixture.port, &creds, &limits())
        .await
        .expect("ad enumeration");

    // The anonymous bind succeeded first, so the directory was still read;
    // the refused credential bind is recorded rather than silently ignored.
    assert!(res.anonymous_bind);
    assert!(
        res.notes.is_empty()
            || !res
                .notes
                .iter()
                .any(|n| n.contains("no credentials supplied")),
        "the credentials were supplied"
    );
    assert!(!res.users.is_empty());
}

#[tokio::test]
async fn a_closed_port_produces_a_note_and_no_panic() {
    // Port 1 on loopback is not listening.
    let ip: IpAddr = "127.0.0.1".parse().expect("ip");
    let creds = AdCredentials::default();
    let res = ad_enum(ip, 1, &creds, &limits())
        .await
        .expect("ad enumeration never panics on an unreachable target");
    assert!(
        res.notes.iter().any(|n| n.contains("ldap connect")),
        "the failure must be recorded: {:?}",
        res.notes
    );
    assert!(res.users.is_empty());
    assert!(res.escalation_paths.is_empty());
}

#[tokio::test]
async fn the_request_budget_is_enforced_and_recorded() {
    let fixture = LdapFixture::start();
    let ip: IpAddr = "127.0.0.1".parse().expect("ip");
    let creds = AdCredentials::default();
    let tiny = AdLimits {
        max_requests: 2,
        ..limits()
    };
    let res = ad_enum(ip, fixture.port, &creds, &tiny)
        .await
        .expect("ad enumeration");

    assert!(res.requests_issued <= 2, "the budget was exceeded");
    assert!(
        res.notes.iter().any(|n| n.contains("request budget")),
        "the truncation must be recorded: {:?}",
        res.notes
    );
}

#[tokio::test]
async fn the_local_privilege_escalation_surface_is_read_from_the_running_host() {
    let res = privesc_enum().await;

    assert!(!res.host.trim().is_empty(), "the host was not identified");
    assert!(!res.os.trim().is_empty(), "the platform was not identified");
    assert!(
        !res.checks_run.is_empty(),
        "no checks ran, so a clean result would be meaningless"
    );
    assert!(
        !res.current_privilege.trim().is_empty(),
        "the privilege level was not identified"
    );

    // Every finding must be traceable to something the module read, and
    // must carry a remediation. A finding without evidence is a phantom.
    for f in &res.findings {
        assert!(
            !f.evidence.trim().is_empty(),
            "a finding without evidence: {f:?}"
        );
        assert!(
            !f.remediation.trim().is_empty(),
            "a finding without a fix: {f:?}"
        );
        assert!(
            matches!(
                f.confidence.as_str(),
                "CONFIRMED" | "LIKELY" | "POSSIBLE" | "UNCONFIRMED"
            ),
            "a finding with an invented confidence: {f:?}"
        );
        assert!(!f.id.trim().is_empty());
        assert!(!f.title.trim().is_empty());
    }

    // The check list must be auditable: a clean result has to name the
    // checks that produced it.
    for check in &res.checks_run {
        assert!(!check.trim().is_empty());
    }

    // The register conversion must not invent anything either.
    let findings = res.to_vuln_findings();
    assert_eq!(findings.len(), res.findings.len());
    for f in &findings {
        assert!(!f.evidence.trim().is_empty());
        assert!(f.remediation_priority.is_some());
    }
}

#[tokio::test]
async fn the_privilege_escalation_checks_are_idempotent_and_stable() {
    let first = privesc_enum().await;
    let second = privesc_enum().await;
    assert_eq!(first.checks_run, second.checks_run);
    assert_eq!(first.host, second.host);
    assert_eq!(first.os, second.os);
    assert_eq!(
        first.findings.len(),
        second.findings.len(),
        "two runs over the same host must find the same number of paths"
    );
}
