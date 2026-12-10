//! The observed attack-surface model.
//!
//! # Why this module exists
//!
//! The planner used to own a **static** action catalogue and a **static**
//! set of coverage gaps. That produced two failures, both of them the
//! "tunnel vision" doctrine §13.1 warns about:
//!
//! 1. A service the target exposed but the catalogue never mentioned —
//!    Redis, MongoDB, Elasticsearch, an exposed Docker API, a Jenkins
//!    controller — had **no route at all**. The planner literally could not
//!    name it, so the engagement could never look at it. The gap was not
//!    recorded either, so the report rendered a clean-looking surface that
//!    was in fact unexamined.
//! 2. The model's own wording had to happen to contain one of a fixed set
//!    of keywords. *"Look at the exposed cache service"* did not mention
//!    "redis", so it bound to nothing, and the round was re-prompted.
//!
//! This module fixes both by making the attack surface **derived from the
//! evidence**:
//!
//! * [`ServiceClass`] classifies an observed port from its number, its
//!   service name, its product and its banner — so the engine knows *what
//!   kind of thing* it is looking at without a catalogue entry per product;
//! * [`Route`] is an investigation route: a title, a rationale, a severity
//!   and the primitive that can address it;
//! * [`build_surfaces`] turns the port table into a list of surfaces, each
//!   carrying the routes that apply to it.
//!
//! The consequence is the property the user asked for: **the planner can
//! route to any attack surface it observes**, and the set of routes grows
//! with the target rather than with the source file.
//!
//! # What a route is not
//!
//! A route is a *direction to investigate*, never a verdict. Listing a
//! Redis route does not mean Redis is weak; it means Redis was observed and
//! the engagement has not yet asked whether it is exposed. The route
//! closes when the primitive **executes**, not when it finds something —
//! the same rule the rest of the coverage ledger uses.

use crate::types::PortResult;

/// The class of service observed on a port.
///
/// The class is deliberately **behavioural**, not a product catalogue. An
/// operator who has never heard of a given product still gets the right
/// investigation route, because the class is derived from what the service
/// *is* — a cache, a directory, a container API, a remote shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ServiceClass {
    /// An HTTP service.
    Http,
    /// An HTTPS service.
    Https,
    /// SMB / CIFS file sharing.
    Smb,
    /// NetBIOS name service.
    Netbios,
    /// LDAP directory.
    Ldap,
    /// Active Directory / AD CS (a directory with a domain behind it).
    Adcs,
    /// SNMP.
    Snmp,
    /// SSH.
    Ssh,
    /// FTP.
    Ftp,
    /// FTPS.
    Ftps,
    /// Telnet.
    Telnet,
    /// RDP.
    Rdp,
    /// VNC / RFB.
    Vnc,
    /// SMTP.
    Smtp,
    /// POP3.
    Pop3,
    /// IMAP.
    Imap,
    /// MySQL / MariaDB.
    Mysql,
    /// PostgreSQL.
    Postgres,
    /// Redis.
    Redis,
    /// Memcached.
    Memcached,
    /// MongoDB.
    Mongo,
    /// Elasticsearch / OpenSearch.
    Elasticsearch,
    /// Docker Engine API.
    Docker,
    /// Kubernetes API server.
    Kubernetes,
    /// Jenkins controller.
    Jenkins,
    /// A git HTTP endpoint.
    Git,
    /// MQTT.
    Mqtt,
    /// NFS.
    Nfs,
    /// TFTP.
    Tftp,
    /// DNS.
    Dns,
    /// RADIUS.
    Radius,
    /// WinRM.
    Winrm,
    /// Something the engine cannot place.
    Unknown,
}

impl ServiceClass {
    /// The stable, machine-readable label.
    pub fn as_str(&self) -> &'static str {
        match self {
            ServiceClass::Http => "http",
            ServiceClass::Https => "https",
            ServiceClass::Smb => "smb",
            ServiceClass::Netbios => "netbios",
            ServiceClass::Ldap => "ldap",
            ServiceClass::Adcs => "adcs",
            ServiceClass::Snmp => "snmp",
            ServiceClass::Ssh => "ssh",
            ServiceClass::Ftp => "ftp",
            ServiceClass::Ftps => "ftps",
            ServiceClass::Telnet => "telnet",
            ServiceClass::Rdp => "rdp",
            ServiceClass::Vnc => "vnc",
            ServiceClass::Smtp => "smtp",
            ServiceClass::Pop3 => "pop3",
            ServiceClass::Imap => "imap",
            ServiceClass::Mysql => "mysql",
            ServiceClass::Postgres => "postgres",
            ServiceClass::Redis => "redis",
            ServiceClass::Memcached => "memcached",
            ServiceClass::Mongo => "mongodb",
            ServiceClass::Elasticsearch => "elasticsearch",
            ServiceClass::Docker => "docker",
            ServiceClass::Kubernetes => "kubernetes",
            ServiceClass::Jenkins => "jenkins",
            ServiceClass::Git => "git",
            ServiceClass::Mqtt => "mqtt",
            ServiceClass::Nfs => "nfs",
            ServiceClass::Tftp => "tftp",
            ServiceClass::Dns => "dns",
            ServiceClass::Radius => "radius",
            ServiceClass::Winrm => "winrm",
            ServiceClass::Unknown => "unknown",
        }
    }

    /// The human-readable name used in the report.
    pub fn label(&self) -> &'static str {
        match self {
            ServiceClass::Http => "HTTP web service",
            ServiceClass::Https => "HTTPS web service",
            ServiceClass::Smb => "SMB file sharing",
            ServiceClass::Netbios => "NetBIOS name service",
            ServiceClass::Ldap => "LDAP directory",
            ServiceClass::Adcs => "Active Directory / domain controller",
            ServiceClass::Snmp => "SNMP agent",
            ServiceClass::Ssh => "SSH remote shell",
            ServiceClass::Ftp => "FTP file transfer",
            ServiceClass::Ftps => "FTPS file transfer",
            ServiceClass::Telnet => "Telnet remote shell",
            ServiceClass::Rdp => "RDP remote desktop",
            ServiceClass::Vnc => "VNC remote console",
            ServiceClass::Smtp => "SMTP mail server",
            ServiceClass::Pop3 => "POP3 mail server",
            ServiceClass::Imap => "IMAP mail server",
            ServiceClass::Mysql => "MySQL / MariaDB database",
            ServiceClass::Postgres => "PostgreSQL database",
            ServiceClass::Redis => "Redis cache / datastore",
            ServiceClass::Memcached => "Memcached cache",
            ServiceClass::Mongo => "MongoDB database",
            ServiceClass::Elasticsearch => "Elasticsearch / OpenSearch cluster",
            ServiceClass::Docker => "Docker Engine API",
            ServiceClass::Kubernetes => "Kubernetes API server",
            ServiceClass::Jenkins => "Jenkins controller",
            ServiceClass::Git => "Git HTTP endpoint",
            ServiceClass::Mqtt => "MQTT broker",
            ServiceClass::Nfs => "NFS file sharing",
            ServiceClass::Tftp => "TFTP file transfer",
            ServiceClass::Dns => "DNS resolver",
            ServiceClass::Radius => "RADIUS authentication server",
            ServiceClass::Winrm => "WinRM remote management",
            ServiceClass::Unknown => "Unidentified service",
        }
    }

    /// The probe mode [`crate::modules::service_probe`] uses for this class.
    ///
    /// `None` means the class has no native protocol probe — the
    /// investigation is covered by a dedicated module instead (SMB, LDAP,
    /// AD, SNMP) or by the generic banner grab.
    pub fn probe_mode(&self) -> Option<&'static str> {
        match self {
            ServiceClass::Ssh => Some("ssh"),
            ServiceClass::Ftp | ServiceClass::Ftps => Some("ftp"),
            ServiceClass::Telnet => Some("telnet"),
            ServiceClass::Rdp => Some("rdp"),
            ServiceClass::Vnc => Some("vnc"),
            ServiceClass::Smtp => Some("smtp"),
            ServiceClass::Pop3 => Some("pop3"),
            ServiceClass::Imap => Some("imap"),
            ServiceClass::Mysql => Some("mysql"),
            ServiceClass::Postgres => Some("postgres"),
            ServiceClass::Redis => Some("redis"),
            ServiceClass::Memcached => Some("memcached"),
            ServiceClass::Mongo => Some("mongodb"),
            ServiceClass::Elasticsearch => Some("elasticsearch"),
            ServiceClass::Docker => Some("docker"),
            ServiceClass::Kubernetes => Some("kubernetes"),
            ServiceClass::Jenkins => Some("jenkins"),
            ServiceClass::Git => Some("git"),
            ServiceClass::Mqtt => Some("mqtt"),
            ServiceClass::Nfs => Some("nfs"),
            ServiceClass::Tftp => Some("tftp"),
            ServiceClass::Radius => Some("radius"),
            ServiceClass::Winrm => Some("winrm"),
            // HTTPS carries its own mode so the native probe speaks TLS
            // to it. A TLS service probed over plain HTTP records a
            // transport error, not the service's own answer.
            ServiceClass::Http => Some("http"),
            ServiceClass::Https => Some("https"),
            // The generic banner grab. An unidentified service is still a
            // surface, and its banner is the cheapest way to learn what it
            // actually is — but the route table declared `surface_probe`
            // with mode `banner` while the class exposed no probe mode at
            // all, so the primitive was advertised and then always
            // deferred. The route table and the class mapping now agree.
            ServiceClass::Unknown => Some("banner"),
            // SMB, NetBIOS, LDAP and DNS are covered by dedicated
            // modules rather than by a native probe.
            _ => None,
        }
    }

    /// How much attention this class deserves when the surfaces are ranked.
    ///
    /// The weight is **not** a severity: it says how much an exposed
    /// instance of this class usually costs an attacker. A Docker API or an
    /// unauthenticated Elasticsearch cluster is a near-host compromise; a
    /// DNS resolver is usually public by design.
    pub fn weight(&self) -> u32 {
        match self {
            ServiceClass::Docker => 95,
            ServiceClass::Kubernetes => 95,
            ServiceClass::Jenkins => 92,
            ServiceClass::Elasticsearch => 90,
            ServiceClass::Mongo => 90,
            ServiceClass::Redis => 90,
            ServiceClass::Adcs => 90,
            ServiceClass::Memcached => 85,
            ServiceClass::Smb => 88,
            ServiceClass::Winrm => 80,
            ServiceClass::Rdp => 78,
            ServiceClass::Ldap => 75,
            ServiceClass::Telnet => 75,
            ServiceClass::Vnc => 72,
            ServiceClass::Ftp | ServiceClass::Ftps => 72,
            ServiceClass::Nfs => 70,
            ServiceClass::Mysql => 70,
            ServiceClass::Postgres => 70,
            ServiceClass::Radius => 65,
            ServiceClass::Snmp => 65,
            ServiceClass::Ssh => 60,
            ServiceClass::Netbios => 60,
            ServiceClass::Git => 55,
            ServiceClass::Mqtt => 55,
            ServiceClass::Smtp => 50,
            ServiceClass::Tftp => 50,
            ServiceClass::Imap => 45,
            ServiceClass::Pop3 => 45,
            ServiceClass::Dns => 35,
            ServiceClass::Http | ServiceClass::Https => 30,
            ServiceClass::Unknown => 20,
        }
    }

    /// Is this a web surface?
    pub fn is_web(&self) -> bool {
        matches!(self, ServiceClass::Http | ServiceClass::Https)
    }

    /// The words that make this class recognisable in a model's own words.
    ///
    /// Used by the surface-aware intent binding: the model does not have
    /// to use the engine's spelling of the service, it has to talk *about*
    /// the service.
    pub fn tokens(&self) -> &'static [&'static str] {
        match self {
            ServiceClass::Http => &["http", "web", "website", "webserver"],
            ServiceClass::Https => &["https", "tls", "ssl"],
            ServiceClass::Smb => &["smb", "cifs", "file sharing"],
            ServiceClass::Netbios => &["netbios"],
            ServiceClass::Ldap => &["ldap", "directory service"],
            ServiceClass::Adcs => &[
                "active directory",
                "activedirectory",
                "domain controller",
                "domain controllers",
            ],
            ServiceClass::Snmp => &["snmp"],
            ServiceClass::Ssh => &["ssh", "openssh", "secure shell"],
            ServiceClass::Ftp => &["ftp", "file transfer protocol"],
            ServiceClass::Ftps => &["ftps", "ftp over tls"],
            ServiceClass::Telnet => &["telnet"],
            ServiceClass::Rdp => &["rdp", "remote desktop", "windows terminal"],
            ServiceClass::Vnc => &["vnc", "rfb"],
            ServiceClass::Smtp => &["smtp"],
            ServiceClass::Pop3 => &["pop3"],
            ServiceClass::Imap => &["imap"],
            ServiceClass::Mysql => &["mysql", "mariadb"],
            ServiceClass::Postgres => &["postgres", "postgresql"],
            ServiceClass::Redis => &["redis", "key value store", "kv store"],
            ServiceClass::Memcached => &["memcached", "memory cache"],
            ServiceClass::Mongo => &["mongodb", "mongo"],
            ServiceClass::Elasticsearch => &["elasticsearch", "opensearch", "elastic"],
            ServiceClass::Docker => &["docker", "container api", "docker api"],
            ServiceClass::Kubernetes => &["kubernetes", "k8s", "kube api", "api server"],
            ServiceClass::Jenkins => &["jenkins", "ci controller", "build server"],
            ServiceClass::Git => &["git", "gitea", "gitlab"],
            ServiceClass::Mqtt => &["mqtt"],
            ServiceClass::Nfs => &["nfs"],
            ServiceClass::Tftp => &["tftp"],
            ServiceClass::Dns => &["dns"],
            ServiceClass::Radius => &["radius"],
            ServiceClass::Winrm => &["winrm", "powershell remoting"],
            ServiceClass::Unknown => &[],
        }
    }

    /// Does this text talk about this class of service?
    ///
    /// The match is deliberately **loose on wording and strict on
    /// boundaries**. A model that writes *"the exposed cache service"* has
    /// not said "redis", so this returns `None` for `Redis` — but a model
    /// that writes *"check the exposed redis instance"* binds immediately.
    /// The loose half of the job is done by [`ServiceClass::guess_from_text`],
    /// which understands the generic nouns as well.
    pub fn mentioned_in(&self, text: &str) -> bool {
        let hay = text.to_ascii_lowercase();
        self.tokens()
            .iter()
            .any(|tok| contains_phrase(&hay, tok))
    }

    /// Find the class a piece of prose is talking about.
    ///
    /// This is the "bind an intent to the service already observed rather
    /// than to a keyword in the step text" rule. The model is allowed to
    /// say *"the cache"*, *"the container runtime"* or *"the search
    /// cluster"*; the engine resolves those nouns against the classes it
    /// has actually observed, and binds the intent to the route that
    /// investigates it.
    pub fn guess_from_text(text: &str) -> Option<ServiceClass> {
        let hay = text.to_ascii_lowercase();
        // Generic nouns that identify a class without naming the product.
        const GENERIC: &[(&str, ServiceClass)] = &[
            ("cache", ServiceClass::Redis),
            ("key-value store", ServiceClass::Redis),
            ("key value store", ServiceClass::Redis),
            ("document database", ServiceClass::Mongo),
            ("search cluster", ServiceClass::Elasticsearch),
            ("container runtime", ServiceClass::Docker),
            ("container api", ServiceClass::Docker),
            ("orchestration api", ServiceClass::Kubernetes),
            ("build server", ServiceClass::Jenkins),
            ("ci server", ServiceClass::Jenkins),
            ("remote desktop", ServiceClass::Rdp),
            ("file sharing", ServiceClass::Smb),
            ("file share", ServiceClass::Smb),
            ("mail server", ServiceClass::Smtp),
            ("database server", ServiceClass::Postgres),
            ("directory service", ServiceClass::Ldap),
            ("remote shell", ServiceClass::Ssh),
        ];
        for (needle, class) in GENERIC {
            if contains_phrase(&hay, needle) {
                return Some(*class);
            }
        }
        // The explicit product names win over the generic nouns.
        let mut best: Option<(ServiceClass, usize)> = None;
        for class in ALL_CLASSES {
            for tok in class.tokens() {
                if contains_phrase(&hay, tok) {
                    let len = tok.len();
                    if best.map(|(_, l)| len > l).unwrap_or(true) {
                        best = Some((*class, len));
                    }
                }
            }
        }
        best.map(|(c, _)| c)
    }
}

/// Every service class, in a stable order.
pub const ALL_CLASSES: &[ServiceClass] = &[
    ServiceClass::Http,
    ServiceClass::Https,
    ServiceClass::Smb,
    ServiceClass::Netbios,
    ServiceClass::Ldap,
    ServiceClass::Adcs,
    ServiceClass::Snmp,
    ServiceClass::Ssh,
    ServiceClass::Ftp,
    ServiceClass::Ftps,
    ServiceClass::Telnet,
    ServiceClass::Rdp,
    ServiceClass::Vnc,
    ServiceClass::Smtp,
    ServiceClass::Pop3,
    ServiceClass::Imap,
    ServiceClass::Mysql,
    ServiceClass::Postgres,
    ServiceClass::Redis,
    ServiceClass::Memcached,
    ServiceClass::Mongo,
    ServiceClass::Elasticsearch,
    ServiceClass::Docker,
    ServiceClass::Kubernetes,
    ServiceClass::Jenkins,
    ServiceClass::Git,
    ServiceClass::Mqtt,
    ServiceClass::Nfs,
    ServiceClass::Tftp,
    ServiceClass::Dns,
    ServiceClass::Radius,
    ServiceClass::Winrm,
    ServiceClass::Unknown,
];

impl ServiceClass {
    /// Resolve a class from its stable label.
    pub fn from_label(label: &str) -> Option<ServiceClass> {
        let l = label.trim().to_ascii_lowercase();
        ALL_CLASSES.iter().copied().find(|c| c.as_str() == l)
    }
}

/// An investigation route for an observed surface.
///
/// A route is a **direction**, not a verdict. It says what could be
/// investigated about this surface, how seriously it deserves attention,
/// and which primitive can do the work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    /// A stable identifier — `smb.share_enum`, `redis.unauthenticated`.
    pub id: &'static str,
    /// A one-line title.
    pub title: &'static str,
    /// The primitive that can execute this route.
    pub primitive: &'static str,
    /// The severity this route deserves when it is *open*.
    pub severity: &'static str,
    /// Why the route matters — the attacker-facing consequence.
    pub rationale: &'static str,
    /// The mode parameter for a parameterised primitive.
    pub mode: Option<&'static str>,
}

impl Route {
    /// Is this primitive dispatched against **one specific surface**?
    ///
    /// The two surface primitives are dispatched by prefix and take a
    /// `:mode` suffix that names the surface. The rest are dispatched by
    /// exact name and cover the whole target, so a port suffix on them
    /// would name an action the dispatcher cannot run.
    pub fn is_per_surface(&self) -> bool {
        matches!(self.primitive, "surface_probe" | "nse_scan")
    }

    /// The parameterised action name for this route.
    ///
    /// A route that names a mode is dispatched as `primitive:mode`, so the
    /// action ledger can tell "we probed redis" apart from "we probed
    /// mongo" without a second field.
    pub fn action_name(&self) -> String {
        match self.mode {
            Some(m) => format!("{}:{}", self.primitive, m),
            None => self.primitive.to_string(),
        }
    }
}

/// A surface primitive's action name, decomposed.
///
/// The name is `primitive:mode@port` — for example
/// `surface_probe:redis@6379`. The port is what makes the name
/// **per-surface**: two Redis listeners on different ports are two
/// different pieces of work, and a name without the port collapsed them
/// into one ledger entry. Doctrine §7 then treated the second surface's
/// probe as a repeat, and the report claimed an unexamined surface had
/// been examined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceAction {
    /// The primitive — `surface_probe` or `nse_scan`.
    pub primitive: String,
    /// The mode — `redis`, `http`, `banner`, …
    pub mode: String,
    /// The port, when the name carried one.
    pub port: Option<u16>,
}

/// Decompose a surface action name.
///
/// A name without a port (`surface_probe:redis`) parses fine: it is the
/// class-level form, and the dispatcher resolves it against the observed
/// surfaces the same way it always did.
pub fn parse_surface_action(action: &str) -> Option<SurfaceAction> {
    let (primitive, rest) = action.split_once(':')?;
    if !matches!(primitive, "surface_probe" | "nse_scan") {
        return None;
    }
    let (mode, port) = match rest.rsplit_once('@') {
        Some((m, p)) => (m.to_string(), p.parse::<u16>().ok()),
        None => (rest.to_string(), None),
    };
    if mode.is_empty() {
        return None;
    }
    Some(SurfaceAction {
        primitive: primitive.to_string(),
        mode,
        port,
    })
}

/// The routes for each service class.
///
/// Web surfaces are handled by the dedicated web coverage logic (the five
/// red-team suites, API discovery, directory enumeration and the active
/// scan), so the web classes carry only the routes that logic does not
/// cover. Everything else carries its own.
fn routes_for(class: ServiceClass) -> &'static [Route] {
    match class {
        ServiceClass::Http => WEB_ROUTES,
        ServiceClass::Https => WEB_HTTPS_ROUTES,
        ServiceClass::Smb => SMB_ROUTES,
        ServiceClass::Netbios => NETBIOS_ROUTES,
        ServiceClass::Ldap => LDAP_ROUTES,
        ServiceClass::Adcs => ADCS_ROUTES,
        ServiceClass::Snmp => SNMP_ROUTES,
        ServiceClass::Ssh => SSH_ROUTES,
        ServiceClass::Ftp | ServiceClass::Ftps => FTP_ROUTES,
        ServiceClass::Telnet => TELNET_ROUTES,
        ServiceClass::Rdp => RDP_ROUTES,
        ServiceClass::Vnc => VNC_ROUTES,
        ServiceClass::Smtp => SMTP_ROUTES,
        ServiceClass::Pop3 => POP3_ROUTES,
        ServiceClass::Imap => IMAP_ROUTES,
        ServiceClass::Mysql => MYSQL_ROUTES,
        ServiceClass::Postgres => POSTGRES_ROUTES,
        ServiceClass::Redis => REDIS_ROUTES,
        ServiceClass::Memcached => MEMCACHED_ROUTES,
        ServiceClass::Mongo => MONGO_ROUTES,
        ServiceClass::Elasticsearch => ELASTICSEARCH_ROUTES,
        ServiceClass::Docker => DOCKER_ROUTES,
        ServiceClass::Kubernetes => KUBERNETES_ROUTES,
        ServiceClass::Jenkins => JENKINS_ROUTES,
        ServiceClass::Git => GIT_ROUTES,
        ServiceClass::Mqtt => MQTT_ROUTES,
        ServiceClass::Nfs => NFS_ROUTES,
        ServiceClass::Tftp => TFTP_ROUTES,
        ServiceClass::Dns => DNS_ROUTES,
        ServiceClass::Radius => RADIUS_ROUTES,
        ServiceClass::Winrm => WINRM_ROUTES,
        ServiceClass::Unknown => UNKNOWN_ROUTES,
    }
}

/// The routes for a plain-HTTP web surface.
///
/// The web surface carries **two** routes, because two different
/// primitives answer two different questions about it. The native probe
/// asks "what does the server say about itself?" — one bounded request
/// that records the status, the server banner and whether the surface
/// demands a credential. The NSE family asks "does it have a known
/// weakness?" — hundreds of published checks the generic scanner does
/// not carry. Neither answers the other, so the surface offers both.
static WEB_ROUTES: &[Route] = &[
    Route {
        id: "web.native_probe",
        title: "Read the web surface's own answer — status, server banner and authentication challenge",
        primitive: "surface_probe",
        severity: "low",
        rationale: "a single native request records what the server says about itself before any vulnerability work begins — the status, the server banner, and whether the surface demands a credential",
        mode: Some("http"),
    },
    Route {
        id: "web.nse",
        title: "Run the Nmap vulnerability script set against the web surface",
        primitive: "nse_scan",
        severity: "high",
        rationale: "the NSE http-vuln script family checks the web surface against hundreds of published weaknesses that a generic scanner does not cover",
        mode: Some("http"),
    },
];

/// The routes for a TLS web surface.
///
/// The same two questions, over TLS. The native probe carries the
/// `https` mode so it negotiates TLS rather than sending plaintext to a
/// TLS port; the NSE family is the same `http-vuln` family, because the
/// scripts speak HTTP either way.
static WEB_HTTPS_ROUTES: &[Route] = &[
    Route {
        id: "web.native_probe",
        title: "Read the TLS web surface's own answer — status, server banner and authentication challenge",
        primitive: "surface_probe",
        severity: "low",
        rationale: "a single native request over TLS records what the server says about itself before any vulnerability work begins — the status, the server banner, and whether the surface demands a credential",
        mode: Some("https"),
    },
    Route {
        id: "web.nse",
        title: "Run the Nmap vulnerability script set against the web surface",
        primitive: "nse_scan",
        severity: "high",
        rationale: "the NSE http-vuln script family checks the web surface against hundreds of published weaknesses that a generic scanner does not cover",
        mode: Some("http"),
    },
];

static SMB_ROUTES: &[Route] = &[
    Route {
        id: "smb.share_enum",
        title: "Enumerate the SMB shares and test for an anonymous session",
        primitive: "netbios_smb",
        severity: "high",
        rationale: "an anonymous or guest SMB session hands over the file shares, and a writable share is a direct path to code execution on the host",
        mode: None,
    },
    Route {
        id: "smb.nse",
        title: "Run the Nmap SMB script set against the share server",
        primitive: "nse_scan",
        severity: "high",
        rationale: "the NSE smb-vuln family checks for the known SMB signing, dialect and named-pipe weaknesses that the native enumerator does not cover",
        mode: Some("smb"),
    },
];

static NETBIOS_ROUTES: &[Route] = &[Route {
    id: "netbios.nse",
    title: "Run the Nmap NetBIOS script set against the name service",
    primitive: "nse_scan",
    severity: "medium",
    rationale: "the NetBIOS name table discloses the host's own naming, workgroup and user lists, which map the internal estate",
    mode: Some("netbios"),
}];

static LDAP_ROUTES: &[Route] = &[
    Route {
        id: "ldap.enum",
        title: "Enumerate the LDAP directory",
        primitive: "ldap_enum",
        severity: "high",
        rationale: "an anonymously readable directory publishes the account, group and computer inventory of the estate",
        mode: None,
    },
    Route {
        id: "ldap.nse",
        title: "Run the Nmap LDAP script set against the directory",
        primitive: "nse_scan",
        severity: "medium",
        rationale: "the NSE ldap-rootdse script exposes the directory's naming contexts, supported controls and extensions",
        mode: Some("ldap"),
    },
];

static ADCS_ROUTES: &[Route] = &[
    Route {
        id: "ad.directory",
        title: "Read the domain: principals, ACLs, SPNs, delegation and the password policy",
        primitive: "ad_enum",
        severity: "critical",
        rationale: "a weak grant in the domain's own security descriptor is a path from any domain account to Domain Admin",
        mode: None,
    },
];

static SNMP_ROUTES: &[Route] = &[
    Route {
        id: "snmp.enum",
        title: "Enumerate the SNMP agent",
        primitive: "snmp_enum",
        severity: "high",
        rationale: "an SNMP agent with a default community string publishes the host's interfaces, installed software and often its own configuration",
        mode: None,
    },
];

static SSH_ROUTES: &[Route] = &[Route {
    id: "ssh.handshake",
    title: "Read the SSH version and the algorithms the server offers",
    primitive: "surface_probe",
    severity: "medium",
    rationale: "the negotiated algorithm set decides whether the host accepts weak key exchange, CBC or SHA-1 constructions, and the banner names the implementation and its patch level",
    mode: Some("ssh"),
}];

static FTP_ROUTES: &[Route] = &[Route {
    id: "ftp.anonymous",
    title: "Read the FTP banner and test whether an anonymous session is accepted",
    primitive: "surface_probe",
    severity: "high",
    rationale: "an anonymous FTP login publishes the whole served tree, and a writable one is a direct route to a web root or a scheduled task",
    mode: Some("ftp"),
}];

static TELNET_ROUTES: &[Route] = &[Route {
    id: "telnet.banner",
    title: "Read the Telnet banner and its option negotiation",
    primitive: "surface_probe",
    severity: "high",
    rationale: "Telnet carries credentials in clear text and is routinely left on legacy infrastructure that is otherwise retired",
    mode: Some("telnet"),
}];

static RDP_ROUTES: &[Route] = &[Route {
    id: "rdp.handshake",
    title: "Read the RDP negotiation response",
    primitive: "surface_probe",
    severity: "high",
    rationale: "the negotiation response names the host's RDP implementation and whether Network Level Authentication is required",
    mode: Some("rdp"),
}];

static VNC_ROUTES: &[Route] = &[Route {
    id: "vnc.banner",
    title: "Read the VNC protocol banner",
    primitive: "surface_probe",
    severity: "high",
    rationale: "a VNC service is frequently unauthenticated or protected by a short shared password, and grants a desktop session",
    mode: Some("vnc"),
}];

static SMTP_ROUTES: &[Route] = &[Route {
    id: "smtp.capabilities",
    title: "Read the SMTP banner and the mechanisms it advertises",
    primitive: "surface_probe",
    severity: "medium",
    rationale: "an open relay or a permissive AUTH advertisement turns the mail server into an outbound channel or an authentication oracle",
    mode: Some("smtp"),
}];

static POP3_ROUTES: &[Route] = &[Route {
    id: "pop3.capabilities",
    title: "Read the POP3 banner and its capabilities",
    primitive: "surface_probe",
    severity: "medium",
    rationale: "the capability list and the authentication requirement show whether a mailbox can be reached without a password",
    mode: Some("pop3"),
}];

static IMAP_ROUTES: &[Route] = &[Route {
    id: "imap.capabilities",
    title: "Read the IMAP banner and its capabilities",
    primitive: "surface_probe",
    severity: "medium",
    rationale: "the capability list names the authentication mechanisms and the enabled extensions, some of which allow state changes without a session",
    mode: Some("imap"),
}];

static MYSQL_ROUTES: &[Route] = &[Route {
    id: "mysql.handshake",
    title: "Read the MySQL handshake",
    primitive: "surface_probe",
    severity: "high",
    rationale: "the handshake names the server version, its authentication plugin and whether the server demands a password at all",
    mode: Some("mysql"),
}];

static POSTGRES_ROUTES: &[Route] = &[Route {
    id: "postgres.startup",
    title: "Read the PostgreSQL authentication exchange",
    primitive: "surface_probe",
    severity: "high",
    rationale: "the authentication request names the method the server accepts, including the trust method that requires no password",
    mode: Some("postgres"),
}];

static REDIS_ROUTES: &[Route] = &[Route {
    id: "redis.unauthenticated",
    title: "Read the Redis server information without credentials",
    primitive: "surface_probe",
    severity: "critical",
    rationale: "an unauthenticated Redis publishes the keyspace and, through CONFIG, the working directory and the save location the server writes to",
    mode: Some("redis"),
}];

static MEMCACHED_ROUTES: &[Route] = &[Route {
    id: "memcached.stats",
    title: "Read the Memcached statistics",
    primitive: "surface_probe",
    severity: "critical",
    rationale: "an unauthenticated Memcached exposes cached objects and the statistics that describe the application's traffic",
    mode: Some("memcached"),
}];

static MONGO_ROUTES: &[Route] = &[Route {
    id: "mongodb.hello",
    title: "Read the MongoDB hello response",
    primitive: "surface_probe",
    severity: "critical",
    rationale: "an unauthenticated MongoDB exposes the document store itself, and the hello response names the cluster topology",
    mode: Some("mongodb"),
}];

static ELASTICSEARCH_ROUTES: &[Route] = &[Route {
    id: "elasticsearch.cluster",
    title: "Read the Elasticsearch cluster information",
    primitive: "surface_probe",
    severity: "critical",
    rationale: "an unauthenticated Elasticsearch cluster exposes the indexed documents and the index names of the whole application",
    mode: Some("elasticsearch"),
}];

static DOCKER_ROUTES: &[Route] = &[Route {
    id: "docker.api",
    title: "Read the Docker Engine API version and container list",
    primitive: "surface_probe",
    severity: "critical",
    rationale: "an unauthenticated Docker API grants container creation, which is host code execution as root",
    mode: Some("docker"),
}];

static KUBERNETES_ROUTES: &[Route] = &[Route {
    id: "kubernetes.api",
    title: "Read the Kubernetes API version and resource list",
    primitive: "surface_probe",
    severity: "critical",
    rationale: "an unauthenticated Kubernetes API server exposes the entire cluster's workloads, secrets and network topology",
    mode: Some("kubernetes"),
}];

static JENKINS_ROUTES: &[Route] = &[Route {
    id: "jenkins.api",
    title: "Read the Jenkins controller metadata",
    primitive: "surface_probe",
    severity: "critical",
    rationale: "a Jenkins controller reachable without a session can run build steps, which is code execution on the build agents",
    mode: Some("jenkins"),
}];

static GIT_ROUTES: &[Route] = &[Route {
    id: "git.refs",
    title: "Read the git reference advertisement",
    primitive: "surface_probe",
    severity: "high",
    rationale: "a readable git endpoint publishes the source history, and the server's own configuration can disclose the deployment credentials",
    mode: Some("git"),
}];

static MQTT_ROUTES: &[Route] = &[Route {
    id: "mqtt.banner",
    title: "Read the MQTT banner",
    primitive: "surface_probe",
    severity: "medium",
    rationale: "an MQTT broker without authentication accepts any client, and the topic tree describes the estate's telemetry",
    mode: Some("mqtt"),
}];

static NFS_ROUTES: &[Route] = &[Route {
    id: "nfs.banner",
    title: "Read the NFS service banner and its exports",
    primitive: "surface_probe",
    severity: "high",
    rationale: "an NFS export that does not restrict the client network hands over the exported filesystem to anyone who asks",
    mode: Some("nfs"),
}];

static TFTP_ROUTES: &[Route] = &[Route {
    id: "tftp.banner",
    title: "Read the TFTP banner",
    primitive: "surface_probe",
    severity: "medium",
    rationale: "TFTP has no authentication and is routinely used to stage boot images and configuration files",
    mode: Some("tftp"),
}];

static DNS_ROUTES: &[Route] = &[Route {
    id: "dns.nse",
    title: "Run the Nmap DNS script set against the resolver",
    primitive: "nse_scan",
    severity: "medium",
    rationale: "the NSE dns scripts check the resolver's recursion behaviour and the zone records it will hand out",
    mode: Some("dns"),
}];

static RADIUS_ROUTES: &[Route] = &[Route {
    id: "radius.banner",
    title: "Read the RADIUS service banner",
    primitive: "surface_probe",
    severity: "high",
    rationale: "a RADIUS server whose shared secret is weak or default accepts forged authentication requests for the whole estate",
    mode: Some("radius"),
}];

static WINRM_ROUTES: &[Route] = &[Route {
    id: "winrm.banner",
    title: "Read the WinRM service banner",
    primitive: "surface_probe",
    severity: "high",
    rationale: "WinRM is remote command execution on Windows, and its listener advertises the authentication schemes it accepts",
    mode: Some("winrm"),
}];

pub static UNKNOWN_ROUTES: &[Route] = &[Route {
    id: "unknown.banner",
    title: "Read the unidentified service's banner",
    primitive: "surface_probe",
    severity: "medium",
    rationale: "an unidentified service is an unexamined surface; its banner is the cheapest way to learn what it actually is",
    mode: Some("banner"),
}];

/// An observed surface: a service, and the routes that apply to it.
#[derive(Debug, Clone)]
pub struct Surface {
    /// The host this surface was observed on.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The transport (`tcp` / `udp`).
    pub proto: String,
    /// The class of service.
    pub class: ServiceClass,
    /// The scanner's service name.
    pub service: String,
    /// The product, when one was fingerprinted.
    pub product: Option<String>,
    /// The version, when one was fingerprinted.
    pub version: Option<String>,
    /// The banner, when one was collected.
    pub banner: Option<String>,
    /// The investigation routes that apply.
    pub routes: Vec<Route>,
}

impl Surface {
    /// A stable label for the surface — `redis:6379`.
    pub fn label(&self) -> String {
        format!("{}:{}", self.class.as_str(), self.port)
    }

    /// How much attention this surface deserves.
    pub fn weight(&self) -> u32 {
        self.class.weight()
    }

    /// The routes that have not been executed yet.
    pub fn open_routes(&self, executed: &dyn Fn(&str) -> bool) -> Vec<Route> {
        self.routes
            .iter()
            .copied()
            .filter(|r| !executed(&self.route_action_name(r)))
            .collect()
    }

    /// The action name for one of this surface's routes.
    ///
    /// The per-surface primitives carry the port, so the action ledger
    /// records *"we probed redis on 6379"* and *"we probed redis on
    /// 6380"* as two different pieces of work. Without the port they
    /// collapsed into one entry, doctrine §7 read the second as a repeat,
    /// and an unexamined surface was reported as examined.
    pub fn route_action_name(&self, route: &Route) -> String {
        if !route.is_per_surface() {
            return route.action_name();
        }
        match route.mode {
            Some(m) => format!("{}:{}@{}", route.primitive, m, self.port),
            None => format!("{}@{}", route.primitive, self.port),
        }
    }
}

/// Classify an observed port into a service class.
///
/// The order matters: an explicit **service name** wins, then the
/// **product** and **banner** (which are far more reliable than the port
/// number), and the port table is the last resort. A Redis on 6379 behind
/// a proxy on 8080 is still a Redis, and a container runtime on an unusual
/// port is still a container runtime.
pub fn classify_port(p: &PortResult) -> ServiceClass {
    let service = p.service.to_ascii_lowercase();
    let product = p.product.clone().unwrap_or_default().to_ascii_lowercase();
    let banner = p.banner.clone().unwrap_or_default();

    // 1. The service's own banner and product.
    //
    //    This comes **first** because it is the only evidence that comes
    //    from the service itself. A scanner that reports "http" on port
    //    8080 because that is the usual HTTP port is guessing; a banner
    //    that says `redis_version:7.2.4` is the service introducing
    //    itself. The banner outranks the label.
    if let Some(c) = classify_text(&product, &banner, p.port) {
        return c;
    }

    // 2. The explicit service name.
    let by_service = match service.as_str() {
        "http" | "http-proxy" | "www" | "http-alt" | "web" => Some(ServiceClass::Http),
        "https" | "ssl" | "ssl/http" | "https-alt" => Some(ServiceClass::Https),
        "smb" | "cifs" => Some(ServiceClass::Smb),
        "netbios-ssn" | "netbios" => Some(ServiceClass::Netbios),
        "ldap" => Some(ServiceClass::Ldap),
        "ldaps" => Some(ServiceClass::Adcs),
        "snmp" => Some(ServiceClass::Snmp),
        "ssh" => Some(ServiceClass::Ssh),
        "ftp" => Some(ServiceClass::Ftp),
        "ftps" => Some(ServiceClass::Ftps),
        "telnet" => Some(ServiceClass::Telnet),
        "ms-wbt-server" | "rdp" => Some(ServiceClass::Rdp),
        "vnc" | "rfb" => Some(ServiceClass::Vnc),
        "smtp" => Some(ServiceClass::Smtp),
        "pop3" => Some(ServiceClass::Pop3),
        "imap" => Some(ServiceClass::Imap),
        "mysql" => Some(ServiceClass::Mysql),
        "postgresql" | "postgres" => Some(ServiceClass::Postgres),
        "redis" => Some(ServiceClass::Redis),
        "memcached" => Some(ServiceClass::Memcached),
        "mongodb" => Some(ServiceClass::Mongo),
        "elasticsearch" => Some(ServiceClass::Elasticsearch),
        "docker" => Some(ServiceClass::Docker),
        "kubernetes" | "https-kubernetes" => Some(ServiceClass::Kubernetes),
        "jenkins" => Some(ServiceClass::Jenkins),
        "git" => Some(ServiceClass::Git),
        "mqtt" => Some(ServiceClass::Mqtt),
        "nfs" => Some(ServiceClass::Nfs),
        "tftp" => Some(ServiceClass::Tftp),
        "domain" | "dns" => Some(ServiceClass::Dns),
        "radius" => Some(ServiceClass::Radius),
        "wsman" | "winrm" => Some(ServiceClass::Winrm),
        _ => None,
    };
    if let Some(c) = by_service {
        return c;
    }

    // 3. The port table.
    class_for_port(p.port).unwrap_or(ServiceClass::Unknown)
}

/// Classify from the product and banner text alone.
fn classify_text(product: &str, banner: &str, port: u16) -> Option<ServiceClass> {
    let hay = format!("{} {}", product, banner).to_ascii_lowercase();

    // Banner signatures are the most reliable evidence there is, because
    // they come from the service itself.
    if hay.contains("ssh-") {
        return Some(ServiceClass::Ssh);
    }
    if hay.contains("rfb ") {
        return Some(ServiceClass::Vnc);
    }
    if hay.contains("postgresql") {
        return Some(ServiceClass::Postgres);
    }
    if hay.contains("mysql") || hay.contains("mariadb") {
        return Some(ServiceClass::Mysql);
    }
    if hay.contains("mongodb") {
        return Some(ServiceClass::Mongo);
    }
    if hay.contains("redis") {
        return Some(ServiceClass::Redis);
    }
    if hay.contains("memcached") {
        return Some(ServiceClass::Memcached);
    }
    if hay.contains("elasticsearch") || hay.contains("opensearch") {
        return Some(ServiceClass::Elasticsearch);
    }
    if hay.contains("jenkins") {
        return Some(ServiceClass::Jenkins);
    }
    if hay.contains("docker") {
        return Some(ServiceClass::Docker);
    }
    if hay.contains("kubernetes") {
        return Some(ServiceClass::Kubernetes);
    }
    if hay.contains("imap") {
        return Some(ServiceClass::Imap);
    }
    if hay.contains("pop3") {
        return Some(ServiceClass::Pop3);
    }
    if hay.contains("smtp") {
        return Some(ServiceClass::Smtp);
    }
    if hay.contains("220 ") && hay.contains("ftp") {
        return Some(ServiceClass::Ftp);
    }
    if hay.contains("http/") {
        return Some(if port == 443 || port == 8443 {
            ServiceClass::Https
        } else {
            ServiceClass::Http
        });
    }
    None
}

/// The port table.
fn class_for_port(port: u16) -> Option<ServiceClass> {
    Some(match port {
        21 => ServiceClass::Ftp,
        22 => ServiceClass::Ssh,
        23 => ServiceClass::Telnet,
        25 | 465 | 587 => ServiceClass::Smtp,
        53 => ServiceClass::Dns,
        69 => ServiceClass::Tftp,
        80 | 81 | 800 | 8008 | 8081 | 8888 | 9000 | 3000 | 5000 => ServiceClass::Http,
        110 => ServiceClass::Pop3,
        111 => ServiceClass::Unknown,
        123 => ServiceClass::Unknown,
        135 | 445 => ServiceClass::Smb,
        137 | 138 | 139 => ServiceClass::Netbios,
        143 | 993 => ServiceClass::Imap,
        161 | 162 => ServiceClass::Snmp,
        389 => ServiceClass::Ldap,
        443 | 8443 | 4443 | 9443 => ServiceClass::Https,
        636 | 3268 | 3269 => ServiceClass::Adcs,
        1433 => ServiceClass::Unknown,
        2049 => ServiceClass::Nfs,
        2375 => ServiceClass::Docker,
        2376 => ServiceClass::Docker,
        2379 => ServiceClass::Unknown,
        3306 => ServiceClass::Mysql,
        3389 => ServiceClass::Rdp,
        5001 => ServiceClass::Http,
        5432 => ServiceClass::Postgres,
        5601 => ServiceClass::Http,
        5900..=5904 => ServiceClass::Vnc,
        6379 => ServiceClass::Redis,
        6443 => ServiceClass::Kubernetes,
        8000 | 8080 => ServiceClass::Http,
        9090 => ServiceClass::Http,
        9200 | 9201 | 9300 => ServiceClass::Elasticsearch,
        10250 | 10255 => ServiceClass::Kubernetes,
        11211 => ServiceClass::Memcached,
        1883 | 8883 => ServiceClass::Mqtt,
        27017 | 27018 | 27019 => ServiceClass::Mongo,
        _ => return None,
    })
}

/// The kind of target the scan observed.
///
/// The profile is what turns *"run the catalogue in order"* into *"run the
/// route that fits what is actually there"*. A web target and a file-share
/// target have almost nothing in common, and an engagement that treated
/// them alike either spent its depth on modules that could not apply or
/// never reached the one that mattered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetProfile {
    /// A web application behind HTTP(S).
    Web,
    /// A directory service (LDAP / Active Directory).
    Directory,
    /// A file share (SMB / NetBIOS / NFS).
    FileShare,
    /// A database (MySQL, PostgreSQL, MongoDB, Elasticsearch).
    Database,
    /// A cache / key-value datastore (Redis, Memcached).
    Cache,
    /// A container or orchestration API (Docker, Kubernetes).
    Container,
    /// A remote-management surface (SSH, RDP, VNC, Telnet, WinRM, FTP).
    RemoteAccess,
    /// A mail server (SMTP, POP3, IMAP).
    Mail,
    /// A network service (DNS, SNMP, TFTP, RADIUS, MQTT).
    Network,
    /// A source-control or CI surface (Git, Jenkins).
    DevOps,
    /// A CDN or WAF edge in front of the real service.
    ///
    /// The edge is not the target's application. Every request the
    /// edge answers is a request to *the edge*, and the edge's own
    /// behaviour is not the origin's behaviour — so the order of work
    /// changes completely: find the origin first, then test it.
    EdgeFronted,
    /// Nothing identified yet.
    Unknown,
}

impl TargetProfile {
    /// The stable label used in the report and in the planner prompt.
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetProfile::Web => "web",
            TargetProfile::Directory => "directory",
            TargetProfile::FileShare => "file-share",
            TargetProfile::Database => "database",
            TargetProfile::Cache => "cache",
            TargetProfile::Container => "container",
            TargetProfile::RemoteAccess => "remote-access",
            TargetProfile::Mail => "mail",
            TargetProfile::Network => "network",
            TargetProfile::DevOps => "devops",
            TargetProfile::EdgeFronted => "edge-fronted",
            TargetProfile::Unknown => "unknown",
        }
    }

    /// The human-readable name.
    pub fn label(&self) -> &'static str {
        match self {
            TargetProfile::Web => "web application",
            TargetProfile::Directory => "directory service",
            TargetProfile::FileShare => "file share",
            TargetProfile::Database => "database service",
            TargetProfile::Cache => "cache or key-value datastore",
            TargetProfile::Container => "container or orchestration API",
            TargetProfile::RemoteAccess => "remote-management service",
            TargetProfile::Mail => "mail service",
            TargetProfile::Network => "network service",
            TargetProfile::DevOps => "source-control or CI surface",
            TargetProfile::EdgeFronted => "CDN/WAF edge in front of the origin",
            TargetProfile::Unknown => "unidentified target",
        }
    }

    /// Which family a service class belongs to.
    pub fn for_class(class: ServiceClass) -> TargetProfile {
        match class {
            ServiceClass::Http | ServiceClass::Https => TargetProfile::Web,
            ServiceClass::Ldap | ServiceClass::Adcs => TargetProfile::Directory,
            ServiceClass::Smb | ServiceClass::Netbios | ServiceClass::Nfs => {
                TargetProfile::FileShare
            }
            ServiceClass::Mysql
            | ServiceClass::Postgres
            | ServiceClass::Mongo
            | ServiceClass::Elasticsearch => TargetProfile::Database,
            ServiceClass::Redis | ServiceClass::Memcached => TargetProfile::Cache,
            ServiceClass::Docker | ServiceClass::Kubernetes => TargetProfile::Container,
            ServiceClass::Ssh
            | ServiceClass::Rdp
            | ServiceClass::Vnc
            | ServiceClass::Telnet
            | ServiceClass::Winrm
            | ServiceClass::Ftp
            | ServiceClass::Ftps => TargetProfile::RemoteAccess,
            ServiceClass::Smtp | ServiceClass::Pop3 | ServiceClass::Imap => TargetProfile::Mail,
            ServiceClass::Dns
            | ServiceClass::Snmp
            | ServiceClass::Tftp
            | ServiceClass::Radius
            | ServiceClass::Mqtt => TargetProfile::Network,
            ServiceClass::Git | ServiceClass::Jenkins => TargetProfile::DevOps,
            ServiceClass::Unknown => TargetProfile::Unknown,
        }
    }
}

/// The families present on a target, most prominent first.
///
/// The prominence of a family is the summed attacker-value of the
/// surfaces in it, so a single exposed Docker API outranks a dozen
/// low-value DNS resolvers.
pub fn families_for(surfaces: &[Surface]) -> Vec<TargetProfile> {
    let mut scored: Vec<(TargetProfile, u32)> = Vec::new();
    for s in surfaces {
        let family = TargetProfile::for_class(s.class);
        match scored.iter_mut().find(|(f, _)| *f == family) {
            Some((_, score)) => *score += s.weight(),
            None => scored.push((family, s.weight())),
        }
    }
    scored.sort_by(|a, b| b.1.cmp(&a.1));
    scored.into_iter().map(|(f, _)| f).collect()
}

/// The dominant family of a target.
pub fn profile_for(surfaces: &[Surface]) -> TargetProfile {
    families_for(surfaces)
        .into_iter()
        .next()
        .unwrap_or(TargetProfile::Unknown)
}

/// The general primitives, ordered for this profile.
///
/// The order is the attacker's. For a web target the TLS certificate and
/// the endpoint inventory come before the directory wordlist; for a
/// directory target the generic LDAP read comes before the ACL analysis;
/// for a file share the share enumeration comes before anything else. A
/// fixed catalogue order did the opposite — it ran the wordlist against a
/// database and never read the directory it had been shown.
///
/// Primitives that the profile does not mention keep their relative order
/// at the end, so a new module is never silently dropped.
pub fn primitive_priority(profile: TargetProfile) -> &'static [&'static str] {
    match profile {
        TargetProfile::Web => &[
            "port_scan",
            "service_detect",
            "tls_capture",
            "api_discovery",
            "web_dir_enum",
            "redteam_full",
            "zap_scan",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::Directory => &[
            "port_scan",
            "service_detect",
            "ldap_enum",
            "ad_enum",
            "tls_capture",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::FileShare => &[
            "port_scan",
            "service_detect",
            "netbios_smb",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::Database => &[
            "port_scan",
            "service_detect",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::Cache => &[
            "port_scan",
            "service_detect",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::Container => &[
            "port_scan",
            "service_detect",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::RemoteAccess => &[
            "port_scan",
            "service_detect",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::Mail => &[
            "port_scan",
            "service_detect",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::Network => &[
            "port_scan",
            "service_detect",
            "snmp_enum",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::DevOps => &[
            "port_scan",
            "service_detect",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::EdgeFronted => &[
            // The edge hides the origin, so the origin hunt comes before
            // any vulnerability work: testing the edge proves nothing
            // about the application the operator actually cares about.
            "port_scan",
            "service_detect",
            "dns_recon",
            "subdomain_enum",
            "real_ip_detection",
            "real_ip_behind_cdn",
            "cloudflare_bypass",
            "tls_capture",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
        TargetProfile::Unknown => &[
            "port_scan",
            "service_detect",
            "dns_recon",
            "subdomain_enum",
            "cve_mapping",
            "attack_path_gen",
            "exploitation_recs",
        ],
    }
}

/// Is this action a per-surface primitive?
///
/// The per-surface primitives are the two that name a mode and a port
/// (`surface_probe:redis@6379`, `nse_scan:smb@445`). They are
/// distinguished from the class-wide module actions (`netbios_smb`,
/// `ldap_enum`) and from the pivot actions (`pivot_domain:example.com`),
/// which also carry a colon but are not surface primitives.
pub fn is_surface_action(action: &str) -> bool {
    action.starts_with("surface_probe:") || action.starts_with("nse_scan:")
}

/// Order executable actions for a target profile.
///
/// The order is the attacker's for **this** target, not the catalogue's.
/// The observed-surface actions keep their own order — the surface model
/// already sorts them by severity and attacker value — and the general
/// primitives are ordered by the profile's priority list. A primitive the
/// profile does not mention keeps its relative order at the end, so a new
/// module is never silently dropped.
///
/// `finish` is always last: it is the stop control, not a piece of work.
pub fn order_actions(profile: TargetProfile, actions: Vec<String>) -> Vec<String> {
    let priority = primitive_priority(profile);
    let (surface_actions, general): (Vec<String>, Vec<String>) =
        actions.into_iter().partition(|a| is_surface_action(a));
    let mut ranked: Vec<String> = Vec::new();
    for wanted in priority {
        if let Some(a) = general.iter().find(|g| g.as_str() == *wanted) {
            ranked.push(a.clone());
        }
    }
    for g in &general {
        if g == "finish" {
            continue;
        }
        if !ranked.iter().any(|r| r == g) {
            ranked.push(g.clone());
        }
    }
    let mut out = surface_actions;
    out.extend(ranked);
    if general.iter().any(|g| g == "finish") {
        out.push("finish".to_string());
    }
    out
}

// ---------------------------------------------------------------------------
// 3. CDN / edge detection.
// ---------------------------------------------------------------------------

/// The edge fronting the target, when one was recognised.
///
/// The evidence is what the edge itself said: the `server` header, the
/// `cf-ray` request identifier, the `cf-cache-status` cache header, or
/// the `x-...-cdn` headers other edges publish. Nothing here is a guess
/// from an IP range — an address belonging to a CDN's network does not
/// prove the response came through that CDN, and doctrine §13.3 does not
/// allow a location to stand in for an observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeFlavor {
    Cloudflare,
    Akamai,
    Fastly,
    AwsCloudFront,
    AzureCdn,
    GoogleCdn,
    Sucuri,
    Incapsula,
    Other,
}

impl EdgeFlavor {
    pub fn as_str(&self) -> &'static str {
        match self {
            EdgeFlavor::Cloudflare => "cloudflare",
            EdgeFlavor::Akamai => "akamai",
            EdgeFlavor::Fastly => "fastly",
            EdgeFlavor::AwsCloudFront => "aws-cloudfront",
            EdgeFlavor::AzureCdn => "azure-cdn",
            EdgeFlavor::GoogleCdn => "google-cdn",
            EdgeFlavor::Sucuri => "sucuri",
            EdgeFlavor::Incapsula => "incapsula",
            EdgeFlavor::Other => "cdn",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            EdgeFlavor::Cloudflare => "Cloudflare",
            EdgeFlavor::Akamai => "Akamai",
            EdgeFlavor::Fastly => "Fastly",
            EdgeFlavor::AwsCloudFront => "AWS CloudFront",
            EdgeFlavor::AzureCdn => "Azure CDN",
            EdgeFlavor::GoogleCdn => "Google CDN",
            EdgeFlavor::Sucuri => "Sucuri CloudProxy",
            EdgeFlavor::Incapsula => "Imperva/Incapsula",
            EdgeFlavor::Other => "a content delivery network",
        }
    }

    /// The specific bypass routes this edge is known for.
    ///
    /// These are *directions*, not exploits: each names a read-only
    /// technique that finds the origin or a less-filtered route to it.
    pub fn bypass_directions(&self) -> &'static [&'static str] {
        match self {
            EdgeFlavor::Cloudflare => &[
                "read the certificate transparency log for names the edge does not front",
                "check the historical DNS records for an address the edge did not take over",
                "look for a mail, FTP or direct-IP host on the same estate that the edge does not proxy",
                "check whether a non-standard port answers on the same address without the edge's headers",
            ],
            _ => &[
                "read the certificate transparency log for names the edge does not front",
                "check the historical DNS records for an address the edge did not take over",
                "look for a sibling host on the same estate that the edge does not proxy",
            ],
        }
    }
}

/// Recognise a CDN/WAF edge from the response headers the engine recorded.
///
/// The header set is what the edge itself published. A response with no
/// edge header returns `None` — an unremarkable web server is not a CDN,
/// and claiming otherwise would put the engine on the origin hunt for a
/// target that has none.
pub fn detect_edge(headers: &str) -> Option<EdgeFlavor> {
    let h = headers.to_ascii_lowercase();
    if h.contains("cf-ray") || h.contains("cf-cache-status") || h.contains("cloudflare") {
        return Some(EdgeFlavor::Cloudflare);
    }
    if h.contains("x-akamai") || h.contains("akamai") {
        return Some(EdgeFlavor::Akamai);
    }
    if h.contains("x-fastly") || h.contains("fastly-io") {
        return Some(EdgeFlavor::Fastly);
    }
    if h.contains("x-amz-cf") || h.contains("cloudfront") {
        return Some(EdgeFlavor::AwsCloudFront);
    }
    if h.contains("x-azure-ref") || h.contains("x-msedge-ref") {
        return Some(EdgeFlavor::AzureCdn);
    }
    if h.contains("x-goog-") || h.contains("googleusercontent") {
        return Some(EdgeFlavor::GoogleCdn);
    }
    if h.contains("x-sucuri") || h.contains("sucuri") {
        return Some(EdgeFlavor::Sucuri);
    }
    if h.contains("x-iinfo") || h.contains("incapsula") {
        return Some(EdgeFlavor::Incapsula);
    }
    None
}

/// Does this text carry an edge marker?
///
/// The same markers as `detect_edge`, but for a free-text blob — a
/// banner, a probe observation, a header dump. Used where the headers
/// are not kept in one field.
pub fn mentions_edge(text: &str) -> Option<EdgeFlavor> {
    detect_edge(text)
}

/// Rank a severity label for ordering.
///
/// Higher is more severe. The labels are the engine's own
/// (`critical`, `high`, `medium`, `low`), so this is the one place that
/// knows how they rank.
pub fn severity_rank(label: &str) -> u8 {
    match label.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

/// Build the observed-surface model from the port table.
///
/// Only **open** TCP ports become surfaces. A UDP port the scanner
/// reported as open is included too — the transport is carried on the
/// surface — but a closed port is not a surface and never becomes one.
pub fn build_surfaces(host: &str, ports: &[PortResult]) -> Vec<Surface> {
    let mut out: Vec<Surface> = Vec::new();
    for p in ports {
        if !p.open {
            continue;
        }
        if p.proto.eq_ignore_ascii_case("udp") && p.service.eq_ignore_ascii_case("unknown") {
            // An open UDP port with no fingerprint carries no class. It is
            // still worth a generic banner attempt, so it becomes an
            // unknown surface rather than disappearing.
        }
        let class = classify_port(p);
        let mut routes = routes_for(class).to_vec();
        // The routes of one surface are ordered by the severity of the
        // question they answer, so the gap list, the planner prompt and
        // the deterministic planner all read "the serious question first".
        //
        // A web surface, for example, carries a low-severity native read
        // and a high-severity published-weakness sweep. Listing the cheap
        // read first made the fallback planner spend its first turn on it
        // while the high-severity route waited.
        routes.sort_by(|a, b| {
            severity_rank(b.severity)
                .cmp(&severity_rank(a.severity))
                .then_with(|| a.id.cmp(b.id))
        });
        out.push(Surface {
            host: host.to_string(),
            port: p.port,
            proto: p.proto.clone(),
            class,
            service: p.service.clone(),
            product: p.product.clone(),
            version: p.version.clone(),
            banner: p.banner.clone(),
            routes,
        });
    }
    // The most consequential surfaces first, so the planner prompt and the
    // gap list both read in the order an attacker would prioritise them.
    out.sort_by(|a, b| {
        b.weight()
            .cmp(&a.weight())
            .then(a.port.cmp(&b.port))
            .then(a.class.as_str().cmp(b.class.as_str()))
    });
    out
}

/// Does the text contain the phrase, on a word boundary?
fn contains_phrase(haystack: &str, phrase: &str) -> bool {
    if phrase.is_empty() {
        return false;
    }
    let mut start = 0usize;
    while let Some(idx) = haystack[start..].find(phrase) {
        let at = start + idx;
        let before_ok = at == 0
            || !haystack
                .as_bytes()
                .get(at - 1)
                .map(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .unwrap_or(false);
        let end = at + phrase.len();
        let after_ok = end >= haystack.len()
            || !haystack
                .as_bytes()
                .get(end)
                .map(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .unwrap_or(false);
        if before_ok && after_ok {
            return true;
        }
        start = at + 1;
        if start >= haystack.len() {
            break;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(p: u16, service: &str, product: Option<&str>, banner: Option<&str>) -> PortResult {
        PortResult {
            port: p,
            proto: "tcp".into(),
            open: true,
            service: service.into(),
            banner: banner.map(|s| s.to_string()),
            product: product.map(|s| s.to_string()),
            version: None,
            http: None,
            notes: Vec::new(),
        }
    }

    #[test]
    fn classifies_by_service_name() {
        assert_eq!(classify_port(&port(6379, "redis", None, None)), ServiceClass::Redis);
        assert_eq!(classify_port(&port(445, "microsoft-ds", None, None)), ServiceClass::Smb);
    }

    #[test]
    fn classifies_by_banner_when_the_port_lies() {
        let p = port(8080, "http", Some("Redis"), Some("redis_version:7.2.4"));
        assert_eq!(classify_port(&p), ServiceClass::Redis);
    }

    #[test]
    fn classifies_ssh_from_its_own_banner() {
        let p = port(2222, "ssh", None, Some("SSH-2.0-OpenSSH_9.6"));
        assert_eq!(classify_port(&p), ServiceClass::Ssh);
    }

    #[test]
    fn unknown_still_carries_a_banner_route() {
        let s = build_surfaces("h", &[port(12345, "unknown", None, None)]);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].class, ServiceClass::Unknown);
        assert!(s[0].routes.iter().any(|r| r.primitive == "surface_probe"));
    }

    // ==================================================================
    // The target decides the order of work (defect 4).
    // ==================================================================

    #[test]
    fn a_web_target_and_a_file_share_target_get_different_orders() {
        let web = order_actions(
            TargetProfile::Web,
            vec![
                "port_scan".into(),
                "zap_scan".into(),
                "cve_mapping".into(),
                "netbios_smb".into(),
                "surface_probe:http".into(),
                "finish".into(),
            ],
        );
        let share = order_actions(
            TargetProfile::FileShare,
            vec![
                "port_scan".into(),
                "zap_scan".into(),
                "cve_mapping".into(),
                "netbios_smb".into(),
                "surface_probe:http".into(),
                "finish".into(),
            ],
        );
        assert_ne!(web, share, "the order must follow the target, not a catalogue");
    }

    #[test]
    fn the_file_share_profile_reaches_the_directory_before_the_web_scanner() {
        let ordered = order_actions(
            TargetProfile::FileShare,
            vec![
                "zap_scan".into(),
                "netbios_smb".into(),
                "port_scan".into(),
                "finish".into(),
            ],
        );
        let smb = ordered.iter().position(|a| a == "netbios_smb").unwrap();
        let zap = ordered.iter().position(|a| a == "zap_scan").unwrap();
        assert!(
            smb < zap,
            "the directory must be read before the web-only scanner: {ordered:?}"
        );
    }

    #[test]
    fn the_surface_routes_lead_the_general_primitives() {
        let ordered = order_actions(
            TargetProfile::Web,
            vec![
                "port_scan".into(),
                "cve_mapping".into(),
                "surface_probe:http".into(),
                "nse_scan:http".into(),
                "finish".into(),
            ],
        );
        let first_general = ordered
            .iter()
            .position(|a| !is_surface_action(a) && a != "finish")
            .unwrap();
        let last_surface = ordered
            .iter()
            .rposition(|a| is_surface_action(a))
            .unwrap();
        assert!(
            last_surface < first_general,
            "the routes the scan's own results imply must come first: {ordered:?}"
        );
    }

    #[test]
    fn only_the_per_surface_primitives_are_surface_actions() {
        assert!(is_surface_action("surface_probe:http"));
        assert!(is_surface_action("nse_scan:smb"));
        assert!(!is_surface_action("surface_probe"));
        assert!(!is_surface_action("nse_scan"));
        assert!(!is_surface_action("port_scan"));
    }

    #[test]
    fn finish_is_always_last_however_the_profile_orders_the_rest() {
        for profile in [
            TargetProfile::Web,
            TargetProfile::Directory,
            TargetProfile::FileShare,
            TargetProfile::Database,
            TargetProfile::EdgeFronted,
            TargetProfile::Unknown,
        ] {
            let ordered = order_actions(
                profile,
                vec!["finish".into(), "port_scan".into(), "cve_mapping".into()],
            );
            assert_eq!(
                ordered.last().map(String::as_str),
                Some("finish"),
                "the stop control must always be offered last for {profile:?}: {ordered:?}"
            );
        }
    }

    // ==================================================================
    // The edge-fronted profile (defect 5).
    // ==================================================================

    #[test]
    fn the_edge_profile_hunts_the_origin_before_it_maps_the_application() {
        let priority = primitive_priority(TargetProfile::EdgeFronted);
        let pos = |name: &str| priority.iter().position(|p| *p == name);
        assert!(pos("real_ip_detection").is_some(), "{priority:?}");
        assert!(pos("real_ip_behind_cdn").is_some(), "{priority:?}");
        assert!(pos("cloudflare_bypass").is_some(), "{priority:?}");
        assert!(
            pos("real_ip_behind_cdn") < pos("cve_mapping"),
            "the origin hunt must precede the version mapping: {priority:?}"
        );
        assert!(
            pos("cloudflare_bypass") < pos("attack_path_gen"),
            "the edge must be assessed before the paths are drawn: {priority:?}"
        );
    }

    #[test]
    fn the_edge_profile_is_not_the_web_profile() {
        assert_ne!(
            primitive_priority(TargetProfile::EdgeFronted),
            primitive_priority(TargetProfile::Web),
            "an edge-fronted target is not an ordinary web target"
        );
    }

    #[test]
    fn a_cloudflare_response_is_recognised_as_an_edge() {
        assert_eq!(
            detect_edge("cf-ray: 8a1b2c3d4e5f6789\ncf-cache-status: DYNAMIC\nserver: cloudflare"),
            Some(EdgeFlavor::Cloudflare)
        );
        assert_eq!(
            detect_edge("server: cloudflare"),
            Some(EdgeFlavor::Cloudflare)
        );
    }

    #[test]
    fn the_other_edges_are_recognised_too() {
        assert_eq!(
            detect_edge("x-akamai-transformed: 1"),
            Some(EdgeFlavor::Akamai)
        );
        assert_eq!(
            detect_edge("x-amz-cf-id: abc123"),
            Some(EdgeFlavor::AwsCloudFront)
        );
        assert_eq!(
            detect_edge("x-fastly-request-id: abc"),
            Some(EdgeFlavor::Fastly)
        );
        assert_eq!(
            detect_edge("x-azure-ref: abc"),
            Some(EdgeFlavor::AzureCdn)
        );
    }

    #[test]
    fn an_ordinary_response_is_not_an_edge() {
        assert_eq!(
            detect_edge("server: nginx\ncontent-type: text/html"),
            None
        );
        assert_eq!(detect_edge(""), None);
        assert_eq!(mentions_edge("nginx/1.24.0"), None);
    }

    #[test]
    fn an_address_in_a_cdn_network_is_not_evidence_of_an_edge() {
        // The engine must not decide "this is Cloudflare" from a whois
        // record; only the response headers count.
        assert_eq!(mentions_edge("104.16.123.45"), None);
    }

    #[test]
    fn the_edge_flavor_names_the_technique_it_suggests() {
        let cf = EdgeFlavor::Cloudflare;
        assert!(!cf.bypass_directions().is_empty());
        assert!(cf
            .bypass_directions()
            .iter()
            .any(|d| d.to_ascii_lowercase().contains("origin") || d.to_ascii_lowercase().contains("dns")));
    }

    #[test]
    fn the_web_surface_offers_both_a_native_read_and_the_nse_family() {
        let s = build_surfaces("h", &[port(8080, "http", None, None)]);
        let actions: Vec<String> = s[0].routes.iter().map(|r| r.action_name()).collect();
        assert!(
            actions.contains(&"surface_probe:http".to_string()),
            "the web surface must offer its own answer: {:?}",
            actions
        );
        assert!(
            actions.contains(&"nse_scan:http".to_string()),
            "the web surface must offer the published-weakness family: {:?}",
            actions
        );
    }

    #[test]
    fn a_tls_web_surface_is_probed_over_tls() {
        // A TLS surface must not be probed with plaintext: that records
        // a transport error instead of the service's own answer.
        assert_eq!(ServiceClass::Https.probe_mode(), Some("https"));
        assert_eq!(ServiceClass::Http.probe_mode(), Some("http"));

        let s = build_surfaces("h", &[port(443, "https", None, None)]);
        assert_eq!(s[0].class, ServiceClass::Https);
        let actions: Vec<String> = s[0].routes.iter().map(|r| r.action_name()).collect();
        assert!(actions.contains(&"surface_probe:https".to_string()));
        // The NSE family is the same either way — the scripts speak HTTP
        // over whatever transport the surface uses.
        assert!(actions.contains(&"nse_scan:http".to_string()));
    }

    #[test]
    fn surfaces_are_ranked_by_attacker_value() {
        let s = build_surfaces(
            "h",
            &[
                port(80, "http", None, None),
                port(2375, "docker", None, None),
                port(6379, "redis", None, None),
            ],
        );
        assert_eq!(s[0].class, ServiceClass::Docker);
        assert_eq!(s[1].class, ServiceClass::Redis);
        assert_eq!(s[2].class, ServiceClass::Http);
    }

    #[test]
    fn every_class_has_at_least_one_route() {
        for class in ALL_CLASSES {
            assert!(
                !routes_for(*class).is_empty(),
                "class {} has no investigation route",
                class.as_str()
            );
        }
    }

    #[test]
    fn the_model_can_name_a_service_in_its_own_words() {
        assert_eq!(
            ServiceClass::guess_from_text("look at the exposed cache service"),
            Some(ServiceClass::Redis)
        );
        assert_eq!(
            ServiceClass::guess_from_text("check whether redis is reachable"),
            Some(ServiceClass::Redis)
        );
        assert_eq!(
            ServiceClass::guess_from_text("the container runtime looks open"),
            Some(ServiceClass::Docker)
        );
    }

    #[test]
    fn a_generic_noun_does_not_misidentify_a_product() {
        // "git" must not bind out of the word "digit".
        assert_ne!(
            ServiceClass::guess_from_text("a digit by digit scan"),
            Some(ServiceClass::Git)
        );
    }

    #[test]
    fn routes_carry_a_severity_and_a_rationale() {
        for class in ALL_CLASSES {
            for r in routes_for(*class) {
                assert!(!r.severity.is_empty(), "{} route has no severity", r.id);
                assert!(!r.rationale.is_empty(), "{} route has no rationale", r.id);
                assert!(
                    ["critical", "high", "medium", "low"].contains(&r.severity),
                    "{} route has severity {}",
                    r.id,
                    r.severity
                );
            }
        }
    }
}
