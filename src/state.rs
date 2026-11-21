use crate::types::Severity;
use chrono::{DateTime, Local};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq)]
pub enum PhaseStatus {
    Pending,
    Running,
    Done,
    Skipped(String),
    Failed(String),
}

impl PhaseStatus {
    pub fn short(&self) -> String {
        match self {
            PhaseStatus::Pending => "…".into(),
            PhaseStatus::Running => "▶".into(),
            PhaseStatus::Done => "✔".into(),
            PhaseStatus::Skipped(r) => format!("– ({})", truncate(r, 22)),
            PhaseStatus::Failed(r) => format!("✖ ({})", truncate(r, 22)),
        }
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let t: String = s.chars().take(n).collect();
        format!("{}…", t)
    }
}

#[derive(Debug, Clone)]
pub struct Phase {
    pub name: String,
    pub status: PhaseStatus,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct AgentTask {
    pub name: String,
    pub status: PhaseStatus,
    pub note: String,
}

/// Whether a live-feed entry is a validated vulnerability or an
/// observation about the target.
///
/// The distinction matters because the live feed and the findings
/// register are **not** the same thing. The feed also carries
/// *observations*: an open port, a discovered path, an API endpoint, a
/// scanner alert, a DNS wildcard, the agent's own plan. Those are real
/// evidence about the attack surface — but they are not vulnerabilities.
///
/// Counting them together produced a terminal banner that claimed 20
/// findings while the report listed 11: the operator saw two different
/// numbers for the same engagement and had no way to tell which was
/// right. The register (`ReconResults::vulns`) is the authoritative
/// source; the feed is a narrative of how the engagement unfolded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    /// A validated vulnerability — the kind of thing that ends up in the
    /// report's findings table.
    Vulnerability,
    /// An observation about the attack surface.
    Signal,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub category: String,
    pub title: String,
    /// Whether this entry is a validated vulnerability or an observation.
    pub kind: FindingKind,
}

pub struct Progress {
    pub label: String,
    pub current: u64,
    pub total: u64,
}

pub struct AppState {
    pub target_label: String,
    pub started: DateTime<Local>,
    pub phases: Vec<Phase>,
    pub findings: Vec<Finding>,
    pub logs: Vec<String>,
    pub progress: Option<Progress>,
    pub stats: HashMap<String, u64>,
    pub done: bool,
    pub error: Option<String>,
    pub report_path: Option<String>,
    pub ai_note: Option<String>,
    pub ai_thinking: bool,
    pub agent_reasoning: Vec<String>,
    pub agent_tasks: Vec<AgentTask>,
    pub next_finding_rev: u64,
    /// false while the onboarding wizard is waiting for a target
    pub scan_started: bool,
    /// Geo IP location data for map display
    pub geo: Option<crate::types::GeoInfo>,
}

impl AppState {
    pub fn new(target_label: String) -> Self {
        let phases = vec![
            "Resolve Target",
            "Host Liveness",
            "NightCrawler Port Strategy",
            "Port Scan",
            "Service & Version Detection",
            "Geo IP Location & Mapping",
            "Vulnerability Fingerprinting",
            "CVE Mapping (NVD + CSE + ExploitDB)",
            "NightCrawler Planning",
            "DNS Recon",
            "Zone Transfer (AXFR)",
            "Subdomain Enumeration",
            "Web & Directory Discovery",
            "API Endpoint Discovery",
            "ZAP Web Scan",
            "SNMP Enumeration",
            "LDAP Enumeration",
            "NetBIOS / SMB Enumeration",
            "WHOIS (RDAP + Legacy)",
            "OSINT Dorking",
            "NightCrawler Follow-up",
            "Pivot Domains",
            "Link Analysis",
            "Attack Path Generation",
            "NightCrawler Analysis & Report",
            "Final Report",
        ]
        .into_iter()
        .map(|name| Phase {
            name: name.into(),
            status: PhaseStatus::Pending,
            summary: String::new(),
        })
        .collect();

        AppState {
            target_label,
            started: Local::now(),
            phases,
            findings: Vec::new(),
            logs: Vec::new(),
            progress: None,
            stats: HashMap::new(),
            done: false,
            error: None,
            report_path: None,
            ai_note: None,
            ai_thinking: false,
            agent_reasoning: Vec::new(),
            agent_tasks: Vec::new(),
            next_finding_rev: 0,
            scan_started: false,
            geo: None,
        }
    }

    pub fn phase_idx(&self, name: &str) -> Option<usize> {
        self.phases.iter().position(|p| p.name == name)
    }
}

// Convenience handle shared between orchestrator (writer) and UI (reader).
pub struct SharedState {
    pub state: Mutex<AppState>,
    pub finding_rev: AtomicU64,
    pub ui_dirty: AtomicBool,
}

impl SharedState {
    pub fn new(target_label: String) -> Arc<Self> {
        Arc::new(SharedState {
            state: Mutex::new(AppState::new(target_label)),
            finding_rev: AtomicU64::new(0),
            ui_dirty: AtomicBool::new(true),
        })
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut AppState) -> R) -> R {
        let mut guard = self.state.lock().unwrap();
        let r = f(&mut guard);
        drop(guard);
        self.ui_dirty.store(true, Ordering::Relaxed);
        r
    }

    /// Update a phase by name.
    ///
    /// If the phase is not pre-registered it is *inserted* dynamically so
    /// that dynamically-named phases (e.g. `Red Team Operations — SQL
    /// Injection`) still render in the live progress feed instead of being
    /// silently dropped.
    pub fn phase(&self, name: &str, status: PhaseStatus, summary: &str) {
        self.with(|s| {
            if let Some(i) = s.phase_idx(name) {
                s.phases[i].status = status;
                s.phases[i].summary = summary.to_string();
            } else {
                s.phases.push(Phase {
                    name: name.to_string(),
                    status,
                    summary: summary.to_string(),
                });
            }
        });
    }

    pub fn running(&self, name: &str) {
        self.phase(name, PhaseStatus::Running, "");
    }

    pub fn done(&self, name: &str, summary: &str) {
        self.phase(name, PhaseStatus::Done, summary);
    }

    pub fn skipped(&self, name: &str, reason: &str) {
        self.phase(name, PhaseStatus::Skipped(reason.to_string()), "");
    }

    pub fn failed(&self, name: &str, reason: &str) {
        self.phase(name, PhaseStatus::Failed(reason.to_string()), "");
    }

    /// Record a **validated vulnerability** in the live feed.
    ///
    /// Use this only for entries that correspond to a finding in the
    /// register (`ReconResults::vulns`) — the same set the report's
    /// findings table lists.
    pub fn finding(&self, severity: Severity, category: &str, title: &str) {
        self.push_feed(FindingKind::Vulnerability, severity, category, title);
    }

    /// Record an **observation** in the live feed.
    ///
    /// Use this for everything that is evidence about the attack surface
    /// but not a validated vulnerability: open ports, discovered paths,
    /// API endpoints, scanner alerts, enumeration results, the agent's
    /// own status messages.
    pub fn signal(&self, severity: Severity, category: &str, title: &str) {
        self.push_feed(FindingKind::Signal, severity, category, title);
    }

    fn push_feed(&self, kind: FindingKind, severity: Severity, category: &str, title: &str) {
        self.with(|s| {
            s.findings.push(Finding {
                severity,
                category: category.into(),
                title: title.into(),
                kind,
            });
            let key = category.to_string();
            *s.stats.entry(key).or_insert(0) += 1;
            match kind {
                FindingKind::Vulnerability => {
                    *s.stats.entry("findings_total".into()).or_insert(0) += 1;
                }
                FindingKind::Signal => {
                    *s.stats.entry("signals_total".into()).or_insert(0) += 1;
                }
            }
            s.next_finding_rev += 1;
        });
        self.finding_rev.fetch_add(1, Ordering::Relaxed);
    }

    pub fn log(&self, msg: impl AsRef<str>) {
        let line = msg.as_ref().to_string();
        self.with(|s| {
            s.logs.push(line);
            if s.logs.len() > 500 {
                s.logs.remove(0);
            }
        });
    }

    pub fn stat(&self, key: &str, val: u64) {
        self.with(|s| {
            s.stats.insert(key.to_string(), val);
        });
    }

    pub fn stat_add(&self, key: &str, delta: u64) {
        self.with(|s| {
            *s.stats.entry(key.to_string()).or_insert(0) += delta;
        });
    }

    pub fn progress(&self, label: &str, current: u64, total: u64) {
        self.with(|s| {
            s.progress = Some(Progress {
                label: label.to_string(),
                current,
                total,
            });
        });
    }

    pub fn clear_progress(&self) {
        self.with(|s| {
            s.progress = None;
        });
    }

    pub fn thinking(&self, on: bool) {
        self.with(|s| {
            s.ai_thinking = on;
        });
    }

    pub fn scan_started(&self, target: &str) {
        self.with(|s| {
            s.scan_started = true;
            s.target_label = target.to_string();
            s.started = Local::now();
        });
    }

    /// Push an agent reasoning line ("Deciding port strategy — host looks like …").
    pub fn agent_reason(&self, line: &str) {
        self.with(|s| {
            s.agent_reasoning.push(line.to_string());
            if s.agent_reasoning.len() > 30 {
                s.agent_reasoning.remove(0);
            }
        });
    }

    /// Replace the agent's task queue (what it decided to run and why).
    pub fn agent_tasks(&self, tasks: Vec<(String, String)>) {
        self.with(|s| {
            s.agent_tasks = tasks
                .into_iter()
                .map(|(name, note)| AgentTask {
                    name,
                    status: PhaseStatus::Pending,
                    note,
                })
                .collect();
        });
    }

    pub fn agent_task_status(&self, name: &str, status: PhaseStatus) {
        self.with(|s| {
            if let Some(t) = s.agent_tasks.iter_mut().find(|t| t.name == name) {
                t.status = status;
            }
        });
    }

    /// Update geo location data for map display
    pub fn set_geo(&self, geo: crate::types::GeoInfo) {
        self.with(|s| {
            s.geo = Some(geo);
        });
    }

    /// Record the report file path (printed by the terminal banner and
    /// shown by the TUI once the engagement finishes).
    pub fn set_report_path(&self, path: String) {
        self.with(|s| {
            s.report_path = Some(path);
        });
    }
}
